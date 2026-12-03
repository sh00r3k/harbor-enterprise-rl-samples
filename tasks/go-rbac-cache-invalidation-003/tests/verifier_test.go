package verifier_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"secretgate/internal/audit"
	"secretgate/internal/cache"
	"secretgate/internal/engine"
	"secretgate/internal/rbac"
	"secretgate/internal/tree"
)

func buildTestStack() (*tree.TreeStore, *rbac.RoleDirectory, *cache.PermissionCache, *audit.Recorder, *engine.AccessEngine) {
	ts := tree.NewTreeStore()
	rd := rbac.NewRoleDirectory()
	pc := cache.NewPermissionCache()
	ar := audit.NewRecorder(4096)
	eng := engine.NewAccessEngine(ts, rd, pc, ar)
	return ts, rd, pc, ar, eng
}

func assertDomainError(t *testing.T, err error, expectedCode string, msg string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected error code %q, got nil", msg, expectedCode)
	}
	if !rbac.HasErrorCode(err, expectedCode) {
		t.Fatalf("%s: expected error code %q, got %v", msg, expectedCode, err)
	}
}

func runWithDeadline(t *testing.T, timeout time.Duration, label string, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		done <- fn()
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s failed: %v", label, err)
		}
	case <-time.After(timeout):
		t.Fatalf("%s timed out after %v (likely sync.RWMutex deadlock)", label, timeout)
	}
}

func TestMultiLevelDenyPrecedenceAndEnforceDownstream(t *testing.T) {
	ts, _, _, _, eng := buildTestStack()

	owner := fmt.Sprintf("owner-%d", rand.IntN(900)+100)
	alice := fmt.Sprintf("alice-%d", rand.IntN(900)+100)
	bob := fmt.Sprintf("bob-%d", rand.IntN(900)+100)

	if _, err := eng.UpsertRole("sre-readers", "SRE Readers", []string{alice, bob}); err != nil {
		t.Fatalf("UpsertRole sre-readers: %v", err)
	}
	if _, err := eng.UpsertRole("sre-mutators", "SRE Mutators", []string{alice, bob}); err != nil {
		t.Fatalf("UpsertRole sre-mutators: %v", err)
	}
	if _, err := eng.UpsertRole("temp-vendors", "Temporary Vendors", []string{bob}); err != nil {
		t.Fatalf("UpsertRole temp-vendors: %v", err)
	}

	nsID := fmt.Sprintf("ns-%d", rand.IntN(9000)+1000)
	envID := fmt.Sprintf("env-%d", rand.IntN(9000)+1000)
	svcID := fmt.Sprintf("svc-%d", rand.IntN(9000)+1000)
	clusterID := fmt.Sprintf("cls-%d", rand.IntN(9000)+1000)
	secretID := fmt.Sprintf("sec-%d", rand.IntN(9000)+1000)

	// 5-level hierarchy: namespace -> env -> svc -> cluster -> secret
	if err := ts.Upsert(tree.ResourceNode{
		ID:             nsID,
		ParentID:       "",
		Slug:           "prod-cloud",
		Kind:           tree.KindNamespace,
		OwnerPrincipal: owner,
		PublicRead:     false,
		Bindings: []rbac.PolicyBinding{
			rbac.AllowRole("sre-readers", rbac.ActionRead),
			rbac.AllowRole("sre-mutators", rbac.ActionWrite|rbac.ActionRotate|rbac.ActionAdmin),
			rbac.DenyRole("temp-vendors", rbac.ActionRotate|rbac.ActionAdmin, true),
		},
	}); err != nil {
		t.Fatalf("Upsert ns: %v", err)
	}

	if err := ts.Upsert(tree.ResourceNode{
		ID:             envID,
		ParentID:       nsID,
		Slug:           "payments",
		Kind:           tree.KindProject,
		OwnerPrincipal: owner,
		PublicRead:     false,
		Bindings: []rbac.PolicyBinding{
			// Same-level test: principal Deny(Write) must win over role Allow(Write) on the same node!
			rbac.DenyPrincipal(alice, rbac.ActionWrite, false),
			rbac.AllowRole("sre-mutators", rbac.ActionWrite),
		},
	}); err != nil {
		t.Fatalf("Upsert env: %v", err)
	}

	if err := ts.Upsert(tree.ResourceNode{
		ID:             svcID,
		ParentID:       envID,
		Slug:           "settlement",
		Kind:           tree.KindProject,
		OwnerPrincipal: owner,
	}); err != nil {
		t.Fatalf("Upsert svc: %v", err)
	}

	if err := ts.Upsert(tree.ResourceNode{
		ID:             clusterID,
		ParentID:       svcID,
		Slug:           "primary-db",
		Kind:           tree.KindProject,
		OwnerPrincipal: owner,
	}); err != nil {
		t.Fatalf("Upsert cluster: %v", err)
	}

	if err := ts.Upsert(tree.ResourceNode{
		ID:             secretID,
		ParentID:       clusterID,
		Slug:           "master-key",
		Kind:           tree.KindSecret,
		OwnerPrincipal: owner,
		Bindings: []rbac.PolicyBinding{
			// Alice explicitly regains Write (since ancestor Deny on envID was EnforceDownstream=false),
			// whereas Bob's explicit Allow(Rotate|Admin) MUST NOT bypass root EnforceDownstream=true!
			rbac.AllowPrincipal(alice, rbac.ActionWrite),
			rbac.AllowPrincipal(bob, rbac.ActionRotate|rbac.ActionAdmin),
		},
	}); err != nil {
		t.Fatalf("Upsert secret: %v", err)
	}

	aliceCtx := engine.WithPrincipal(context.Background(), alice, "req-alice-1")
	clusterMeta, err := eng.GetMetadata(aliceCtx, clusterID, "")
	if err != nil {
		t.Fatalf("Alice GetMetadata on 4th-level cluster failed: %v", err)
	}
	wantAliceCluster := rbac.ActionRead | rbac.ActionRotate | rbac.ActionAdmin
	if clusterMeta.EffectiveActions != wantAliceCluster {
		t.Fatalf("Alice effective actions on cluster = %v, want %v", clusterMeta.EffectiveActions, wantAliceCluster)
	}
	assertDomainError(t, eng.CheckAccess(aliceCtx, clusterID, rbac.ActionWrite, ""), "permission_denied_error", "Alice Write on cluster")

	if err := eng.CheckAccess(aliceCtx, secretID, rbac.ActionRead|rbac.ActionWrite|rbac.ActionRotate, ""); err != nil {
		t.Fatalf("Alice explicit child Allow(Write) on leaf secret should succeed, got: %v", err)
	}

	bobCtx := engine.WithPrincipal(context.Background(), bob, "req-bob-1")
	secMeta, err := eng.GetMetadata(bobCtx, secretID, "")
	if err != nil {
		t.Fatalf("Bob GetMetadata on secret failed: %v", err)
	}
	wantBobSecret := rbac.ActionRead | rbac.ActionWrite
	if secMeta.EffectiveActions != wantBobSecret {
		t.Fatalf("Bob effective actions on secret = %v, want %v (Rotate|Admin locked at root)", secMeta.EffectiveActions, wantBobSecret)
	}
	assertDomainError(t, eng.CheckAccess(bobCtx, secretID, rbac.ActionRotate, ""), "permission_denied_error", "Bob locked Rotate on leaf")
	assertDomainError(t, eng.CheckAccess(bobCtx, secretID, rbac.ActionAdmin, ""), "permission_denied_error", "Bob locked Admin on leaf")

	// Same-level PublicRead=true vs explicit EffectDeny(ActionRead)
	pubLockedID := "pub-locked-doc"
	if err := ts.Upsert(tree.ResourceNode{
		ID:             pubLockedID,
		Slug:           "public-notice",
		Kind:           tree.KindSecret,
		OwnerPrincipal: owner,
		PublicRead:     true,
		Bindings:       []rbac.PolicyBinding{rbac.DenyRole("temp-vendors", rbac.ActionRead, false)},
	}); err != nil {
		t.Fatalf("Upsert pubLocked: %v", err)
	}
	_, err = eng.GetMetadata(bobCtx, pubLockedID, "")
	assertDomainError(t, err, "permission_denied_error", "Same-level Deny(Read) must override PublicRead")
}

func TestAntiEnumerationByIDAndByPathWithAudit(t *testing.T) {
	ts, _, _, ar, eng := buildTestStack()

	owner := "sec-owner"
	outsider := fmt.Sprintf("outsider-%d", rand.IntN(900)+100)
	partner := fmt.Sprintf("partner-%d", rand.IntN(900)+100)

	if _, err := eng.UpsertRole("ext-visitors", "External Visitors", []string{outsider}); err != nil {
		t.Fatalf("UpsertRole: %v", err)
	}

	_ = ts.Upsert(tree.ResourceNode{
		ID:             "pub-ns",
		Slug:           "open-catalog",
		Kind:           tree.KindNamespace,
		OwnerPrincipal: owner,
		PublicRead:     true,
	})
	_ = ts.Upsert(tree.ResourceNode{
		ID:             "priv-ns",
		Slug:           "vault-core",
		Kind:           tree.KindNamespace,
		OwnerPrincipal: owner,
		PublicRead:     false,
	})
	_ = ts.Upsert(tree.ResourceNode{
		ID:             "priv-sub",
		ParentID:       "pub-ns",
		Slug:           "restricted-keys",
		Kind:           tree.KindProject,
		OwnerPrincipal: owner,
		PublicRead:     false,
		Bindings:       []rbac.PolicyBinding{rbac.DenyRole("ext-visitors", rbac.ActionRead, false)},
	})
	_ = ts.Upsert(tree.ResourceNode{
		ID:             "priv-secret",
		ParentID:       "priv-sub",
		Slug:           "signing-pem",
		Kind:           tree.KindSecret,
		OwnerPrincipal: owner,
		PublicRead:     false,
	})
	_ = ts.Upsert(tree.ResourceNode{
		ID:             "partner-proj",
		ParentID:       "priv-ns",
		Slug:           "partner-sandbox",
		Kind:           tree.KindProject,
		OwnerPrincipal: owner,
		PublicRead:     false,
		Bindings:       []rbac.PolicyBinding{rbac.AllowPrincipal(partner, rbac.ActionRead)},
	})

	outCtx := engine.WithPrincipal(context.Background(), outsider, "req-out")

	// 1. Direct private node access without Read -> permission_denied_error
	_, err := eng.GetMetadata(outCtx, "priv-ns", "")
	assertDomainError(t, err, "permission_denied_error", "Direct GetMetadata on private namespace")

	_, err = eng.GetMetadata(outCtx, "priv-secret", "")
	assertDomainError(t, err, "permission_denied_error", "Direct GetMetadata on private secret")

	// 2. Scoped lookup inside unreadable parentScopeID with missing child -> permission_denied_error
	missingID := fmt.Sprintf("missing-%d", rand.IntN(99999))
	err = eng.CheckAccess(outCtx, missingID, rbac.ActionRead, "priv-ns")
	assertDomainError(t, err, "permission_denied_error", "Missing child inside unreadable priv-ns")

	_, err = eng.GetMetadata(outCtx, missingID, "priv-sub")
	assertDomainError(t, err, "permission_denied_error", "Missing child inside unreadable priv-sub")

	// 3. Scoped lookup inside unreadable parentScopeID with foreign existing ID -> permission_denied_error
	_, err = eng.GetMetadata(outCtx, "pub-ns", "priv-ns")
	assertDomainError(t, err, "permission_denied_error", "Foreign node under unreadable priv-ns")

	// 4. Scoped lookup inside READABLE parentScopeID with foreign private node -> resource_not_found_error
	_, err = eng.GetMetadata(outCtx, "priv-secret", "pub-ns")
	assertDomainError(t, err, "resource_not_found_error", "Foreign secret queried under readable pub-ns")

	// 5. Scoped lookup inside READABLE parentScopeID with missing ID -> resource_not_found_error
	err = eng.CheckAccess(outCtx, missingID, rbac.ActionRead, "pub-ns")
	assertDomainError(t, err, "resource_not_found_error", "Missing child under readable pub-ns")

	// 6. Path enumeration checks
	_, err = eng.GetMetadataByPath(outCtx, "/vault-core/ghost-proj/ghost-secret")
	assertDomainError(t, err, "permission_denied_error", "Missing deep path under private namespace")

	err = eng.CheckAccessByPath(outCtx, "/open-catalog/restricted-keys/nonexistent-key", rbac.ActionRead)
	assertDomainError(t, err, "permission_denied_error", "Missing child under restricted project")

	_, err = eng.GetMetadataByPath(outCtx, "/open-catalog/restricted-keys/signing-pem")
	assertDomainError(t, err, "permission_denied_error", "Existing secret under restricted project")

	_, err = eng.GetMetadataByPath(outCtx, "/open-catalog/missing-item")
	assertDomainError(t, err, "resource_not_found_error", "Missing item under readable open-catalog")

	_, err = eng.GetMetadataByPath(outCtx, "/nonexistent-root/item")
	assertDomainError(t, err, "resource_not_found_error", "Missing top-level root segment")

	if ar.CountByErrorCode("permission_denied_error") < 6 {
		t.Fatalf("expected audit recorder to capture denied probes, got count=%d", ar.CountByErrorCode("permission_denied_error"))
	}

	// Partner can read /vault-core/partner-sandbox and gets resource_not_found_error inside it, but permission_denied_error on sibling
	pCtx := engine.WithPrincipal(context.Background(), partner, "req-partner")
	meta, err := eng.GetMetadataByPath(pCtx, "/vault-core/partner-sandbox")
	if err != nil || meta.ID != "partner-proj" {
		t.Fatalf("Partner expected access to /vault-core/partner-sandbox, got meta=%+v err=%v", meta, err)
	}
	_, err = eng.GetMetadataByPath(pCtx, "/vault-core/partner-sandbox/missing-secret")
	assertDomainError(t, err, "resource_not_found_error", "Missing child inside partner's readable project")
	_, err = eng.GetMetadataByPath(pCtx, "/vault-core/other-hidden-project")
	assertDomainError(t, err, "permission_denied_error", "Partner probing sibling under unreadable /vault-core")
}

func TestSubtreeAndRoleCacheInvalidationWithoutDeadlock(t *testing.T) {
	runWithDeadline(t, 2500*time.Millisecond, "SubtreeAndRoleCacheInvalidation", func() error {
		ts, _, pc, _, eng := buildTestStack()

		owner := "root-admin"
		oncallA := fmt.Sprintf("oncall-a-%d", rand.IntN(900)+100)
		oncallB := fmt.Sprintf("oncall-b-%d", rand.IntN(900)+100)
		viewer := fmt.Sprintf("viewer-%d", rand.IntN(900)+100)

		roleCode := fmt.Sprintf("sec-ops-%d", rand.IntN(900)+100)
		if _, err := eng.UpsertRole(roleCode, "Security Ops", []string{oncallA}); err != nil {
			return err
		}

		_ = ts.Upsert(tree.ResourceNode{
			ID:             "root-ws",
			Slug:           "infra",
			Kind:           tree.KindNamespace,
			OwnerPrincipal: owner,
			PublicRead:     true,
			Bindings:       []rbac.PolicyBinding{rbac.AllowRole(roleCode, rbac.ActionRead|rbac.ActionWrite|rbac.ActionRotate)},
		})
		_ = ts.Upsert(tree.ResourceNode{
			ID:             "region-proj",
			ParentID:       "root-ws",
			Slug:           "eu-central",
			Kind:           tree.KindProject,
			OwnerPrincipal: owner,
		})
		_ = ts.Upsert(tree.ResourceNode{
			ID:             "tier-proj",
			ParentID:       "region-proj",
			Slug:           "kms",
			Kind:           tree.KindProject,
			OwnerPrincipal: owner,
		})
		_ = ts.Upsert(tree.ResourceNode{
			ID:             "leaf-sec",
			ParentID:       "tier-proj",
			Slug:           "tls-private-key",
			Kind:           tree.KindSecret,
			OwnerPrincipal: owner,
		})

		ctxOwner := engine.WithPrincipal(context.Background(), owner, "req-own")
		ctxA := engine.WithPrincipal(context.Background(), oncallA, "req-a")
		ctxB := engine.WithPrincipal(context.Background(), oncallB, "req-b")
		ctxViewer := engine.WithPrincipal(context.Background(), viewer, "req-v")

		// Warm cache on deep leaf
		if err := eng.CheckAccess(ctxA, "leaf-sec", rbac.ActionRotate, ""); err != nil {
			return fmt.Errorf("oncallA initial Rotate failed: %w", err)
		}
		hitsBefore := pc.Hits()
		if err := eng.CheckAccess(ctxA, "leaf-sec", rbac.ActionRotate, ""); err != nil {
			return fmt.Errorf("oncallA cached Rotate failed: %w", err)
		}
		if pc.Hits() <= hitsBefore {
			return fmt.Errorf("expected cache hit counter to advance")
		}

		if err := eng.CheckAccess(ctxB, "leaf-sec", rbac.ActionRead, ""); err != nil {
			return fmt.Errorf("oncallB initial public Read failed: %w", err)
		}
		if err := eng.CheckAccess(ctxViewer, "leaf-sec", rbac.ActionRead, ""); err != nil {
			return fmt.Errorf("viewer initial public Read failed: %w", err)
		}

		// 1. UpdateRoleMembers (removes oncallA, adds oncallB) -> must NOT deadlock in RLock->Lock and must invalidate deep leaf!
		if _, err := eng.UpdateRoleMembers(roleCode, []string{oncallB}); err != nil {
			return fmt.Errorf("UpdateRoleMembers failed: %w", err)
		}

		if err := eng.CheckAccess(ctxA, "leaf-sec", rbac.ActionRotate, ""); !rbac.HasErrorCode(err, "permission_denied_error") {
			return fmt.Errorf("removed role member oncallA retained cached Rotate on leaf: err=%v", err)
		}
		if err := eng.CheckAccess(ctxB, "leaf-sec", rbac.ActionRotate, ""); err != nil {
			return fmt.Errorf("added role member oncallB did not gain Rotate on leaf: %w", err)
		}

		// 2. SetPublicRead(false) on root-ws -> must invalidate viewer's cached Read 3 levels down!
		if err := eng.SetPublicRead(ctxOwner, "root-ws", false); err != nil {
			return fmt.Errorf("SetPublicRead failed: %w", err)
		}
		if _, err := eng.GetMetadata(ctxViewer, "leaf-sec", ""); !rbac.HasErrorCode(err, "permission_denied_error") {
			return fmt.Errorf("viewer retained cached Read on deep leaf after root SetPublicRead(false): err=%v", err)
		}

		// 3. UpdateBindings on root-ws (triggers InvalidateSubtree across 4 levels) -> must NOT deadlock and must revoke Rotate immediately!
		if err := eng.UpdateBindings(ctxOwner, "root-ws", []rbac.PolicyBinding{
			rbac.AllowRole(roleCode, rbac.ActionRead),
			rbac.DenyRole(roleCode, rbac.ActionRotate, true),
		}); err != nil {
			return fmt.Errorf("UpdateBindings failed: %w", err)
		}
		if err := eng.CheckAccess(ctxB, "leaf-sec", rbac.ActionRotate, ""); !rbac.HasErrorCode(err, "permission_denied_error") {
			return fmt.Errorf("oncallB retained cached Rotate on leaf after root UpdateBindings: err=%v", err)
		}

		return nil
	})
}

func TestConcurrentReadersWritersAndSubtreeInvalidationStress(t *testing.T) {
	runWithDeadline(t, 5*time.Second, "ConcurrentStress", func() error {
		ts, _, _, _, eng := buildTestStack()

		owner := "stress-owner"
		workerAllowed := "stress-allowed"
		workerDenied := "stress-denied"

		if _, err := eng.UpsertRole("platform-ops", "Platform Ops", []string{workerAllowed}); err != nil {
			return err
		}

		_ = ts.Upsert(tree.ResourceNode{
			ID:             "st-root",
			Slug:           "fleet",
			Kind:           tree.KindNamespace,
			OwnerPrincipal: owner,
			Bindings:       []rbac.PolicyBinding{rbac.AllowRole("platform-ops", rbac.ActionRead|rbac.ActionWrite)},
		})
		_ = ts.Upsert(tree.ResourceNode{
			ID:             "st-mid",
			ParentID:       "st-root",
			Slug:           "prod",
			Kind:           tree.KindProject,
			OwnerPrincipal: owner,
		})
		_ = ts.Upsert(tree.ResourceNode{
			ID:             "st-leaf",
			ParentID:       "st-mid",
			Slug:           "db-password",
			Kind:           tree.KindSecret,
			OwnerPrincipal: owner,
		})

		ctxOwner := engine.WithPrincipal(context.Background(), owner, "req-stress-owner")
		ctxAllow := engine.WithPrincipal(context.Background(), workerAllowed, "req-stress-allow")
		ctxDeny := engine.WithPrincipal(context.Background(), workerDenied, "req-stress-deny")

		var wg sync.WaitGroup
		errCh := make(chan error, 64)

		for g := 0; g < 24; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for iter := 0; iter < 40; iter++ {
					switch id % 3 {
					case 0:
						if _, err := eng.GetMetadataByPath(ctxAllow, "/fleet/prod/db-password"); err != nil {
							errCh <- fmt.Errorf("allowed reader failed: %w", err)
							return
						}
					case 1:
						err := eng.CheckAccessByPath(ctxDeny, fmt.Sprintf("/fleet/prod/missing-%d", iter), rbac.ActionRead)
						if !rbac.HasErrorCode(err, "permission_denied_error") {
							errCh <- fmt.Errorf("denied probe expected permission_denied_error, got %v", err)
							return
						}
					case 2:
						if err := eng.UpdateBindings(ctxOwner, "st-root", []rbac.PolicyBinding{
							rbac.AllowRole("platform-ops", rbac.ActionRead|rbac.ActionWrite),
						}); err != nil {
							errCh <- fmt.Errorf("concurrent UpdateBindings failed: %w", err)
							return
						}
						if _, err := eng.UpdateRoleMembers("platform-ops", []string{workerAllowed}); err != nil {
							errCh <- fmt.Errorf("concurrent UpdateRoleMembers failed: %w", err)
							return
						}
					}
				}
			}(g)
		}

		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func TestHierarchyAndAuthDomainErrors(t *testing.T) {
	ts, _, _, _, eng := buildTestStack()

	_ = ts.Upsert(tree.ResourceNode{
		ID:             "leaf-only",
		Slug:           "api-token",
		Kind:           tree.KindSecret,
		OwnerPrincipal: "admin",
		PublicRead:     true,
	})

	// Unauthenticated context -> unauthenticated_principal_error
	_, err := eng.GetMetadata(context.Background(), "leaf-only", "")
	assertDomainError(t, err, "unauthenticated_principal_error", "Missing principal context")

	// Updating missing role -> role_not_found_error
	_, err = eng.UpdateRoleMembers("nonexistent-role", []string{"u1"})
	assertDomainError(t, err, "role_not_found_error", "Updating nonexistent role")

	// Adding child under secret -> invalid_hierarchy_error
	err = ts.Upsert(tree.ResourceNode{
		ID:             "illegal-sub",
		ParentID:       "leaf-only",
		Slug:           "sub",
		Kind:           tree.KindSecret,
		OwnerPrincipal: "admin",
	})
	assertDomainError(t, err, "invalid_hierarchy_error", "Attaching child under KindSecret")
}
