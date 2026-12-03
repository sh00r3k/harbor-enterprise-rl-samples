package tree

import (
	"slices"
	"strings"
	"sync"
	"time"

	"secretgate/internal/rbac"
)

type ResourceKind string

const (
	KindNamespace ResourceKind = "namespace"
	KindProject   ResourceKind = "project"
	KindSecret    ResourceKind = "secret"
)

type ResourceNode struct {
	ID             string
	ParentID       string
	Slug           string
	Kind           ResourceKind
	OwnerPrincipal string
	PublicRead     bool
	Bindings       []rbac.PolicyBinding
	CreatedAt      time.Time
}

type TreeStore struct {
	mu    sync.RWMutex
	nodes map[string]*ResourceNode
}

func NewTreeStore() *TreeStore {
	return &TreeStore{
		nodes: make(map[string]*ResourceNode),
	}
}

func (s *TreeStore) Upsert(node ResourceNode) error {
	id := strings.TrimSpace(node.ID)
	slug := strings.TrimSpace(node.Slug)
	if id == "" || slug == "" || strings.Contains(slug, "/") {
		return rbac.InvalidHierarchy("resource id and slug must be non-empty and slug cannot contain '/'")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	parentID := strings.TrimSpace(node.ParentID)
	if parentID != "" {
		if parentID == id {
			return rbac.InvalidHierarchy("resource '%s' cannot be its own parent", id)
		}
		parent, ok := s.nodes[parentID]
		if !ok {
			return rbac.InvalidHierarchy("parent resource '%s' does not exist", parentID)
		}
		if parent.Kind == KindSecret {
			return rbac.InvalidHierarchy("secret resource '%s' cannot contain child resources", parentID)
		}
		if err := s.ensureNoCycleLocked(id, parentID); err != nil {
			return err
		}
	}

	created := node.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
	}

	cp := &ResourceNode{
		ID:             id,
		ParentID:       parentID,
		Slug:           slug,
		Kind:           node.Kind,
		OwnerPrincipal: strings.TrimSpace(node.OwnerPrincipal),
		PublicRead:     node.PublicRead,
		Bindings:       slices.Clone(node.Bindings),
		CreatedAt:      created,
	}
	s.nodes[id] = cp
	return nil
}

func (s *TreeStore) Get(resourceID string) (*ResourceNode, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	n, ok := s.nodes[strings.TrimSpace(resourceID)]
	if !ok {
		return nil, false
	}
	return cloneNode(n), true
}

func (s *TreeStore) AncestorChain(resourceID string) ([]*ResourceNode, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cur, ok := s.nodes[strings.TrimSpace(resourceID)]
	if !ok {
		return nil, rbac.ResourceNotFound("resource '%s' was not found", resourceID)
	}

	chain := make([]*ResourceNode, 0, 8)
	visited := make(map[string]struct{}, 8)

	for cur != nil {
		if _, dup := visited[cur.ID]; dup {
			return nil, rbac.InvalidHierarchy("cycle detected while traversing ancestors of '%s'", resourceID)
		}
		visited[cur.ID] = struct{}{}
		chain = append(chain, cloneNode(cur))

		if cur.ParentID == "" {
			break
		}
		next, exists := s.nodes[cur.ParentID]
		if !exists {
			return nil, rbac.InvalidHierarchy("broken parent link '%s' from '%s'", cur.ParentID, cur.ID)
		}
		cur = next
	}

	slices.Reverse(chain)
	return chain, nil
}

func (s *TreeStore) ChildrenIDs(parentID string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var children []string
	for _, n := range s.nodes {
		if n.ParentID == parentID {
			children = append(children, n.ID)
		}
	}
	slices.Sort(children)
	return children
}

func (s *TreeStore) SubtreeIDs(rootID string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	startID := strings.TrimSpace(rootID)
	if _, ok := s.nodes[startID]; !ok {
		return nil
	}

	visited := map[string]struct{}{startID: {}}
	queue := []string{startID}
	result := []string{startID}

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, cand := range s.nodes {
			if cand.ParentID == curr {
				if _, seen := visited[cand.ID]; !seen {
					visited[cand.ID] = struct{}{}
					queue = append(queue, cand.ID)
					result = append(result, cand.ID)
				}
			}
		}
	}
	slices.Sort(result)
	return result
}

func (s *TreeStore) NodesReferencingRole(roleCode string) []string {
	norm, err := rbac.NormalizeRoleCode(roleCode)
	if err != nil {
		return nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []string
	for _, n := range s.nodes {
		for _, b := range n.Bindings {
			if b.SubjectKind == rbac.SubjectRole && strings.EqualFold(strings.TrimSpace(b.SubjectKey), norm) {
				out = append(out, n.ID)
				break
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *TreeStore) SetBindings(resourceID string, bindings []rbac.PolicyBinding) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	n, ok := s.nodes[strings.TrimSpace(resourceID)]
	if !ok {
		return rbac.ResourceNotFound("resource '%s' was not found", resourceID)
	}
	n.Bindings = slices.Clone(bindings)
	return nil
}

func (s *TreeStore) SetPublicRead(resourceID string, publicRead bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	n, ok := s.nodes[strings.TrimSpace(resourceID)]
	if !ok {
		return rbac.ResourceNotFound("resource '%s' was not found", resourceID)
	}
	n.PublicRead = publicRead
	return nil
}

func (s *TreeStore) ensureNoCycleLocked(movingID string, candidateParentID string) error {
	seen := map[string]struct{}{movingID: {}}
	cur := candidateParentID
	for cur != "" {
		if _, dup := seen[cur]; dup {
			return rbac.InvalidHierarchy("assigning parent '%s' to '%s' creates a cycle", candidateParentID, movingID)
		}
		seen[cur] = struct{}{}
		node, ok := s.nodes[cur]
		if !ok {
			break
		}
		cur = node.ParentID
	}
	return nil
}

func cloneNode(src *ResourceNode) *ResourceNode {
	if src == nil {
		return nil
	}
	return &ResourceNode{
		ID:             src.ID,
		ParentID:       src.ParentID,
		Slug:           src.Slug,
		Kind:           src.Kind,
		OwnerPrincipal: src.OwnerPrincipal,
		PublicRead:     src.PublicRead,
		Bindings:       slices.Clone(src.Bindings),
		CreatedAt:      src.CreatedAt,
	}
}
