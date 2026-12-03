package rbac

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

type RoleRecord struct {
	RoleID  string
	Code    string
	Title   string
	Members []string
}

type RoleDirectory struct {
	mu      sync.RWMutex
	seq     atomic.Uint64
	byCode  map[string]RoleRecord
}

func NewRoleDirectory() *RoleDirectory {
	return &RoleDirectory{
		byCode: make(map[string]RoleRecord),
	}
}

func NormalizeRoleCode(code string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(code))
	if trimmed == "" {
		return "", fmt.Errorf("role code must not be empty")
	}
	return trimmed, nil
}

func cleanMembers(members []string) []string {
	seen := make(map[string]struct{}, len(members))
	out := make([]string, 0, len(members))
	for _, m := range members {
		id := strings.TrimSpace(m)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func (d *RoleDirectory) UpsertRole(roleCode string, title string, members []string) (RoleRecord, []string, error) {
	norm, err := NormalizeRoleCode(roleCode)
	if err != nil {
		return RoleRecord{}, nil, err
	}

	cleaned := cleanMembers(members)
	d.mu.Lock()
	defer d.mu.Unlock()

	var prev []string
	roleID := ""
	if existing, ok := d.byCode[norm]; ok {
		roleID = existing.RoleID
		prev = slices.Clone(existing.Members)
	} else {
		n := d.seq.Add(1)
		roleID = fmt.Sprintf("role-uid-%06d", n)
	}

	display := strings.TrimSpace(title)
	if display == "" {
		display = norm
	}

	rec := RoleRecord{
		RoleID:  roleID,
		Code:    norm,
		Title:   display,
		Members: cleaned,
	}
	d.byCode[norm] = rec
	return cloneRole(rec), prev, nil
}

func (d *RoleDirectory) UpdateRoleMembers(roleCode string, members []string) (RoleRecord, []string, error) {
	norm, err := NormalizeRoleCode(roleCode)
	if err != nil {
		return RoleRecord{}, nil, err
	}

	cleaned := cleanMembers(members)
	d.mu.Lock()
	defer d.mu.Unlock()

	existing, ok := d.byCode[norm]
	if !ok {
		return RoleRecord{}, nil, RoleNotFound("role '%s' does not exist", roleCode)
	}

	prev := slices.Clone(existing.Members)
	existing.Members = cleaned
	d.byCode[norm] = existing
	return cloneRole(existing), prev, nil
}

func (d *RoleDirectory) FindRole(roleCode string) (RoleRecord, bool) {
	norm, err := NormalizeRoleCode(roleCode)
	if err != nil {
		return RoleRecord{}, false
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	rec, ok := d.byCode[norm]
	if !ok {
		return RoleRecord{}, false
	}
	return cloneRole(rec), true
}

func (d *RoleDirectory) RolesForPrincipal(principalID string) map[string]struct{} {
	pid := strings.TrimSpace(principalID)
	out := make(map[string]struct{})
	if pid == "" {
		return out
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	for code, rec := range d.byCode {
		if slices.Contains(rec.Members, pid) {
			out[code] = struct{}{}
		}
	}
	return out
}

func cloneRole(r RoleRecord) RoleRecord {
	return RoleRecord{
		RoleID:  r.RoleID,
		Code:    r.Code,
		Title:   r.Title,
		Members: slices.Clone(r.Members),
	}
}
