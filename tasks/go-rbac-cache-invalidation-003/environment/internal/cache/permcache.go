package cache

import (
	"strings"
	"sync"

	"secretgate/internal/rbac"
)

type CacheKey struct {
	PrincipalID string
	ResourceID  string
}

type PermissionCache struct {
	mu        sync.RWMutex
	entries   map[CacheKey]rbac.ActionMask
	roleIndex map[string]map[CacheKey]struct{}
	hits      uint64
	misses    uint64
}

func NewPermissionCache() *PermissionCache {
	return &PermissionCache{
		entries:   make(map[CacheKey]rbac.ActionMask),
		roleIndex: make(map[string]map[CacheKey]struct{}),
	}
}

func (c *PermissionCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}

func (c *PermissionCache) Hits() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hits
}

func (c *PermissionCache) Misses() uint64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.misses
}

func (c *PermissionCache) Get(principalID string, resourceID string) (rbac.ActionMask, bool) {
	key := CacheKey{
		PrincipalID: strings.TrimSpace(principalID),
		ResourceID:  strings.TrimSpace(resourceID),
	}

	c.mu.RLock()
	mask, ok := c.entries[key]
	if ok {
		c.hits++
		c.mu.RUnlock()
		return mask, true
	}
	c.misses++
	c.mu.RUnlock()
	return rbac.ActionNone, false
}

func (c *PermissionCache) Store(principalID string, resourceID string, actions rbac.ActionMask, roles []string) {
	key := CacheKey{
		PrincipalID: strings.TrimSpace(principalID),
		ResourceID:  strings.TrimSpace(resourceID),
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries[key] = actions
	for _, role := range roles {
		r := strings.TrimSpace(role)
		if r == "" {
			continue
		}
		bucket, ok := c.roleIndex[r]
		if !ok {
			bucket = make(map[CacheKey]struct{})
			c.roleIndex[r] = bucket
		}
		bucket[key] = struct{}{}
	}
}

func (c *PermissionCache) InvalidateResource(resourceID string) {
	rid := strings.TrimSpace(resourceID)
	c.mu.Lock()
	defer c.mu.Unlock()

	for k := range c.entries {
		if k.ResourceID == rid {
			delete(c.entries, k)
		}
	}
}

func (c *PermissionCache) InvalidateResources(resourceIDs []string) {
	if len(resourceIDs) == 0 {
		return
	}
	set := make(map[string]struct{}, len(resourceIDs))
	for _, id := range resourceIDs {
		set[strings.TrimSpace(id)] = struct{}{}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for k := range c.entries {
		if _, match := set[k.ResourceID]; match {
			delete(c.entries, k)
		}
	}
}

func (c *PermissionCache) InvalidateSubtree(rootID string, childrenLookup func(parentID string) []string) {
	rid := strings.TrimSpace(rootID)
	if rid == "" {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for k := range c.entries {
		if k.ResourceID == rid {
			delete(c.entries, k)
		}
	}

	if childrenLookup != nil {
		for _, childID := range childrenLookup(rid) {
			c.InvalidateSubtree(childID, childrenLookup)
		}
	}
}

func (c *PermissionCache) InvalidatePrincipals(principalIDs []string) {
	if len(principalIDs) == 0 {
		return
	}
	set := make(map[string]struct{}, len(principalIDs))
	for _, pid := range principalIDs {
		trimmed := strings.TrimSpace(pid)
		if trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	for k := range c.entries {
		if _, match := set[k.PrincipalID]; match {
			delete(c.entries, k)
		}
	}
}

func (c *PermissionCache) InvalidateRole(roleCode string) {
	trimmed := strings.TrimSpace(roleCode)
	if trimmed == "" {
		return
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	bucket, ok := c.roleIndex[trimmed]
	if !ok {
		return
	}
	for k := range bucket {
		c.InvalidateResource(k.ResourceID)
	}
	delete(c.roleIndex, trimmed)
}

func (c *PermissionCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
	clear(c.roleIndex)
}
