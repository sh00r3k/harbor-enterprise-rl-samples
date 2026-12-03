package tree

import (
	"fmt"
	"strings"
)

type PathResolution struct {
	Target                  *ResourceNode
	DeepestExistingAncestor *ResourceNode
	MatchedDepth            int
	TotalSegments           int
}

func splitSegments(resourcePath string) ([]string, error) {
	raw := strings.TrimSpace(resourcePath)
	if raw == "" {
		return nil, fmt.Errorf("resource path must not be empty")
	}

	parts := strings.Split(raw, "/")
	segments := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s != "" {
			segments = append(segments, s)
		}
	}
	if len(segments) == 0 {
		return nil, fmt.Errorf("resource path must contain at least one segment")
	}
	return segments, nil
}

func (s *TreeStore) ResolvePath(resourcePath string) (PathResolution, error) {
	segments, err := splitSegments(resourcePath)
	if err != nil {
		return PathResolution{}, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	var current *ResourceNode
	for idx, seg := range segments {
		parentID := ""
		if current != nil {
			parentID = current.ID
		}

		var matched *ResourceNode
		for _, cand := range s.nodes {
			if cand.ParentID == parentID && strings.EqualFold(cand.Slug, seg) {
				matched = cand
				break
			}
		}

		if matched == nil {
			return PathResolution{
				Target:                  nil,
				DeepestExistingAncestor: cloneNode(current),
				MatchedDepth:            idx,
				TotalSegments:           len(segments),
			}, nil
		}
		current = matched
	}

	var parentNode *ResourceNode
	if current != nil && current.ParentID != "" {
		parentNode = s.nodes[current.ParentID]
	}

	return PathResolution{
		Target:                  cloneNode(current),
		DeepestExistingAncestor: cloneNode(parentNode),
		MatchedDepth:            len(segments),
		TotalSegments:           len(segments),
	}, nil
}

func (s *TreeStore) FullPath(resourceID string) (string, error) {
	chain, err := s.AncestorChain(resourceID)
	if err != nil {
		return "", err
	}
	slugs := make([]string, 0, len(chain))
	for _, n := range chain {
		slugs = append(slugs, n.Slug)
	}
	return "/" + strings.Join(slugs, "/"), nil
}
