package engine

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"

	"secretgate/internal/rbac"
)

type callerKeyType struct{}

type callerIdentity struct {
	principalID string
	requestID   string
}

var reqSeq atomic.Uint64

func WithPrincipal(ctx context.Context, principalID string, requestID string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	reqID := strings.TrimSpace(requestID)
	if reqID == "" {
		reqID = fmt.Sprintf("req-%06d", reqSeq.Add(1))
	}
	return context.WithValue(ctx, callerKeyType{}, callerIdentity{
		principalID: strings.TrimSpace(principalID),
		requestID:   reqID,
	})
}

func RequirePrincipal(ctx context.Context) (string, string, error) {
	if ctx == nil {
		return "", "", rbac.UnauthenticatedPrincipal()
	}
	val, ok := ctx.Value(callerKeyType{}).(callerIdentity)
	if !ok || val.principalID == "" {
		return "", "", rbac.UnauthenticatedPrincipal()
	}
	return val.principalID, val.requestID, nil
}
