package rbac

import (
	"errors"
	"fmt"
	"strings"
)

type ActionMask uint16

const (
	ActionNone   ActionMask = 0
	ActionRead   ActionMask = 1 << 0
	ActionWrite  ActionMask = 1 << 1
	ActionRotate ActionMask = 1 << 2
	ActionAdmin  ActionMask = 1 << 3
	ActionAll    ActionMask = ActionRead | ActionWrite | ActionRotate | ActionAdmin
)

func (m ActionMask) HasAll(required ActionMask) bool {
	return (m & required) == required
}

type Effect uint8

const (
	EffectAllow Effect = 1
	EffectDeny  Effect = 2
)

type SubjectKind uint8

const (
	SubjectPrincipal SubjectKind = 1
	SubjectRole      SubjectKind = 2
)

type PolicyBinding struct {
	SubjectKind       SubjectKind
	SubjectKey        string
	Effect            Effect
	Actions           ActionMask
	EnforceDownstream bool
}

func AllowPrincipal(principalID string, actions ActionMask) PolicyBinding {
	return PolicyBinding{
		SubjectKind:       SubjectPrincipal,
		SubjectKey:        strings.TrimSpace(principalID),
		Effect:            EffectAllow,
		Actions:           actions,
		EnforceDownstream: false,
	}
}

func DenyPrincipal(principalID string, actions ActionMask, enforceDownstream bool) PolicyBinding {
	return PolicyBinding{
		SubjectKind:       SubjectPrincipal,
		SubjectKey:        strings.TrimSpace(principalID),
		Effect:            EffectDeny,
		Actions:           actions,
		EnforceDownstream: enforceDownstream,
	}
}

func AllowRole(roleCode string, actions ActionMask) PolicyBinding {
	return PolicyBinding{
		SubjectKind:       SubjectRole,
		SubjectKey:        strings.TrimSpace(roleCode),
		Effect:            EffectAllow,
		Actions:           actions,
		EnforceDownstream: false,
	}
}

func DenyRole(roleCode string, actions ActionMask, enforceDownstream bool) PolicyBinding {
	return PolicyBinding{
		SubjectKind:       SubjectRole,
		SubjectKey:        strings.TrimSpace(roleCode),
		Effect:            EffectDeny,
		Actions:           actions,
		EnforceDownstream: enforceDownstream,
	}
}

const (
	ErrCodePermissionDenied         = "permission_denied_error"
	ErrCodeResourceNotFound         = "resource_not_found_error"
	ErrCodeInvalidHierarchy         = "invalid_hierarchy_error"
	ErrCodeRoleNotFound             = "role_not_found_error"
	ErrCodeUnauthenticatedPrincipal = "unauthenticated_principal_error"
)

type DomainError struct {
	Code    string
	Message string
}

func (e *DomainError) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func NewDomainError(code string, format string, args ...any) *DomainError {
	return &DomainError{
		Code:    code,
		Message: fmt.Sprintf(format, args...),
	}
}

func PermissionDenied(format string, args ...any) error {
	return NewDomainError(ErrCodePermissionDenied, format, args...)
}

func ResourceNotFound(format string, args ...any) error {
	return NewDomainError(ErrCodeResourceNotFound, format, args...)
}

func InvalidHierarchy(format string, args ...any) error {
	return NewDomainError(ErrCodeInvalidHierarchy, format, args...)
}

func RoleNotFound(format string, args ...any) error {
	return NewDomainError(ErrCodeRoleNotFound, format, args...)
}

func UnauthenticatedPrincipal() error {
	return NewDomainError(ErrCodeUnauthenticatedPrincipal, "caller principal is missing or empty")
}

func HasErrorCode(err error, expectedCode string) bool {
	if err == nil {
		return false
	}
	var domErr *DomainError
	if errors.As(err, &domErr) {
		return domErr.Code == expectedCode
	}
	return false
}
