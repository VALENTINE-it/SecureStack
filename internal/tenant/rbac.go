package tenant

import (
	"slices"

	"github.com/google/uuid"
)

// Role represents a user's RBAC role inside one organization.
type Role string

const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
	RoleViewer Role = "viewer"
)

// ValidRole returns true if role is one of the 4 canonical RBAC roles.
func ValidRole(r Role) bool {
	switch r {
	case RoleOwner, RoleAdmin, RoleMember, RoleViewer:
		return true
	default:
		return false
	}
}

// Context holds the verified caller identity and active organization membership.
type Context struct {
	UserID         uuid.UUID
	OrganizationID uuid.UUID
	Role           Role
}

// Allows checks whether Role is included in allowedRoles.
func (r Role) Allows(allowedRoles ...Role) bool {
	return slices.Contains(allowedRoles, r)
}

// CanAssignRole enforces the Section 3 RBAC rule: only owner may assign or modify owner.
func CanManageRole(actor Role, targetCurrent Role, targetNext Role) bool {
	if !actor.Allows(RoleOwner, RoleAdmin) {
		return false
	}
	if actor != RoleOwner && (targetCurrent == RoleOwner || targetNext == RoleOwner) {
		return false
	}
	return true
}
