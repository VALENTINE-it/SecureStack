package httpapi

import (
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/store"
	"github.com/securestack/securestack/internal/tenant"
)

var slugRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{1,61}[a-z0-9])?$`)

func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if req.Name == "" || !slugRegex.MatchString(req.Slug) {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Valid name and slug are required")
		return
	}
	uid := getUserID(r.Context())
	org, err := s.store.CreateOrganization(r.Context(), uid, req.Name, req.Slug)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, org)
}

func (s *Server) handleListOrgs(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	orgs, total, err := s.store.ListOrganizationsForUser(r.Context(), getUserID(r.Context()), page, perPage)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writePaginated(w, orgs, page, perPage, total)
}

func (s *Server) handleGetOrg(w http.ResponseWriter, r *http.Request) {
	tCtx := getTenantCtx(r.Context())
	org, _, err := s.store.GetOrganizationForUser(r.Context(), tCtx.OrganizationID, tCtx.UserID)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, org)
}

func (s *Server) handleUpdateOrg(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name *string `json:"name"`
		Slug *string `json:"slug"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	if req.Slug != nil {
		lower := strings.ToLower(strings.TrimSpace(*req.Slug))
		if !slugRegex.MatchString(lower) {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Invalid organization slug")
			return
		}
		req.Slug = &lower
	}
	tCtx := getTenantCtx(r.Context())
	org, err := s.store.UpdateOrganization(r.Context(), tCtx.OrganizationID, req.Name, req.Slug)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, org)
}

func (s *Server) handleDeleteOrg(w http.ResponseWriter, r *http.Request) {
	tCtx := getTenantCtx(r.Context())
	if err := s.store.SoftDeleteOrganization(r.Context(), tCtx.OrganizationID); err != nil {
		mapStoreError(w, r, err)
		return
	}
	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		OrganizationID: &tCtx.OrganizationID,
		ActorUserID:    &tCtx.UserID,
		Action:         "org.soft_deleted",
		ResourceType:   "organization",
		ResourceID:     &tCtx.OrganizationID,
		IPAddress:      clientIP(r),
		UserAgent:      r.UserAgent(),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	tCtx := getTenantCtx(r.Context())
	members, total, err := s.store.ListMembers(r.Context(), tCtx.OrganizationID, page, perPage)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writePaginated(w, members, page, perPage, total)
}

func (s *Server) handleUpdateMemberRole(w http.ResponseWriter, r *http.Request) {
	targetID, ok := parseUUIDPath(r, "userId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Member not found")
		return
	}
	var req struct {
		Role tenant.Role `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	if !tenant.ValidRole(req.Role) {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Invalid role")
		return
	}
	tCtx := getTenantCtx(r.Context())
	members, _, err := s.store.ListMembers(r.Context(), tCtx.OrganizationID, 1, 500)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	var curRole tenant.Role
	found := false
	for _, m := range members {
		if m.UserID == targetID {
			curRole = m.Role
			found = true
			break
		}
	}
	if !found {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Member not found")
		return
	}
	if !tenant.CanManageRole(tCtx.Role, curRole, req.Role) {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Only an owner can assign or modify the owner role")
		return
	}
	updated, err := s.store.UpdateMemberRole(r.Context(), tCtx.OrganizationID, targetID, req.Role)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	targetID, ok := parseUUIDPath(r, "userId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Member not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	members, _, err := s.store.ListMembers(r.Context(), tCtx.OrganizationID, 1, 500)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	var curRole tenant.Role
	found := false
	for _, m := range members {
		if m.UserID == targetID {
			curRole = m.Role
			found = true
			break
		}
	}
	if !found {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Member not found")
		return
	}
	if curRole == tenant.RoleOwner && tCtx.Role != tenant.RoleOwner {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Only an owner can remove an owner")
		return
	}
	if err := s.store.RemoveMember(r.Context(), tCtx.OrganizationID, targetID); err != nil {
		mapStoreError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleCreateInvitation(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string      `json:"email"`
		Role  tenant.Role `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" || !strings.Contains(req.Email, "@") || !tenant.ValidRole(req.Role) {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Valid email and role are required")
		return
	}
	tCtx := getTenantCtx(r.Context())
	if req.Role == tenant.RoleOwner && tCtx.Role != tenant.RoleOwner {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Only an owner can invite an owner")
		return
	}
	rawToken, tokenHash, err := auth.GenerateOpaqueToken("ss_inv_")
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Token generation failed")
		return
	}
	inv, err := s.store.CreateInvitation(r.Context(), tCtx.OrganizationID, tCtx.UserID, req.Email, req.Role, tokenHash, time.Now().UTC().Add(7*24*time.Hour))
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":              inv.ID,
		"organization_id": inv.OrganizationID,
		"email":           inv.Email,
		"role":            inv.Role,
		"invite_token":    rawToken,
		"expires_at":      inv.ExpiresAt,
		"created_at":      inv.CreatedAt,
	})
}

func (s *Server) handleListInvitations(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	tCtx := getTenantCtx(r.Context())
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))
	items, total, err := s.store.ListInvitations(r.Context(), tCtx.OrganizationID, statusFilter, page, perPage)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writePaginated(w, items, page, perPage, total)
}

func (s *Server) handleRevokeInvitation(w http.ResponseWriter, r *http.Request) {
	invID, ok := parseUUIDPath(r, "invitationId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Invitation not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	if err := s.store.RevokeInvitation(r.Context(), tCtx.OrganizationID, invID, tCtx.Role); err != nil {
		mapStoreError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAcceptInvitation(w http.ResponseWriter, r *http.Request) {
	rawToken := strings.TrimSpace(r.PathValue("token"))
	if rawToken == "" {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Invitation not found")
		return
	}
	uid := getUserID(r.Context())
	u, err := s.store.GetUserByID(r.Context(), uid)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	orgID, role, err := s.store.AcceptInvitation(r.Context(), auth.HashToken(rawToken), uid, u.Email)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"organization_id": orgID,
		"role":            role,
	})
}
