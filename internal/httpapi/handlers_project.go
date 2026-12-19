package httpapi

import (
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/netguard"
	"github.com/securestack/securestack/internal/store"
)

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name            string  `json:"name"`
		Slug            string  `json:"slug"`
		SourceType      string  `json:"source_type"`
		RepositoryURL   *string `json:"repository_url"`
		DefaultBranch   *string `json:"default_branch"`
		RepositoryToken *string `json:"repository_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if req.Name == "" || !slugRegex.MatchString(req.Slug) {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Valid project name and slug are required")
		return
	}
	if req.SourceType != "git_url" && req.SourceType != "archive_upload" && req.SourceType != "website" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "source_type must be git_url, archive_upload, or website")
		return
	}

	branch := "main"
	if req.DefaultBranch != nil && strings.TrimSpace(*req.DefaultBranch) != "" {
		branch = strings.TrimSpace(*req.DefaultBranch)
	}
	if err := netguard.ValidateBranchRef(branch); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
		return
	}

	tCtx := getTenantCtx(r.Context())
	proj := store.Project{
		ID:             uuid.New(),
		OrganizationID: tCtx.OrganizationID,
		Name:           req.Name,
		Slug:           req.Slug,
		SourceType:     req.SourceType,
		DefaultBranch:  branch,
	}

	if req.SourceType == "git_url" {
		if req.RepositoryURL == nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "repository_url is required for git_url projects")
			return
		}
		trimmedURL := strings.TrimSpace(*req.RepositoryURL)
		if _, err := netguard.ValidateRepositoryURL(trimmedURL); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
			return
		}
		proj.RepositoryURL = &trimmedURL
		if req.RepositoryToken != nil && strings.TrimSpace(*req.RepositoryToken) != "" && s.credCipher != nil {
			rawPAT := []byte(strings.TrimSpace(*req.RepositoryToken))
			defer clear(rawPAT)
			ct, nonce, ver, err := s.credCipher.Encrypt(tCtx.OrganizationID, proj.ID, rawPAT)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Credential encryption failed")
				return
			}
			proj.EncryptedCredential = ct
			proj.CredentialNonce = nonce
			proj.CredentialKeyVersion = &ver
		}
	}

	created, err := s.store.CreateProject(r.Context(), proj)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	if created.ID != proj.ID {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Project ID persistence mismatch")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	tCtx := getTenantCtx(r.Context())
	items, total, err := s.store.ListProjects(r.Context(), tCtx.OrganizationID, r.URL.Query().Get("search"), page, perPage)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writePaginated(w, items, page, perPage, total)
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	projID, ok := parseUUIDPath(r, "projectId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Project not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	proj, err := s.store.GetProject(r.Context(), tCtx.OrganizationID, projID)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, proj)
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	projID, ok := parseUUIDPath(r, "projectId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Project not found")
		return
	}
	var req struct {
		Name            *string `json:"name"`
		DefaultBranch   *string `json:"default_branch"`
		RepositoryURL   *string `json:"repository_url"`
		RepositoryToken *string `json:"repository_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	if req.DefaultBranch != nil {
		if err := netguard.ValidateBranchRef(*req.DefaultBranch); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
			return
		}
	}
	if req.RepositoryURL != nil {
		if _, err := netguard.ValidateRepositoryURL(*req.RepositoryURL); err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
			return
		}
	}

	tCtx := getTenantCtx(r.Context())
	var clearToken bool
	var encCred, nonce []byte
	var keyVer *int
	if req.RepositoryToken != nil {
		trimmed := strings.TrimSpace(*req.RepositoryToken)
		if trimmed == "" {
			clearToken = true
		} else if s.credCipher != nil {
			rawPAT := []byte(trimmed)
			defer clear(rawPAT)
			ct, nc, ver, err := s.credCipher.Encrypt(tCtx.OrganizationID, projID, rawPAT)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Credential encryption failed")
				return
			}
			encCred, nonce, keyVer = ct, nc, &ver
		}
	}

	updated, err := s.store.UpdateProject(r.Context(), tCtx.OrganizationID, projID, req.Name, req.DefaultBranch, req.RepositoryURL, clearToken, encCred, nonce, keyVer)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	projID, ok := parseUUIDPath(r, "projectId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Project not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	if err := s.store.SoftDeleteProject(r.Context(), tCtx.OrganizationID, projID); err != nil {
		mapStoreError(w, r, err)
		return
	}
	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		OrganizationID: &tCtx.OrganizationID,
		ActorUserID:    &tCtx.UserID,
		Action:         "project.soft_deleted",
		ResourceType:   "project",
		ResourceID:     &projID,
		IPAddress:      clientIP(r),
		UserAgent:      r.UserAgent(),
	})
	w.WriteHeader(http.StatusNoContent)
}
