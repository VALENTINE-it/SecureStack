package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/githubapp"
	"github.com/securestack/securestack/internal/store"
)

const gitHubInstallStateTTL = 10 * time.Minute

func (s *Server) handleStartGitHubInstallation(w http.ResponseWriter, r *http.Request) {
	if s.githubApp == nil {
		writeError(w, r, http.StatusServiceUnavailable, "INTEGRATION_DISABLED", "GitHub App integration is not enabled")
		return
	}
	tCtx := getTenantCtx(r.Context())

	rawState, stateHash, err := auth.GenerateOpaqueToken("ss_ghs_")
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to issue installation state")
		return
	}
	expiresAt := time.Now().UTC().Add(gitHubInstallStateTTL)
	if err := s.store.CreateGitHubInstallState(r.Context(), tCtx.OrganizationID, tCtx.UserID, stateHash, expiresAt); err != nil {
		mapStoreError(w, r, err)
		return
	}

	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		OrganizationID: &tCtx.OrganizationID,
		ActorUserID:    &tCtx.UserID,
		Action:         "github.installation_started",
		ResourceType:   "github_installation",
		IPAddress:      clientIP(r),
		UserAgent:      r.UserAgent(),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"install_url": s.githubApp.InstallURL(rawState),
		"expires_at":  expiresAt,
	})
}

func (s *Server) handleGitHubInstallationCallback(w http.ResponseWriter, r *http.Request) {
	if s.githubApp == nil {
		writeError(w, r, http.StatusServiceUnavailable, "INTEGRATION_DISABLED", "GitHub App integration is not enabled")
		return
	}
	var req struct {
		State          string `json:"state"`
		InstallationID int64  `json:"installation_id"`
		Code           string `json:"code"`
		SetupAction    string `json:"setup_action"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	req.State = strings.TrimSpace(req.State)
	req.Code = strings.TrimSpace(req.Code)
	req.SetupAction = strings.ToLower(strings.TrimSpace(req.SetupAction))

	if req.SetupAction == "request" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "GitHub installation requires organization owner approval on GitHub before connecting")
		return
	}
	if req.State == "" || req.InstallationID <= 0 || req.Code == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "state, installation_id, and code are required")
		return
	}

	tCtx := getTenantCtx(r.Context())

	// Single-use CSRF state validation MUST execute before any external GitHub API calls.
	if err := s.store.ConsumeGitHubInstallState(r.Context(), tCtx.OrganizationID, tCtx.UserID, auth.HashToken(req.State)); err != nil {
		mapStoreError(w, r, err)
		return
	}

	userTok, err := s.githubApp.ExchangeOAuthCode(r.Context(), req.Code)
	if err != nil {
		if errors.Is(err, githubapp.ErrOAuthExchangeFailed) {
			writeError(w, r, http.StatusUnauthorized, "GITHUB_OAUTH_FAILED", "GitHub OAuth authorization code could not be verified")
			return
		}
		writeError(w, r, http.StatusBadGateway, "GITHUB_UPSTREAM_ERROR", "Unable to communicate with GitHub OAuth service")
		return
	}
	defer clear(userTok)

	ghUser, err := s.githubApp.GetAuthenticatedUser(r.Context(), userTok)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "GITHUB_UPSTREAM_ERROR", "Unable to verify GitHub user identity")
		return
	}

	authorized, err := s.githubApp.VerifyUserInstallation(r.Context(), userTok, req.InstallationID)
	clear(userTok)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "GITHUB_UPSTREAM_ERROR", "Unable to verify user access to GitHub installation")
		return
	}
	if !authorized {
		_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
			OrganizationID: &tCtx.OrganizationID,
			ActorUserID:    &tCtx.UserID,
			Action:         "github.installation_verification_denied",
			ResourceType:   "github_installation",
			IPAddress:      clientIP(r),
			UserAgent:      r.UserAgent(),
			Metadata: map[string]any{
				"github_installation_id": req.InstallationID,
				"github_user_id":         ghUser.ID,
				"github_user_login":      ghUser.Login,
			},
		})
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Authenticated GitHub user does not control the requested installation")
		return
	}

	ghInst, err := s.githubApp.GetInstallation(r.Context(), req.InstallationID)
	if err != nil {
		if errors.Is(err, githubapp.ErrInstallationNotFound) {
			writeError(w, r, http.StatusNotFound, "NOT_FOUND", "GitHub installation not found")
			return
		}
		writeError(w, r, http.StatusBadGateway, "GITHUB_UPSTREAM_ERROR", "Unable to fetch GitHub installation details")
		return
	}
	if ghInst.SuspendedAt != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "GitHub installation is currently suspended")
		return
	}

	instID := uuid.New()
	created, err := s.store.AssociateGitHubInstallation(r.Context(), store.GitHubInstallation{
		ID:                   instID,
		OrganizationID:       tCtx.OrganizationID,
		GitHubInstallationID: ghInst.ID,
		AccountID:            ghInst.Account.ID,
		AccountLogin:         ghInst.Account.Login,
		AccountType:          ghInst.Account.Type,
		RepositorySelection:  ghInst.RepositorySelection,
		Permissions:          ghInst.Permissions,
		ConnectedByUserID:    &tCtx.UserID,
		SuspendedAt:          ghInst.SuspendedAt,
	}, store.AuditEntry{
		OrganizationID: &tCtx.OrganizationID,
		ActorUserID:    &tCtx.UserID,
		Action:         "github.installation_connected",
		ResourceType:   "github_installation",
		IPAddress:      clientIP(r),
		UserAgent:      r.UserAgent(),
		Metadata: map[string]any{
			"github_installation_id": ghInst.ID,
			"account_login":          ghInst.Account.Login,
			"account_type":           ghInst.Account.Type,
			"github_user_login":      ghUser.Login,
		},
	})
	if err != nil {
		mapStoreError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, created)
}

func (s *Server) handleListGitHubInstallations(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	tCtx := getTenantCtx(r.Context())
	items, total, err := s.store.ListGitHubInstallations(r.Context(), tCtx.OrganizationID, page, perPage)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writePaginated(w, items, page, perPage, total)
}

func (s *Server) handleDeleteGitHubInstallation(w http.ResponseWriter, r *http.Request) {
	if s.githubApp == nil {
		writeError(w, r, http.StatusServiceUnavailable, "INTEGRATION_DISABLED", "GitHub App integration is not enabled")
		return
	}
	instID, ok := parseUUIDPath(r, "installationId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "GitHub installation not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	inst, err := s.store.GetGitHubInstallation(r.Context(), tCtx.OrganizationID, instID)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}

	if err := s.githubApp.DeleteInstallation(r.Context(), inst.GitHubInstallationID); err != nil {
		writeError(w, r, http.StatusBadGateway, "GITHUB_UPSTREAM_ERROR", "Unable to uninstall GitHub App installation on GitHub")
		return
	}

	if err := s.store.DeactivateGitHubInstallation(r.Context(), tCtx.OrganizationID, instID, store.AuditEntry{
		OrganizationID: &tCtx.OrganizationID,
		ActorUserID:    &tCtx.UserID,
		Action:         "github.installation_uninstalled",
		ResourceType:   "github_installation",
		ResourceID:     &inst.ID,
		IPAddress:      clientIP(r),
		UserAgent:      r.UserAgent(),
		Metadata: map[string]any{
			"github_installation_id": inst.GitHubInstallationID,
			"account_login":          inst.AccountLogin,
		},
	}); err != nil {
		mapStoreError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
