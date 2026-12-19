package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/advisory"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/githubapp"
	"github.com/securestack/securestack/internal/scanner/dast"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
	"github.com/securestack/securestack/internal/tenant"
	"github.com/securestack/securestack/internal/worker"
)

const RefreshCookieName = "ss_refresh_token"

type Server struct {
	store          store.Store
	blobs          storage.BlobStore
	jwt            *auth.Keyring
	credCipher     *auth.CredentialCipher
	githubApp      githubapp.InstallationClient
	scanRunner     *worker.Runner
	dastEnabled    bool
	dastVerifier   *dast.Verifier
	inlineWait     time.Duration
	logger         *slog.Logger
	frontendOrigin string
	cookieSecure   bool
	maxOrgActive   int
	limiter        *rateLimiter
}

func NewServer(
	st store.Store,
	blobs storage.BlobStore,
	jwt *auth.Keyring,
	credCipher *auth.CredentialCipher,
	logger *slog.Logger,
	frontendOrigin string,
	cookieSecure bool,
) *Server {
	return &Server{
		store:          st,
		blobs:          blobs,
		jwt:            jwt,
		credCipher:     credCipher,
		inlineWait:     20 * time.Second,
		logger:         logger,
		frontendOrigin: strings.TrimRight(frontendOrigin, "/"),
		cookieSecure:   cookieSecure,
		maxOrgActive:   3,
		limiter:        newRateLimiter(),
	}
}

// SetGitHubApp configures the GitHub App installation client (Stage A).
func (s *Server) SetGitHubApp(client githubapp.InstallationClient) {
	s.githubApp = client
}

// SetScanRunner configures an inline scanner runner so scans execute immediately on trigger.
func (s *Server) SetScanRunner(runner *worker.Runner) {
	s.scanRunner = runner
}

// SetDASTEnabled enables or disables authorized passive website scanning endpoints.
func (s *Server) SetDASTEnabled(enabled bool) {
	s.dastEnabled = enabled
}

// SetDASTVerifier overrides the domain ownership verifier (used for deterministic tests).
func (s *Server) SetDASTVerifier(v *dast.Verifier) {
	s.dastVerifier = v
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Health & Readiness
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("GET /api/v1/ready", s.handleReady)

	// Auth (Public + Cookie CSRF)
	mux.Handle("POST /api/v1/auth/register", s.limit("auth_pub", 10, time.Minute, http.HandlerFunc(s.handleRegister)))
	mux.Handle("POST /api/v1/auth/login", s.limit("auth_pub", 10, time.Minute, http.HandlerFunc(s.handleLogin)))
	mux.Handle("POST /api/v1/auth/refresh", s.limit("auth_refresh", 30, time.Minute, s.requireCSRF(http.HandlerFunc(s.handleRefresh))))
	mux.Handle("POST /api/v1/auth/logout", s.requireCSRF(http.HandlerFunc(s.handleLogout)))
	mux.Handle("POST /api/v1/auth/password-reset/confirm", s.limit("pw_reset", 5, time.Minute, http.HandlerFunc(s.handlePasswordResetConfirm)))

	// Auth (Authenticated)
	mux.Handle("GET /api/v1/auth/me", s.requireAuth(http.HandlerFunc(s.handleMe)))
	mux.Handle("POST /api/v1/auth/password/change", s.requireAuth(s.limit("pw_change", 5, time.Minute, http.HandlerFunc(s.handlePasswordChange))))

	// Invitations accept (Authenticated)
	mux.Handle("POST /api/v1/invitations/{token}/accept", s.requireAuth(s.limit("invite_accept", 10, time.Minute, http.HandlerFunc(s.handleAcceptInvitation))))

	// Organizations
	mux.Handle("POST /api/v1/orgs", s.requireAuth(http.HandlerFunc(s.handleCreateOrg)))
	mux.Handle("GET /api/v1/orgs", s.requireAuth(http.HandlerFunc(s.handleListOrgs)))
	mux.Handle("GET /api/v1/orgs/{orgId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleGetOrg)))
	mux.Handle("PATCH /api/v1/orgs/{orgId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleUpdateOrg)))
	mux.Handle("DELETE /api/v1/orgs/{orgId}", s.requireOrgRole(tenant.RoleOwner)(http.HandlerFunc(s.handleDeleteOrg)))

	// Members & Invitations
	mux.Handle("GET /api/v1/orgs/{orgId}/members", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleListMembers)))
	mux.Handle("PATCH /api/v1/orgs/{orgId}/members/{userId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleUpdateMemberRole)))
	mux.Handle("DELETE /api/v1/orgs/{orgId}/members/{userId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleRemoveMember)))
	mux.Handle("POST /api/v1/orgs/{orgId}/invitations", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleCreateInvitation)))
	mux.Handle("GET /api/v1/orgs/{orgId}/invitations", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleListInvitations)))
	mux.Handle("DELETE /api/v1/orgs/{orgId}/invitations/{invitationId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleRevokeInvitation)))

	// Projects
	mux.Handle("POST /api/v1/orgs/{orgId}/projects", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleCreateProject)))
	mux.Handle("GET /api/v1/orgs/{orgId}/projects", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleListProjects)))
	mux.Handle("GET /api/v1/orgs/{orgId}/projects/{projectId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleGetProject)))
	mux.Handle("PATCH /api/v1/orgs/{orgId}/projects/{projectId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleUpdateProject)))
	mux.Handle("DELETE /api/v1/orgs/{orgId}/projects/{projectId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleDeleteProject)))

	// Scans
	mux.Handle("POST /api/v1/orgs/{orgId}/projects/{projectId}/scans", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember)(s.limit("scan_trigger", 20, time.Minute, http.HandlerFunc(s.handleCreateGitScan))))
	mux.Handle("POST /api/v1/orgs/{orgId}/projects/{projectId}/scans/upload", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember)(s.limit("scan_trigger", 20, time.Minute, http.HandlerFunc(s.handleUploadArchiveScan))))
	mux.Handle("GET /api/v1/orgs/{orgId}/scans", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleListScans)))
	mux.Handle("GET /api/v1/orgs/{orgId}/scans/{scanId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleGetScan)))
	mux.Handle("POST /api/v1/orgs/{orgId}/scans/{scanId}/cancel", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember)(http.HandlerFunc(s.handleCancelScan)))
	mux.Handle("GET /api/v1/orgs/{orgId}/scans/{scanId}/findings", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleListScanFindings)))

	// Findings & Dashboard
	mux.Handle("GET /api/v1/orgs/{orgId}/findings", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleListFindings)))
	mux.Handle("GET /api/v1/orgs/{orgId}/findings/{findingId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleGetFinding)))
	mux.Handle("PATCH /api/v1/orgs/{orgId}/findings/{findingId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember)(http.HandlerFunc(s.handleUpdateFinding)))
	mux.Handle("POST /api/v1/orgs/{orgId}/findings/{findingId}/comments", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember)(http.HandlerFunc(s.handleAddFindingComment)))
	mux.Handle("GET /api/v1/orgs/{orgId}/findings/{findingId}/events", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleListFindingEvents)))
	mux.Handle("GET /api/v1/orgs/{orgId}/dashboard/summary", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleDashboardSummary)))

	// 60-class defensive vulnerability coverage catalog
	mux.Handle("GET /api/v1/catalog/vulnerabilities", s.requireAuth(http.HandlerFunc(s.handleGetVulnerabilityCatalog)))

	// Authorized Passive Website Targets & Scans (DAST)
	mux.Handle("POST /api/v1/orgs/{orgId}/projects/{projectId}/dast-targets", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(s.limit("dast_target", 20, time.Minute, http.HandlerFunc(s.handleCreateDASTTarget))))
	mux.Handle("GET /api/v1/orgs/{orgId}/projects/{projectId}/dast-targets", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleListDASTTargets)))
	mux.Handle("POST /api/v1/orgs/{orgId}/projects/{projectId}/dast-targets/{targetId}/verify", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(s.limit("dast_verify", 10, time.Minute, http.HandlerFunc(s.handleVerifyDASTTarget))))
	mux.Handle("DELETE /api/v1/orgs/{orgId}/projects/{projectId}/dast-targets/{targetId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(http.HandlerFunc(s.handleDeleteDASTTarget)))
	mux.Handle("POST /api/v1/orgs/{orgId}/projects/{projectId}/dast-targets/{targetId}/scans", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember)(s.limit("scan_trigger", 20, time.Minute, http.HandlerFunc(s.handleTriggerDASTScan))))

	// GitHub App Installations (Stage A)
	mux.Handle("POST /api/v1/orgs/{orgId}/integrations/github/installations/start", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(s.limit("gh_install", 10, time.Minute, http.HandlerFunc(s.handleStartGitHubInstallation))))
	mux.Handle("POST /api/v1/orgs/{orgId}/integrations/github/callback", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(s.limit("gh_install", 10, time.Minute, http.HandlerFunc(s.handleGitHubInstallationCallback))))
	mux.Handle("GET /api/v1/orgs/{orgId}/integrations/github/installations", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin, tenant.RoleMember, tenant.RoleViewer)(http.HandlerFunc(s.handleListGitHubInstallations)))
	mux.Handle("DELETE /api/v1/orgs/{orgId}/integrations/github/installations/{installationId}", s.requireOrgRole(tenant.RoleOwner, tenant.RoleAdmin)(s.limit("gh_install", 10, time.Minute, http.HandlerFunc(s.handleDeleteGitHubInstallation))))

	return s.securityHeaders(s.requestLog(mux))
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":   "unavailable",
			"database": "error",
		})
		return
	}
	ds, err := s.store.GetDatasetState(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":   "unavailable",
			"database": "ok",
		})
		return
	}
	intel := advisory.ComputeFreshness(ds, time.Now().UTC())
	statusCode := http.StatusOK
	statusStr := "ready"
	if intel.FreshnessStatus == advisory.FreshnessMissing {
		statusCode = http.StatusServiceUnavailable
		statusStr = "unavailable"
	}
	writeJSON(w, statusCode, map[string]any{
		"status":     statusStr,
		"database":   "ok",
		"advisories": intel,
	})
}

type paginationMeta struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	TotalItems int `json:"total_items"`
	TotalPages int `json:"total_pages"`
}

func parsePagination(r *http.Request) (page, perPage int) {
	page = 1
	perPage = 25
	if v, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && v >= 1 {
		page = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("per_page")); err == nil && v >= 1 {
		perPage = v
		if perPage > 100 {
			perPage = 100
		}
	}
	return page, perPage
}

func writePaginated[T any](w http.ResponseWriter, items []T, page, perPage, total int) {
	if items == nil {
		items = []T{}
	}
	totalPages := 1
	if total > 0 {
		totalPages = (total + perPage - 1) / perPage
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": items,
		"pagination": paginationMeta{
			Page:       page,
			PerPage:    perPage,
			TotalItems: total,
			TotalPages: totalPages,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string, details ...map[string]string) {
	errObj := map[string]any{
		"code":       code,
		"message":    message,
		"request_id": getRequestID(r.Context()),
	}
	if len(details) > 0 {
		errObj["details"] = details
	}
	writeJSON(w, status, map[string]any{"error": errObj})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func mapStoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Resource not found")
	case errors.Is(err, store.ErrForbidden):
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Insufficient permissions")
	case errors.Is(err, store.ErrUnauthorized), errors.Is(err, store.ErrTokenReuse):
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid or expired credentials")
	case errors.Is(err, store.ErrLastOwner):
		writeError(w, r, http.StatusConflict, "CONFLICT", "Organization must retain at least one owner")
	case errors.Is(err, store.ErrConflict):
		writeError(w, r, http.StatusConflict, "CONFLICT", "Resource conflict")
	case errors.Is(err, store.ErrValidation):
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Validation failed")
	case errors.Is(err, store.ErrConcurrencyLimit):
		writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Organization concurrent active scan limit reached")
	default:
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Internal server error")
	}
}

func parseUUIDPath(r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil || id == uuid.Nil {
		return uuid.Nil, false
	}
	return id, true
}

// Simple fixed-window per-key rate limiter emitting X-RateLimit-* and Retry-After headers.
type rateBucket struct {
	count   int
	resetAt time.Time
}

type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*rateBucket
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: make(map[string]*rateBucket)}
}

func (rl *rateLimiter) allow(key string, max int, window time.Duration) (allowed bool, remaining int, resetEpoch int64, retryAfter int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	b, ok := rl.buckets[key]
	if !ok || !now.Before(b.resetAt) {
		b = &rateBucket{count: 0, resetAt: now.Add(window)}
		rl.buckets[key] = b
	}
	b.count++
	resetEpoch = b.resetAt.Unix()
	if b.count > max {
		retryAfter = int(time.Until(b.resetAt).Seconds()) + 1
		return false, 0, resetEpoch, retryAfter
	}
	return true, max - b.count, resetEpoch, 0
}
