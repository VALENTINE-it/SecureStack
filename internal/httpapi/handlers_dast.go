package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/netguard"
	"github.com/securestack/securestack/internal/scanner/catalog"
	"github.com/securestack/securestack/internal/scanner/dast"
	"github.com/securestack/securestack/internal/store"
)

func populateDASTTargetInstructions(t *store.DASTTarget) {
	rec, exp := dast.VerificationInstructions(t.Hostname, t.VerificationMethod, t.VerificationToken)
	t.VerificationRecord = rec
	t.ExpectedValue = exp
	if t.Status == "verified" && (t.ExpiresAt == nil || !t.ExpiresAt.After(time.Now().UTC())) {
		t.Status = "expired"
	}
}

func (s *Server) handleGetVulnerabilityCatalog(w http.ResponseWriter, _ *http.Request) {
	all := catalog.All()
	writeJSON(w, http.StatusOK, map[string]any{
		"total":   len(all),
		"summary": catalog.GetSummary(),
		"data":    all,
	})
}

func (s *Server) handleCreateDASTTarget(w http.ResponseWriter, r *http.Request) {
	projID, ok := parseUUIDPath(r, "projectId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Project not found")
		return
	}
	var req struct {
		Origin             string `json:"origin"`
		VerificationMethod string `json:"verification_method"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	u, normalizedOrigin, err := netguard.ValidateWebsiteOrigin(req.Origin)
	if err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.VerificationMethod))
	if method == "" {
		method = dast.VerificationMethodDNS
	}
	if method != dast.VerificationMethodDNS && method != dast.VerificationMethodWellKnown {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "verification_method must be dns_txt or well_known")
		return
	}

	tCtx := getTenantCtx(r.Context())
	proj, err := s.store.GetProject(r.Context(), tCtx.OrganizationID, projID)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	if proj.SourceType != "website" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Project source_type must be website to register DAST targets")
		return
	}

	token, err := dast.GenerateVerificationToken()
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate verification token")
		return
	}

	created, err := s.store.CreateDASTTarget(r.Context(), store.DASTTarget{
		ID:                 uuid.New(),
		OrganizationID:     tCtx.OrganizationID,
		ProjectID:          projID,
		Origin:             normalizedOrigin,
		Hostname:           strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")),
		VerificationMethod: method,
		VerificationToken:  token,
		Status:             "pending",
		CreatedBy:          &tCtx.UserID,
	})
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	populateDASTTargetInstructions(&created)

	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		OrganizationID: &tCtx.OrganizationID,
		ActorUserID:    &tCtx.UserID,
		Action:         "dast_target.created",
		ResourceType:   "dast_target",
		ResourceID:     &created.ID,
		IPAddress:      clientIP(r),
		UserAgent:      r.UserAgent(),
		Metadata: map[string]any{
			"project_id":          projID.String(),
			"origin":              created.Origin,
			"verification_method": created.VerificationMethod,
		},
	})
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleListDASTTargets(w http.ResponseWriter, r *http.Request) {
	projID, ok := parseUUIDPath(r, "projectId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Project not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	if _, err := s.store.GetProject(r.Context(), tCtx.OrganizationID, projID); err != nil {
		mapStoreError(w, r, err)
		return
	}
	items, err := s.store.ListDASTTargets(r.Context(), tCtx.OrganizationID, projID)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	if items == nil {
		items = []store.DASTTarget{}
	}
	for i := range items {
		populateDASTTargetInstructions(&items[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": items})
}

func (s *Server) handleVerifyDASTTarget(w http.ResponseWriter, r *http.Request) {
	projID, ok := parseUUIDPath(r, "projectId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Project not found")
		return
	}
	targetID, ok := parseUUIDPath(r, "targetId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "DAST target not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	target, err := s.store.GetDASTTarget(r.Context(), tCtx.OrganizationID, targetID)
	if err != nil || target.ProjectID != projID {
		if err != nil {
			mapStoreError(w, r, err)
			return
		}
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "DAST target not found")
		return
	}

	verifier := s.dastVerifier
	if verifier == nil {
		verifier = dast.NewVerifier()
	}
	if err := verifier.Verify(r.Context(), target.Hostname, target.VerificationMethod, target.VerificationToken); err != nil {
		msg := "Domain ownership verification failed; ensure the expected record or file is publicly published."
		if errors.Is(err, dast.ErrUnsupportedMethod) {
			msg = "Unsupported verification method"
		}
		writeError(w, r, http.StatusUnprocessableEntity, "VERIFICATION_FAILED", msg)
		return
	}

	now := time.Now().UTC()
	expiresAt := now.Add(dast.VerificationValidity)
	updated, err := s.store.MarkDASTTargetVerified(r.Context(), tCtx.OrganizationID, targetID, now, expiresAt)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	populateDASTTargetInstructions(&updated)

	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		OrganizationID: &tCtx.OrganizationID,
		ActorUserID:    &tCtx.UserID,
		Action:         "dast_target.verified",
		ResourceType:   "dast_target",
		ResourceID:     &updated.ID,
		IPAddress:      clientIP(r),
		UserAgent:      r.UserAgent(),
		Metadata: map[string]any{
			"project_id": projID.String(),
			"origin":     updated.Origin,
			"expires_at": expiresAt.Format(time.RFC3339),
		},
	})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteDASTTarget(w http.ResponseWriter, r *http.Request) {
	projID, ok := parseUUIDPath(r, "projectId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Project not found")
		return
	}
	targetID, ok := parseUUIDPath(r, "targetId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "DAST target not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	target, err := s.store.GetDASTTarget(r.Context(), tCtx.OrganizationID, targetID)
	if err != nil || target.ProjectID != projID {
		if err != nil {
			mapStoreError(w, r, err)
			return
		}
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "DAST target not found")
		return
	}
	if err := s.store.DeleteDASTTarget(r.Context(), tCtx.OrganizationID, targetID); err != nil {
		mapStoreError(w, r, err)
		return
	}
	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		OrganizationID: &tCtx.OrganizationID,
		ActorUserID:    &tCtx.UserID,
		Action:         "dast_target.deleted",
		ResourceType:   "dast_target",
		ResourceID:     &targetID,
		IPAddress:      clientIP(r),
		UserAgent:      r.UserAgent(),
		Metadata: map[string]any{
			"project_id": projID.String(),
			"origin":     target.Origin,
		},
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTriggerDASTScan(w http.ResponseWriter, r *http.Request) {
	if !s.dastEnabled {
		writeError(w, r, http.StatusServiceUnavailable, "FEATURE_DISABLED", "Website scanning (DAST) is disabled by server configuration")
		return
	}
	projID, ok := parseUUIDPath(r, "projectId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Project not found")
		return
	}
	targetID, ok := parseUUIDPath(r, "targetId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "DAST target not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	target, err := s.store.GetDASTTarget(r.Context(), tCtx.OrganizationID, targetID)
	if err != nil || target.ProjectID != projID {
		if err != nil {
			mapStoreError(w, r, err)
			return
		}
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "DAST target not found")
		return
	}
	if target.Status != "verified" || target.ExpiresAt == nil || !target.ExpiresAt.After(time.Now().UTC()) {
		writeError(w, r, http.StatusForbidden, "TARGET_UNVERIFIED", "Domain ownership verification is required before running a website scan")
		return
	}

	sc, err := s.store.CreateScan(r.Context(), store.Scan{
		ID:             uuid.New(),
		OrganizationID: tCtx.OrganizationID,
		ProjectID:      projID,
		TriggeredBy:    &tCtx.UserID,
		TriggerType:    "dast",
		ScanMode:       "dast",
		DASTTargetID:   &target.ID,
	}, s.maxOrgActive)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}

	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		OrganizationID: &tCtx.OrganizationID,
		ActorUserID:    &tCtx.UserID,
		Action:         "dast_scan.triggered",
		ResourceType:   "scan",
		ResourceID:     &sc.ID,
		IPAddress:      clientIP(r),
		UserAgent:      r.UserAgent(),
		Metadata: map[string]any{
			"project_id": projID.String(),
			"target_id":  target.ID.String(),
			"origin":     target.Origin,
		},
	})

	sc = s.dispatchScanImmediately(r.Context(), sc)
	status := http.StatusAccepted
	if sc.Status == "completed" {
		status = http.StatusOK
	}
	writeJSON(w, status, sc)
}
