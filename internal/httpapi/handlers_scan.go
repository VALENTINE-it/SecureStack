package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/netguard"
	"github.com/securestack/securestack/internal/scanner"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
)

func (s *Server) handleCreateGitScan(w http.ResponseWriter, r *http.Request) {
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
	if proj.SourceType != "git_url" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Project source_type must be git_url")
		return
	}

	var req struct {
		Branch *string `json:"branch"`
	}
	if r.Body != nil {
		_ = decodeJSON(r, &req)
	}
	branch := proj.DefaultBranch
	if req.Branch != nil && strings.TrimSpace(*req.Branch) != "" {
		branch = strings.TrimSpace(*req.Branch)
	}
	if err := netguard.ValidateBranchRef(branch); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
		return
	}

	sc, err := s.store.CreateScan(r.Context(), store.Scan{
		ID:             uuid.New(),
		OrganizationID: tCtx.OrganizationID,
		ProjectID:      projID,
		TriggeredBy:    &tCtx.UserID,
		TriggerType:    "manual",
		Branch:         &branch,
	}, s.maxOrgActive)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	sc = s.dispatchScanImmediately(r.Context(), sc)
	status := http.StatusAccepted
	if sc.Status == "completed" {
		status = http.StatusOK
	}
	writeJSON(w, status, sc)
}

func (s *Server) handleUploadArchiveScan(w http.ResponseWriter, r *http.Request) {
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
	if proj.SourceType != "archive_upload" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Project source_type must be archive_upload")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, scanner.MaxArchiveCompressedBytes+1024*1024)
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Archive upload exceeds 50 MB limit")
			return
		}
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid multipart upload")
		return
	}
	file, _, err := r.FormFile("archive")
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Missing archive file field")
		return
	}
	defer file.Close()

	scanID := uuid.New()
	blobObj, err := s.blobs.Put(r.Context(), tCtx.OrganizationID, scanID, file, scanner.MaxArchiveCompressedBytes)
	if err != nil {
		if errors.Is(err, storage.ErrBlobTooLarge) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Archive upload exceeds 50 MB limit")
			return
		}
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to store archive")
		return
	}

	sc, err := s.store.CreateScan(r.Context(), store.Scan{
		ID:                scanID,
		OrganizationID:    tCtx.OrganizationID,
		ProjectID:         projID,
		TriggeredBy:       &tCtx.UserID,
		TriggerType:       "archive_upload",
		ArchiveStorageKey: &blobObj.Key,
		ArchiveSHA256:     &blobObj.SHA256Hex,
		ArchiveSizeBytes:  &blobObj.SizeBytes,
	}, s.maxOrgActive)
	if err != nil {
		_ = s.blobs.Delete(r.Context(), blobObj.Key)
		mapStoreError(w, r, err)
		return
	}
	sc = s.dispatchScanImmediately(r.Context(), sc)
	status := http.StatusAccepted
	if sc.Status == "completed" {
		status = http.StatusOK
	}
	writeJSON(w, status, sc)
}

func (s *Server) dispatchScanImmediately(ctx context.Context, sc store.Scan) store.Scan {
	if s.scanRunner == nil {
		return sc
	}
	started, err := s.store.StartScanExecution(ctx, sc.OrganizationID, sc.ID, "api-inline")
	if err != nil || !started {
		return sc
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.scanRunner.RunScan(context.Background(), store.ClaimedScan{
			ScanID:         sc.ID,
			OrganizationID: sc.OrganizationID,
			ProjectID:      sc.ProjectID,
		})
	}()

	waitDur := s.inlineWait
	if waitDur <= 0 {
		waitDur = 20 * time.Second
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-done:
	case <-timer.C:
	case <-ctx.Done():
	}

	if updated, gerr := s.store.GetScan(context.Background(), sc.OrganizationID, sc.ID); gerr == nil {
		return updated
	}
	return sc
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	tCtx := getTenantCtx(r.Context())
	var projFilter *uuid.UUID
	if raw := strings.TrimSpace(r.URL.Query().Get("project_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Invalid project_id")
			return
		}
		projFilter = &id
	}
	items, total, err := s.store.ListScans(r.Context(), tCtx.OrganizationID, projFilter, r.URL.Query().Get("status"), page, perPage)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writePaginated(w, items, page, perPage, total)
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	scanID, ok := parseUUIDPath(r, "scanId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Scan not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	sc, err := s.store.GetScan(r.Context(), tCtx.OrganizationID, scanID)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	scanID, ok := parseUUIDPath(r, "scanId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Scan not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	sc, err := s.store.CancelScan(r.Context(), tCtx.OrganizationID, scanID)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) handleListScanFindings(w http.ResponseWriter, r *http.Request) {
	scanID, ok := parseUUIDPath(r, "scanId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Scan not found")
		return
	}
	page, perPage := parsePagination(r)
	tCtx := getTenantCtx(r.Context())
	q := r.URL.Query()
	items, total, err := s.store.ListScanFindings(r.Context(), tCtx.OrganizationID, scanID, q.Get("disposition"), q.Get("severity"), q.Get("finding_type"), page, perPage)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writePaginated(w, items, page, perPage, total)
}
