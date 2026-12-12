package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	page, perPage := parsePagination(r)
	tCtx := getTenantCtx(r.Context())
	q := r.URL.Query()
	var projFilter *uuid.UUID
	if raw := strings.TrimSpace(q.Get("project_id")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Invalid project_id")
			return
		}
		projFilter = &id
	}
	items, total, err := s.store.ListFindings(
		r.Context(),
		tCtx.OrganizationID,
		projFilter,
		q.Get("finding_type"),
		q.Get("severity"),
		q.Get("status"),
		q.Get("assigned_to"),
		q.Get("search"),
		q.Get("sort"),
		page,
		perPage,
	)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writePaginated(w, items, page, perPage, total)
}

func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	findingID, ok := parseUUIDPath(r, "findingId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Finding not found")
		return
	}
	tCtx := getTenantCtx(r.Context())
	f, err := s.store.GetFinding(r.Context(), tCtx.OrganizationID, findingID)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleUpdateFinding(w http.ResponseWriter, r *http.Request) {
	findingID, ok := parseUUIDPath(r, "findingId")
	if !ok {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Finding not found")
		return
	}
	var rawMap map[string]any
	if err := decodeJSON(r, &rawMap); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}

	var statusPtr *string
	if v, exists := rawMap["status"]; exists {
		st, ok := v.(string)
		if !ok {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Invalid status")
			return
		}
		switch st {
		case "open", "in_progress", "resolved", "false_positive", "ignored":
		default:
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Unsupported status")
			return
		}
		statusPtr = &st
	}

	var reasonPtr *string
	if v, exists := rawMap["status_reason"]; exists && v != nil {
		sr, ok := v.(string)
		if !ok {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Invalid status_reason")
			return
		}
		reasonPtr = &sr
	}

	if statusPtr != nil && (*statusPtr == "false_positive" || *statusPtr == "ignored") {
		if reasonPtr == nil || strings.TrimSpace(*reasonPtr) == "" {
			writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR",
				"status_reason is required when setting status to false_positive or ignored",
				map[string]string{"field": "status_reason", "issue": "required"},
			)
			return
		}
	}

	var assignPtr **uuid.UUID
	if v, exists := rawMap["assigned_to"]; exists {
		if v == nil {
			var nilID *uuid.UUID
			assignPtr = &nilID
		} else {
			strID, ok := v.(string)
			if !ok {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Invalid assigned_to UUID")
				return
			}
			parsed, err := uuid.Parse(strID)
			if err != nil {
				writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Invalid assigned_to UUID")
				return
			}
			p := &parsed
			assignPtr = &p
		}
	}

	tCtx := getTenantCtx(r.Context())
	updated, err := s.store.UpdateFinding(r.Context(), tCtx.OrganizationID, findingID, tCtx.UserID, statusPtr, reasonPtr, assignPtr)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

