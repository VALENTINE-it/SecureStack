package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/store"
)

const refreshTokenTTL = 7 * 24 * time.Hour

func (s *Server) setRefreshCookie(w http.ResponseWriter, rawToken string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshCookieName,
		Value:    rawToken,
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxAge,
	})
}

func (s *Server) issueSessionResponse(w http.ResponseWriter, r *http.Request, status int, u store.User) error {
	accessToken, err := s.jwt.Sign(u.ID)
	if err != nil {
		return err
	}
	rawRefresh, refreshHash, err := auth.GenerateOpaqueToken("ss_rt_")
	if err != nil {
		return err
	}
	familyID := uuid.New()
	if err := s.store.CreateRefreshToken(
		r.Context(),
		u.ID,
		familyID,
		refreshHash,
		time.Now().UTC().Add(refreshTokenTTL),
		clientIP(r),
		r.UserAgent(),
	); err != nil {
		return err
	}

	s.setRefreshCookie(w, rawRefresh, int(refreshTokenTTL.Seconds()))
	writeJSON(w, status, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(auth.JWTLifetime.Seconds()),
		"user":         u,
	})
	return nil
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		FullName string `json:"full_name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	req.FullName = strings.TrimSpace(req.FullName)
	if req.Email == "" || !strings.Contains(req.Email, "@") || req.FullName == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Valid email and full_name are required")
		return
	}
	if err := auth.ValidatePasswordPolicy(req.Password); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error(), map[string]string{"field": "password", "issue": "length"})
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to process registration")
		return
	}
	u, err := s.store.CreateUser(r.Context(), req.Email, req.FullName, hash)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		ActorUserID:  &u.ID,
		Action:       "auth.registered",
		ResourceType: "user",
		ResourceID:   &u.ID,
		IPAddress:    clientIP(r),
		UserAgent:    r.UserAgent(),
	})
	if err := s.issueSessionResponse(w, r, http.StatusCreated, u); err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Session error")
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	if strings.TrimSpace(req.Email) == "" || req.Password == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Email and password are required")
		return
	}

	u, err := s.store.GetUserByEmail(r.Context(), req.Email)
	if err != nil {
		auth.VerifyDummyPassword(req.Password)
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}
	ok, verr := auth.VerifyPassword(req.Password, u.PasswordHash)
	if verr != nil || !ok {
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}

	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		ActorUserID:  &u.ID,
		Action:       "auth.login",
		ResourceType: "user",
		ResourceID:   &u.ID,
		IPAddress:    clientIP(r),
		UserAgent:    r.UserAgent(),
	})
	if err := s.issueSessionResponse(w, r, http.StatusOK, u); err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Session error")
	}
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(RefreshCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Missing refresh cookie")
		return
	}

	presentedHash := auth.HashToken(cookie.Value)
	newRaw, newHash, err := auth.GenerateOpaqueToken("ss_rt_")
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Token generation error")
		return
	}

	userID, familyID, err := s.store.RotateRefreshToken(
		r.Context(),
		presentedHash,
		newHash,
		time.Now().UTC().Add(refreshTokenTTL),
		clientIP(r),
		r.UserAgent(),
	)
	if err != nil {
		if errors.Is(err, store.ErrTokenReuse) {
			_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
				ActorUserID:  &userID,
				Action:       "auth.refresh_token_reuse_detected",
				ResourceType: "refresh_token_family",
				ResourceID:   &familyID,
				IPAddress:    clientIP(r),
				UserAgent:    r.UserAgent(),
			})
		}
		s.setRefreshCookie(w, "", -1)
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid or reused refresh token")
		return
	}

	accessToken, err := s.jwt.Sign(userID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Signing error")
		return
	}
	s.setRefreshCookie(w, newRaw, int(refreshTokenTTL.Seconds()))
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(auth.JWTLifetime.Seconds()),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(RefreshCookieName); err == nil && cookie.Value != "" {
		_ = s.store.RevokeRefreshFamilyByHash(r.Context(), auth.HashToken(cookie.Value))
	}
	s.setRefreshCookie(w, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	uid := getUserID(r.Context())
	u, err := s.store.GetUserByID(r.Context(), uid)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	orgs, _, err := s.store.ListOrganizationsForUser(r.Context(), uid, 1, 100)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	if orgs == nil {
		orgs = []store.Organization{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":          u,
		"organizations": orgs,
	})
}

func (s *Server) setRefreshCookie(w http.ResponseWriter, rawToken string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshCookieName,
		Value:    rawToken,
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxAge,
	})
}

func (s *Server) issueSessionResponse(w http.ResponseWriter, r *http.Request, status int, u store.User) error {
	accessToken, err := s.jwt.Sign(u.ID)
	if err != nil {
		return err
	}
	rawRefresh, refreshHash, err := auth.GenerateOpaqueToken("ss_rt_")
	if err != nil {
		return err
	}
	familyID := uuid.New()
	if err := s.store.CreateRefreshToken(
		r.Context(),
		u.ID,
		familyID,
		refreshHash,
		time.Now().UTC().Add(refreshTokenTTL),
		clientIP(r),
		r.UserAgent(),
	); err != nil {
		return err
	}

	s.setRefreshCookie(w, rawRefresh, int(refreshTokenTTL.Seconds()))
	writeJSON(w, status, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(auth.JWTLifetime.Seconds()),
		"user":         u,
	})
	return nil
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		FullName string `json:"full_name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	req.FullName = strings.TrimSpace(req.FullName)
	if req.Email == "" || !strings.Contains(req.Email, "@") || req.FullName == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Valid email and full_name are required")
		return
	}
	if err := auth.ValidatePasswordPolicy(req.Password); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error(), map[string]string{"field": "password", "issue": "length"})
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to process registration")
		return
	}
	u, err := s.store.CreateUser(r.Context(), req.Email, req.FullName, hash)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		ActorUserID:  &u.ID,
		Action:       "auth.registered",
		ResourceType: "user",
		ResourceID:   &u.ID,
		IPAddress:    clientIP(r),
		UserAgent:    r.UserAgent(),
	})
	if err := s.issueSessionResponse(w, r, http.StatusCreated, u); err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Session error")
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	if strings.TrimSpace(req.Email) == "" || req.Password == "" {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Email and password are required")
		return
	}

	u, err := s.store.GetUserByEmail(r.Context(), req.Email)
	if err != nil {
		auth.VerifyDummyPassword(req.Password)
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}
	ok, verr := auth.VerifyPassword(req.Password, u.PasswordHash)
	if verr != nil || !ok {
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password")
		return
	}

	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		ActorUserID:  &u.ID,
		Action:       "auth.login",
		ResourceType: "user",
		ResourceID:   &u.ID,
		IPAddress:    clientIP(r),
		UserAgent:    r.UserAgent(),
	})
	if err := s.issueSessionResponse(w, r, http.StatusOK, u); err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Session error")
	}
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(RefreshCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Missing refresh cookie")
		return
	}

	presentedHash := auth.HashToken(cookie.Value)
	newRaw, newHash, err := auth.GenerateOpaqueToken("ss_rt_")
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Token generation error")
		return
	}

	userID, familyID, err := s.store.RotateRefreshToken(
		r.Context(),
		presentedHash,
		newHash,
		time.Now().UTC().Add(refreshTokenTTL),
		clientIP(r),
		r.UserAgent(),
	)
	if err != nil {
		if errors.Is(err, store.ErrTokenReuse) {
			_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
				ActorUserID:  &userID,
				Action:       "auth.refresh_token_reuse_detected",
				ResourceType: "refresh_token_family",
				ResourceID:   &familyID,
				IPAddress:    clientIP(r),
				UserAgent:    r.UserAgent(),
			})
		}
		s.setRefreshCookie(w, "", -1)
		writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid or reused refresh token")
		return
	}

	accessToken, err := s.jwt.Sign(userID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Signing error")
		return
	}
	s.setRefreshCookie(w, newRaw, int(refreshTokenTTL.Seconds()))
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   int(auth.JWTLifetime.Seconds()),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(RefreshCookieName); err == nil && cookie.Value != "" {
		_ = s.store.RevokeRefreshFamilyByHash(r.Context(), auth.HashToken(cookie.Value))
	}
	s.setRefreshCookie(w, "", -1)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	uid := getUserID(r.Context())
	u, err := s.store.GetUserByID(r.Context(), uid)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	orgs, _, err := s.store.ListOrganizationsForUser(r.Context(), uid, 1, 100)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	if orgs == nil {
		orgs = []store.Organization{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":          u,
		"organizations": orgs,
	})
}

func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	if err := auth.ValidatePasswordPolicy(req.NewPassword); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
		return
	}
	uid := getUserID(r.Context())
	u, err := s.store.GetUserByID(r.Context(), uid)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	ok, verr := auth.VerifyPassword(req.CurrentPassword, u.PasswordHash)
	if verr != nil || !ok {
		writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is incorrect")
		return
	}
	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Hashing failed")
		return
	}
	if err := s.store.UpdateUserPassword(r.Context(), uid, newHash); err != nil {
		mapStoreError(w, r, err)
		return
	}
	_ = s.store.RevokeAllRefreshTokensForUser(r.Context(), uid)
	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		ActorUserID:  &uid,
		Action:       "auth.password_changed",
		ResourceType: "user",
		ResourceID:   &uid,
		IPAddress:    clientIP(r),
		UserAgent:    r.UserAgent(),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePasswordResetConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token       string `json:"token"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON body")
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Reset token invalid, expired, or revoked")
		return
	}
	if err := auth.ValidatePasswordPolicy(req.NewPassword); err != nil {
		writeError(w, r, http.StatusUnprocessableEntity, "VALIDATION_ERROR", err.Error())
		return
	}
	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Hashing failed")
		return
	}
	uid, err := s.store.RedeemPasswordResetToken(r.Context(), auth.HashToken(req.Token), newHash)
	if err != nil {
		mapStoreError(w, r, err)
		return
	}
	_ = s.store.RecordAudit(r.Context(), store.AuditEntry{
		ActorUserID:  &uid,
		Action:       "auth.password_reset_completed",
		ResourceType: "user",
		ResourceID:   &uid,
		IPAddress:    clientIP(r),
		UserAgent:    r.UserAgent(),
	})
	w.WriteHeader(http.StatusNoContent)
}
