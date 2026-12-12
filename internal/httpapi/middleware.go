package httpapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/tenant"
)

type ctxKey string

const (
	ctxKeyRequestID ctxKey = "request_id"
	ctxKeyUserID    ctxKey = "user_id"
	ctxKeyTenant    ctxKey = "tenant_ctx"
)

func getRequestID(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID).(string); ok {
		return v
	}
	return ""
}

func getUserID(ctx context.Context) uuid.UUID {
	if v, ok := ctx.Value(ctxKeyUserID).(uuid.UUID); ok {
		return v
	}
	return uuid.Nil
}

func getTenantCtx(ctx context.Context) tenant.Context {
	if v, ok := ctx.Value(ctxKeyTenant).(tenant.Context); ok {
		return v
	}
	return tenant.Context{}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/v1/auth") || strings.HasPrefix(r.URL.Path, "/api/v1/orgs") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := "req_" + uuid.NewString()[:12]
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, reqID)
		w.Header().Set("X-Request-Id", reqID)
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()

		next.ServeHTTP(rec, r.WithContext(ctx))

		s.logger.Info("http_request",
			"request_id", reqID,
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

func (s *Server) limit(bucket string, max int, window time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyPart := clientIP(r)
		if uid := getUserID(r.Context()); uid != uuid.Nil {
			keyPart = uid.String()
		}
		allowed, rem, reset, retry := s.limiter.allow(bucket+":"+keyPart, max, window)
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(max))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(rem))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset, 10))
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			writeError(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireCSRF(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		referer := strings.TrimSpace(r.Header.Get("Referer"))
		if origin != "" {
			if !strings.EqualFold(strings.TrimRight(origin, "/"), s.frontendOrigin) {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Origin mismatch")
				return
			}
		} else if referer != "" {
			u, err := url.Parse(referer)
			if err != nil || !strings.EqualFold(u.Scheme+"://"+u.Host, s.frontendOrigin) {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Referer mismatch")
				return
			}
		} else {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Origin or Referer header required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHdr, "Bearer ") {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Missing bearer token")
			return
		}
		rawJWT := strings.TrimSpace(strings.TrimPrefix(authHdr, "Bearer "))
		claims, err := s.jwt.Verify(rawJWT)
		if err != nil {
			if errors.Is(err, auth.ErrExpiredToken) {
				writeError(w, r, http.StatusUnauthorized, "TOKEN_EXPIRED", "Access token expired")
				return
			}
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid access token")
			return
		}
		uid, err := uuid.Parse(claims.Sub)
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid subject")
			return
		}
		if _, err := s.store.GetUserByID(r.Context(), uid); err != nil {
			writeError(w, r, http.StatusUnauthorized, "UNAUTHORIZED", "Account unavailable")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyUserID, uid)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireOrgRole(allowedRoles ...tenant.Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			orgID, ok := parseUUIDPath(r, "orgId")
			if !ok {
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
				return
			}
			uid := getUserID(r.Context())
			_, role, err := s.store.GetOrganizationForUser(r.Context(), orgID, uid)
			if err != nil {
				// Non-members and soft-deleted orgs ALWAYS receive 404 to prevent ID enumeration
				writeError(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found")
				return
			}
			if !role.Allows(allowedRoles...) {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Insufficient role permissions")
				return
			}
			tCtx := tenant.Context{
				UserID:         uid,
				OrganizationID: orgID,
				Role:           role,
			}
			ctx := context.WithValue(r.Context(), ctxKeyTenant, tCtx)
			next.ServeHTTP(w, r.WithContext(ctx))
		}))
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	return ip.String()
}
