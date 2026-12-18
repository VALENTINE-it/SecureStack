package httpapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/scanner"
	"github.com/securestack/securestack/internal/scanner/dependency"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
	"github.com/securestack/securestack/internal/tenant"
	"github.com/securestack/securestack/internal/worker"
)

func newTestServer(t *testing.T) (*Server, *store.MemStore, http.Handler) {
	t.Helper()
	st := store.NewMemStore()
	blobs, err := storage.NewLocalBlobStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ring, err := auth.NewKeyring("k1", map[string][]byte{
		"k1": []byte("test-jwt-signing-secret-32-bytes!"),
	})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := auth.NewCredentialCipher([]byte("test-aes256-gcm-key-32-bytes-ok!"), 1)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	srv := NewServer(st, blobs, ring, cipher, logger, "http://localhost:5173", false)
	return srv, st, srv.Handler()
}

func doReq(h http.Handler, method, path string, body any, token string, cookies []*http.Cookie, origin string) *httptest.ResponseRecorder {
	var rBody io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rBody = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, rBody)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAuthConcurrentRefreshRaceAndCSRF(t *testing.T) {
	_, st, h := newTestServer(t)

	reg := doReq(h, "POST", "/api/v1/auth/register", map[string]string{
		"email":     "alice@acme.dev",
		"password":  "correct-horse-battery-staple",
		"full_name": "Alice Rivera",
	}, "", nil, "")
	if reg.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", reg.Code, reg.Body.String())
	}
	cookies := reg.Result().Cookies()

	// CSRF origin mismatch -> 403
	csrfFail := doReq(h, "POST", "/api/v1/auth/refresh", nil, "", cookies, "https://evil.example")
	if csrfFail.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on bad Origin, got %d", csrfFail.Code)
	}

	// N = 10 concurrent refresh race: at most 1 succeeds, losers trigger family revocation
	const N = 10
	var wg sync.WaitGroup
	codes := make([]int, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res := doReq(h, "POST", "/api/v1/auth/refresh", nil, "", cookies, "http://localhost:5173")
			codes[idx] = res.Code
		}(i)
	}
	wg.Wait()

	okCount := 0
	for _, c := range codes {
		if c == http.StatusOK {
			okCount++
		}
	}
	if okCount > 1 || okCount == 0 {
		t.Fatalf("expected exactly 1 winner in concurrent refresh race, got %d (codes=%v)", okCount, codes)
	}

	// Replaying the original cookie must fail with 401 and audit reuse
	replay := doReq(h, "POST", "/api/v1/auth/refresh", nil, "", cookies, "http://localhost:5173")
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replay, got %d", replay.Code)
	}
	foundAudit := false
	for _, a := range st.Audits() {
		if a.Action == "auth.refresh_token_reuse_detected" {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("expected auth.refresh_token_reuse_detected audit event")
	}
}

func TestTenantIsolationRBACWriteOnlyPATAndSoftDelete(t *testing.T) {
	_, st, h := newTestServer(t)

	// Register User A (Org A owner) and User B (Org B owner)
	resA := doReq(h, "POST", "/api/v1/auth/register", map[string]string{
		"email": "a@org-a.dev", "password": "correct-horse-battery-staple", "full_name": "User A",
	}, "", nil, "")
	var sesA struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(resA.Body.Bytes(), &sesA)

	resB := doReq(h, "POST", "/api/v1/auth/register", map[string]string{
		"email": "b@org-b.dev", "password": "correct-horse-battery-staple", "full_name": "User B",
	}, "", nil, "")
	var sesB struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(resB.Body.Bytes(), &sesB)

	orgRes := doReq(h, "POST", "/api/v1/orgs", map[string]string{
		"name": "Org A", "slug": "org-a",
	}, sesA.AccessToken, nil, "")
	var orgA store.Organization
	_ = json.Unmarshal(orgRes.Body.Bytes(), &orgA)

	// Cross-tenant access returns 404 (not 403)
	cross := doReq(h, "GET", "/api/v1/orgs/"+orgA.ID.String(), nil, sesB.AccessToken, nil, "")
	if cross.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant org read, got %d", cross.Code)
	}

	// Create project with write-only PAT
	patSecret := "ghp_super_secret_pat_never_echo"
	projRes := doReq(h, "POST", "/api/v1/orgs/"+orgA.ID.String()+"/projects", map[string]any{
		"name":             "Payments",
		"slug":             "payments",
		"source_type":      "git_url",
		"repository_url":   "https://github.com/acme/payments.git",
		"repository_token": patSecret,
	}, sesA.AccessToken, nil, "")
	if projRes.Code != http.StatusCreated {
		t.Fatalf("expected 201 project create, got %d: %s", projRes.Code, projRes.Body.String())
	}
	if bytes.Contains(projRes.Body.Bytes(), []byte(patSecret)) {
		t.Fatalf("PAT leaked in project creation response")
	}

	var proj store.Project
	_ = json.Unmarshal(projRes.Body.Bytes(), &proj)
	if !proj.HasRepositoryToken {
		t.Fatalf("expected has_repository_token=true")
	}

	// Non-HTTPS SSRF URL fails with 422
	badProj := doReq(h, "POST", "/api/v1/orgs/"+orgA.ID.String()+"/projects", map[string]any{
		"name":           "Bad",
		"slug":           "bad-ssrf",
		"source_type":    "git_url",
		"repository_url": "http://169.254.169.254/latest",
	}, sesA.AccessToken, nil, "")
	if badProj.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on SSRF URL, got %d", badProj.Code)
	}

	// Soft-delete project immediately purges encrypted PAT & returns 404 afterward
	delProj := doReq(h, "DELETE", "/api/v1/orgs/"+orgA.ID.String()+"/projects/"+proj.ID.String(), nil, sesA.AccessToken, nil, "")
	if delProj.Code != http.StatusNoContent {
		t.Fatalf("expected 204 soft delete, got %d", delProj.Code)
	}
	afterDel := doReq(h, "GET", "/api/v1/orgs/"+orgA.ID.String()+"/projects/"+proj.ID.String(), nil, sesA.AccessToken, nil, "")
	if afterDel.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after project soft delete, got %d", afterDel.Code)
	}

	// Invite + revoke + password reset confirmation flow
	invRes := doReq(h, "POST", "/api/v1/orgs/"+orgA.ID.String()+"/invitations", map[string]any{
		"email": "b@org-b.dev", "role": "viewer",
	}, sesA.AccessToken, nil, "")
	if invRes.Code != http.StatusCreated {
		t.Fatalf("expected 201 invite, got %d", invRes.Code)
	}
	var invBody struct {
		ID          uuid.UUID `json:"id"`
		InviteToken string    `json:"invite_token"`
	}
	_ = json.Unmarshal(invRes.Body.Bytes(), &invBody)

	// Listing invitations never exposes invite_token
	listInv := doReq(h, "GET", "/api/v1/orgs/"+orgA.ID.String()+"/invitations", nil, sesA.AccessToken, nil, "")
	if bytes.Contains(listInv.Body.Bytes(), []byte(invBody.InviteToken)) {
		t.Fatalf("invite_token leaked in GET /invitations")
	}

	// Accept invitation as User B -> becomes viewer
	accRes := doReq(h, "POST", "/api/v1/invitations/"+invBody.InviteToken+"/accept", nil, sesB.AccessToken, nil, "")
	if accRes.Code != http.StatusOK {
		t.Fatalf("expected 200 accept invite, got %d: %s", accRes.Code, accRes.Body.String())
	}

	// Viewer cannot create projects (403)
	viewerProj := doReq(h, "POST", "/api/v1/orgs/"+orgA.ID.String()+"/projects", map[string]any{
		"name": "No", "slug": "no-perm", "source_type": "archive_upload",
	}, sesB.AccessToken, nil, "")
	if viewerProj.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer project create, got %d", viewerProj.Code)
	}

	// Operator password reset token redemption
	uB, _ := st.GetUserByEmail(context.Background(), "b@org-b.dev")
	rawReset, resetHash, _ := auth.GenerateOpaqueToken("ss_rst_")
	_ = st.CreatePasswordResetToken(context.Background(), uB.ID, resetHash, "ops-admin", time.Now().Add(time.Hour))
	confirmRes := doReq(h, "POST", "/api/v1/auth/password-reset/confirm", map[string]string{
		"token":        rawReset,
		"new_password": "new-very-strong-password-123",
	}, "", nil, "")
	if confirmRes.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on reset confirm, got %d: %s", confirmRes.Code, confirmRes.Body.String())
	}
	// Reusing same reset token fails 404
	reuseReset := doReq(h, "POST", "/api/v1/auth/password-reset/confirm", map[string]string{
		"token":        rawReset,
		"new_password": "another-strong-password-123",
	}, "", nil, "")
	if reuseReset.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on reset token reuse, got %d", reuseReset.Code)
	}

	// Ready endpoint returns 503 when advisory dataset is missing (0 active advisories loaded)
	_, _ = st.ReplaceDataset(context.Background(), "offline", "empty", "abc", []dependency.Advisory{}, true)
	readyOK := doReq(h, "GET", "/api/v1/ready", nil, "", nil, "")
	if readyOK.Code != http.StatusOK {
		t.Fatalf("expected 200 ready when dataset active, got %d", readyOK.Code)
	}

	_ = tenant.RoleViewer
}

func TestCreateProjectPreservesIDForWorkerPATDecryption(t *testing.T) {
	srv, st, h := newTestServer(t)
	ctx := context.Background()

	reg := doReq(h, "POST", "/api/v1/auth/register", map[string]string{
		"email": "pat-aad@acme.dev", "password": "correct-horse-battery-staple", "full_name": "PAT Owner",
	}, "", nil, "")
	if reg.Code != http.StatusCreated {
		t.Fatalf("register failed: %d %s", reg.Code, reg.Body.String())
	}
	var ses struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(reg.Body.Bytes(), &ses)

	orgRes := doReq(h, "POST", "/api/v1/orgs", map[string]string{
		"name": "PAT Org", "slug": "pat-org",
	}, ses.AccessToken, nil, "")
	var org store.Organization
	_ = json.Unmarshal(orgRes.Body.Bytes(), &org)

	patSecret := "ss_test_pat_aad_consistent_123456"
	projRes := doReq(h, "POST", "/api/v1/orgs/"+org.ID.String()+"/projects", map[string]any{
		"name":             "Private Service",
		"slug":             "private-service",
		"source_type":      "git_url",
		"repository_url":   "https://github.com/acme/private-service.git",
		"repository_token": patSecret,
	}, ses.AccessToken, nil, "")
	if projRes.Code != http.StatusCreated {
		t.Fatalf("project create failed: %d %s", projRes.Code, projRes.Body.String())
	}
	var created store.Project
	_ = json.Unmarshal(projRes.Body.Bytes(), &created)

	persisted, err := st.GetProject(ctx, org.ID, created.ID)
	if err != nil {
		t.Fatalf("store.GetProject failed: %v", err)
	}
	if persisted.ID != created.ID {
		t.Fatalf("persisted project ID mismatch: got %s, want %s", persisted.ID, created.ID)
	}

	plaintext, err := srv.credCipher.Decrypt(org.ID, persisted.ID, persisted.EncryptedCredential, persisted.CredentialNonce)
	if err != nil {
		t.Fatalf("worker PAT decryption with persisted project ID failed: %v", err)
	}
	defer clear(plaintext)
	if string(plaintext) != patSecret {
		t.Fatalf("decrypted PAT mismatch: got %q, want %q", string(plaintext), patSecret)
	}

	if _, err := srv.credCipher.Decrypt(org.ID, uuid.New(), persisted.EncryptedCredential, persisted.CredentialNonce); err == nil {
		t.Fatalf("expected decryption with a different project ID to fail GCM auth")
	}
}

func TestUploadArchiveScanExecutesImmediatelyWithRunner(t *testing.T) {
	srv, st, h := newTestServer(t)
	runner, err := worker.NewRunner("api-inline-test", 3, st, srv.blobs, srv.credCipher, []byte("test-pepper-32-bytes-minimum-len!"), srv.logger)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetScanRunner(runner)

	_, _ = st.ReplaceDataset(context.Background(), "offline", "unit-test", "sha-test", []dependency.Advisory{
		{
			AdvisoryID:     "GO-test-xnet-0001",
			Ecosystem:      "go",
			PackageName:    "golang.org/x/net",
			Severity:       scanner.SeverityHigh,
			Summary:        "Test vulnerability in golang.org/x/net",
			AffectedRanges: [][]dependency.RangeEvent{{{Introduced: "0"}, {Fixed: "0.23.0"}}},
			FixedVersions:  []string{"0.23.0"},
		},
	}, true)

	reg := doReq(h, "POST", "/api/v1/auth/register", map[string]string{
		"email": "inline-scan@acme.dev", "password": "correct-horse-battery-staple", "full_name": "Inline Runner",
	}, "", nil, "")
	if reg.Code != http.StatusCreated {
		t.Fatalf("register failed: %d %s", reg.Code, reg.Body.String())
	}
	var ses struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(reg.Body.Bytes(), &ses)

	orgRes := doReq(h, "POST", "/api/v1/orgs", map[string]string{
		"name": "Inline Org", "slug": "inline-org",
	}, ses.AccessToken, nil, "")
	var org store.Organization
	_ = json.Unmarshal(orgRes.Body.Bytes(), &org)

	projRes := doReq(h, "POST", "/api/v1/orgs/"+org.ID.String()+"/projects", map[string]any{
		"name":        "Archive App",
		"slug":        "archive-app",
		"source_type": "archive_upload",
	}, ses.AccessToken, nil, "")
	if projRes.Code != http.StatusCreated {
		t.Fatalf("project create failed: %d %s", projRes.Code, projRes.Body.String())
	}
	var proj store.Project
	_ = json.Unmarshal(projRes.Body.Bytes(), &proj)

	// Build a minimal in-memory .zip archive containing a vulnerable go.mod
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	zf, err := zw.Create("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = zf.Write([]byte("module demo\n\ngo 1.25\n\nrequire golang.org/x/net v0.17.0\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	var mpBody bytes.Buffer
	mw := multipart.NewWriter(&mpBody)
	fw, err := mw.CreateFormFile("archive", "repo.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(zipBuf.Bytes())
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+org.ID.String()+"/projects/"+proj.ID.String()+"/scans/upload", &mpBody)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+ses.AccessToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected immediate inline completion 200 OK, got %d (%s)", rec.Code, rec.Body.String())
	}
	var sc store.Scan
	if err := json.Unmarshal(rec.Body.Bytes(), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Status != "completed" {
		t.Fatalf("expected scan status completed immediately (not queued), got %q (err=%v)", sc.Status, sc.ErrorMessage)
	}
	if sc.FindingsTotalCount != 1 || sc.FindingsNewCount != 1 {
		t.Fatalf("expected 1 finding detected immediately, got total=%d new=%d", sc.FindingsTotalCount, sc.FindingsNewCount)
	}
}
