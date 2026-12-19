package httpapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/securestack/securestack/internal/scanner/dast"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
	"github.com/securestack/securestack/internal/tenant"
	"github.com/securestack/securestack/internal/worker"
)

type testRoundTripper func(*http.Request) (*http.Response, error)

func (f testRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDASTEndToEndVerificationRBACIsolationAndCatalog(t *testing.T) {
	srv, st, h := newTestServer(t)

	// Mock authorized HTTPS target website
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\n"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>Hello</body></html>"))
	}))
	defer ts.Close()
	tsURL, _ := url.Parse(ts.URL)
	baseTransport := ts.Client().Transport.(*http.Transport).Clone()
	baseTransport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	factory := func(_ string) *http.Client {
		return &http.Client{
			Transport: testRoundTripper(func(req *http.Request) (*http.Response, error) {
				clone := req.Clone(req.Context())
				clone.URL.Scheme = "https"
				clone.URL.Host = tsURL.Host
				clone.Host = tsURL.Host
				resp, err := baseTransport.RoundTrip(clone)
				if err == nil && resp != nil {
					resp.Request = req
				}
				return resp, err
			}),
		}
	}

	var expectedTXT string
	srv.SetDASTEnabled(true)
	srv.SetDASTVerifier(&dast.Verifier{
		LookupTXT: func(_ context.Context, _ string) ([]string, error) {
			return []string{expectedTXT}, nil
		},
	})

	blobs, _ := storage.NewLocalBlobStore(t.TempDir())
	runner, err := worker.NewRunner("test-dast", 3, st, blobs, srv.credCipher, []byte("test-pepper-32-bytes-minimum-ok!"), slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	runner.SetDASTEnabled(true)
	cfg := dast.DefaultConfig()
	cfg.RateLimitPerSec = 100
	sc := dast.NewScanner(cfg, []byte("test-pepper-32-bytes-minimum-ok!"))
	sc.HTTPClientFactory = factory
	sc.LookupCNAME = func(_ context.Context, host string) (string, error) { return host, nil }
	runner.SetDASTScanner(sc)
	srv.SetScanRunner(runner)

	// Register Owner (Org A) and Outsider (Org B)
	regA := doReq(h, "POST", "/api/v1/auth/register", map[string]string{
		"email": "owner-a@example.com", "password": "correct-horse-battery-staple", "full_name": "Owner A",
	}, "", nil, "")
	if regA.Code != http.StatusCreated {
		t.Fatalf("register A failed: %d %s", regA.Code, regA.Body.String())
	}
	var authA struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(regA.Body.Bytes(), &authA)

	orgARec := doReq(h, "POST", "/api/v1/orgs", map[string]string{
		"name": "Acme A", "slug": "acme-a",
	}, authA.AccessToken, nil, "")
	if orgARec.Code != http.StatusCreated {
		t.Fatalf("create org A failed: %d %s", orgARec.Code, orgARec.Body.String())
	}
	var orgA store.Organization
	_ = json.Unmarshal(orgARec.Body.Bytes(), &orgA)
	orgAID := orgA.ID.String()

	regB := doReq(h, "POST", "/api/v1/auth/register", map[string]string{
		"email": "owner-b@example.com", "password": "correct-horse-battery-staple", "full_name": "Owner B",
	}, "", nil, "")
	if regB.Code != http.StatusCreated {
		t.Fatalf("register B failed: %d", regB.Code)
	}
	var authB struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(regB.Body.Bytes(), &authB)

	// 1. Check 60-class vulnerability catalog endpoint
	catRec := doReq(h, "GET", "/api/v1/catalog/vulnerabilities", nil, authA.AccessToken, nil, "")
	if catRec.Code != http.StatusOK {
		t.Fatalf("catalog failed: %d %s", catRec.Code, catRec.Body.String())
	}
	var catResp struct {
		Total int   `json:"total"`
		Data  []any `json:"data"`
	}
	_ = json.Unmarshal(catRec.Body.Bytes(), &catResp)
	if catResp.Total != 60 || len(catResp.Data) != 60 {
		t.Fatalf("expected 60 catalog entries, got total=%d len=%d", catResp.Total, len(catResp.Data))
	}

	// 2. Create website project
	projRec := doReq(h, "POST", "/api/v1/orgs/"+orgAID+"/projects", map[string]any{
		"name": "Public Site", "slug": "public-site", "source_type": "website",
	}, authA.AccessToken, nil, "")
	if projRec.Code != http.StatusCreated {
		t.Fatalf("create project failed: %d %s", projRec.Code, projRec.Body.String())
	}
	var proj store.Project
	_ = json.Unmarshal(projRec.Body.Bytes(), &proj)

	// 3. Reject HTTP and private IP origins (422)
	for _, badOrigin := range []string{"http://example.com", "https://127.0.0.1", "https://169.254.169.254", "https://localhost"} {
		badRec := doReq(h, "POST", "/api/v1/orgs/"+orgAID+"/projects/"+proj.ID.String()+"/dast-targets", map[string]string{
			"origin": badOrigin, "verification_method": "dns_txt",
		}, authA.AccessToken, nil, "")
		if badRec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 for origin %q, got %d %s", badOrigin, badRec.Code, badRec.Body.String())
		}
	}

	// 4. Register valid public HTTPS target
	targetRec := doReq(h, "POST", "/api/v1/orgs/"+orgAID+"/projects/"+proj.ID.String()+"/dast-targets", map[string]string{
		"origin": "https://site.example.com", "verification_method": "dns_txt",
	}, authA.AccessToken, nil, "")
	if targetRec.Code != http.StatusCreated {
		t.Fatalf("create target failed: %d %s", targetRec.Code, targetRec.Body.String())
	}
	var target store.DASTTarget
	_ = json.Unmarshal(targetRec.Body.Bytes(), &target)
	if target.Status != "pending" || target.ExpectedValue == "" {
		t.Fatalf("unexpected target response: %+v", target)
	}

	// 5. Block scan BEFORE verification (403 TARGET_UNVERIFIED)
	preScan := doReq(h, "POST", "/api/v1/orgs/"+orgAID+"/projects/"+proj.ID.String()+"/dast-targets/"+target.ID.String()+"/scans", nil, authA.AccessToken, nil, "")
	if preScan.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before verification, got %d %s", preScan.Code, preScan.Body.String())
	}

	// 6. Cross-tenant isolation: Org B gets 404 on Org A target
	crossRec := doReq(h, "GET", "/api/v1/orgs/"+orgAID+"/projects/"+proj.ID.String()+"/dast-targets", nil, authB.AccessToken, nil, "")
	if crossRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-tenant target list, got %d", crossRec.Code)
	}

	// 7. Verification mismatch -> 422; matching TXT -> 200 verified
	expectedTXT = "wrong"
	badVerify := doReq(h, "POST", "/api/v1/orgs/"+orgAID+"/projects/"+proj.ID.String()+"/dast-targets/"+target.ID.String()+"/verify", nil, authA.AccessToken, nil, "")
	if badVerify.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on mismatched verification, got %d", badVerify.Code)
	}
	expectedTXT = target.ExpectedValue
	okVerify := doReq(h, "POST", "/api/v1/orgs/"+orgAID+"/projects/"+proj.ID.String()+"/dast-targets/"+target.ID.String()+"/verify", nil, authA.AccessToken, nil, "")
	if okVerify.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid verification, got %d %s", okVerify.Code, okVerify.Body.String())
	}

	// 8. Trigger passive website scan -> completes & stores finding_type=dast
	scanRec := doReq(h, "POST", "/api/v1/orgs/"+orgAID+"/projects/"+proj.ID.String()+"/dast-targets/"+target.ID.String()+"/scans", nil, authA.AccessToken, nil, "")
	if scanRec.Code != http.StatusOK && scanRec.Code != http.StatusAccepted {
		t.Fatalf("expected 200/202 for DAST scan, got %d %s", scanRec.Code, scanRec.Body.String())
	}
	var scResp store.Scan
	_ = json.Unmarshal(scanRec.Body.Bytes(), &scResp)
	if scResp.Status != "completed" || scResp.FindingsTotalCount == 0 {
		t.Fatalf("expected completed DAST scan with findings, got status=%s total=%d err=%v", scResp.Status, scResp.FindingsTotalCount, scResp.ErrorMessage)
	}

	fRec := doReq(h, "GET", "/api/v1/orgs/"+orgAID+"/findings?finding_type=dast", nil, authA.AccessToken, nil, "")
	if fRec.Code != http.StatusOK {
		t.Fatalf("list dast findings failed: %d", fRec.Code)
	}
	var fResp struct {
		Data []store.Finding `json:"data"`
	}
	_ = json.Unmarshal(fRec.Body.Bytes(), &fResp)
	if len(fResp.Data) == 0 {
		t.Fatalf("expected at least 1 persisted dast finding")
	}

	// 9. Viewer role cannot create or verify targets (403)
	orgUUID := orgA.ID
	viewerUser, _ := st.CreateUser(context.Background(), "viewer@example.com", "Viewer", "hash")
	inv, _ := st.CreateInvitation(context.Background(), orgUUID, viewerUser.ID, "viewer@example.com", tenant.RoleViewer, []byte("tok"), scResp.CreatedAt.Add(3600e9))
	_, _, _ = st.AcceptInvitation(context.Background(), []byte("tok"), viewerUser.ID, "viewer@example.com")
	_ = inv
	viewerTok, _ := srv.jwt.Sign(viewerUser.ID)
	vCreate := doReq(h, "POST", "/api/v1/orgs/"+orgAID+"/projects/"+proj.ID.String()+"/dast-targets", map[string]string{
		"origin": "https://other.example.com", "verification_method": "dns_txt",
	}, viewerTok, nil, "")
	if vCreate.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer creating target, got %d", vCreate.Code)
	}
}
