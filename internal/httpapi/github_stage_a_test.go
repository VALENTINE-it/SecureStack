package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/githubapp"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
	"github.com/securestack/securestack/internal/tenant"
)

type stubGitHubClient struct {
	appID                int64
	appSlug              string
	oauthToken           string
	exchangeCalls        atomic.Int32
	exchangeErr          error
	user                 githubapp.GitHubUser
	userErr              error
	ownedInstallations   map[int64]bool
	verifyErr            error
	installations        map[int64]githubapp.Installation
	getInstallErr        error
	deleteErr            error
	deletedInstallations []int64
	mu                   sync.Mutex
}

func (s *stubGitHubClient) AppID() int64 { return s.appID }

func (s *stubGitHubClient) InstallURL(state string) string {
	return "https://github.com/apps/" + s.appSlug + "/installations/new?state=" + url.QueryEscape(state)
}

func (s *stubGitHubClient) ExchangeOAuthCode(_ context.Context, code string) ([]byte, error) {
	s.exchangeCalls.Add(1)
	if s.exchangeErr != nil {
		return nil, s.exchangeErr
	}
	if code == "bad-oauth-code" {
		return nil, githubapp.ErrOAuthExchangeFailed
	}
	return []byte(s.oauthToken), nil
}

func (s *stubGitHubClient) GetAuthenticatedUser(_ context.Context, tok []byte) (githubapp.GitHubUser, error) {
	if s.userErr != nil {
		return githubapp.GitHubUser{}, s.userErr
	}
	if string(tok) != s.oauthToken {
		return githubapp.GitHubUser{}, githubapp.ErrOAuthExchangeFailed
	}
	return s.user, nil
}

func (s *stubGitHubClient) VerifyUserInstallation(_ context.Context, tok []byte, installationID int64) (bool, error) {
	if s.verifyErr != nil {
		return false, s.verifyErr
	}
	if string(tok) != s.oauthToken {
		return false, nil
	}
	return s.ownedInstallations[installationID], nil
}

func (s *stubGitHubClient) GetInstallation(_ context.Context, installationID int64) (githubapp.Installation, error) {
	if s.getInstallErr != nil {
		return githubapp.Installation{}, s.getInstallErr
	}
	inst, ok := s.installations[installationID]
	if !ok {
		return githubapp.Installation{}, githubapp.ErrInstallationNotFound
	}
	return inst, nil
}

func (s *stubGitHubClient) DeleteInstallation(_ context.Context, installationID int64) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	s.mu.Lock()
	s.deletedInstallations = append(s.deletedInstallations, installationID)
	s.mu.Unlock()
	return nil
}

func newTestServerWithCapturedLogs(t *testing.T) (*Server, *store.MemStore, http.Handler, *bytes.Buffer) {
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
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srv := NewServer(st, blobs, ring, cipher, logger, "http://localhost:5173", false)
	return srv, st, srv.Handler(), &logBuf
}

func setupOrgMember(t *testing.T, srv *Server, st *store.MemStore, orgID uuid.UUID, email string, role tenant.Role) (store.User, string) {
	t.Helper()
	ctx := context.Background()
	u, err := st.CreateUser(ctx, email, email, "hash")
	if err != nil {
		t.Fatal(err)
	}
	if orgID != uuid.Nil {
		_, tokHash, err := auth.GenerateOpaqueToken("inv_")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.CreateInvitation(ctx, orgID, u.ID, email, role, tokHash, time.Now().UTC().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.AcceptInvitation(ctx, tokHash, u.ID, email); err != nil {
			t.Fatal(err)
		}
	}
	jwtTok, err := srv.jwt.Sign(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return u, jwtTok
}

func extractStateParam(t *testing.T, installURL string) string {
	t.Helper()
	u, err := url.Parse(installURL)
	if err != nil {
		t.Fatalf("parse installURL: %v", err)
	}
	state := u.Query().Get("state")
	if !strings.HasPrefix(state, "ss_ghs_") {
		t.Fatalf("expected ss_ghs_ state prefix, got %q", state)
	}
	return state
}

func TestGitHubStageA_LifecycleRBACAndSecurityControls(t *testing.T) {
	srv, st, h, logBuf := newTestServerWithCapturedLogs(t)
	ctx := context.Background()

	ownerA, ownerAJWT := setupOrgMember(t, srv, st, uuid.Nil, "owner-a@example.test", tenant.RoleOwner)
	orgA, err := st.CreateOrganization(ctx, ownerA.ID, "Alpha Org", "alpha-org")
	if err != nil {
		t.Fatal(err)
	}
	_, memberAJWT := setupOrgMember(t, srv, st, orgA.ID, "member-a@example.test", tenant.RoleMember)
	_, adminAJWT := setupOrgMember(t, srv, st, orgA.ID, "admin-a@example.test", tenant.RoleAdmin)

	ownerB, ownerBJWT := setupOrgMember(t, srv, st, uuid.Nil, "owner-b@example.test", tenant.RoleOwner)
	orgB, err := st.CreateOrganization(ctx, ownerB.ID, "Beta Org", "beta-org")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fail-closed 503 when GitHub App integration is disabled
	rec := doReq(h, http.MethodPost, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/installations/start", nil, ownerAJWT, nil, "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when disabled, got %d (%s)", rec.Code, rec.Body.String())
	}

	stub := &stubGitHubClient{
		appID:              9911,
		appSlug:            "securestack-test-app",
		oauthToken:         "ghu_super_sensitive_user_token_value",
		user:               githubapp.GitHubUser{ID: 500, Login: "alice-dev"},
		ownedInstallations: map[int64]bool{7001: true, 7002: true},
		installations: map[int64]githubapp.Installation{
			7001: {
				ID:                  7001,
				AppID:               9911,
				Account:             githubapp.InstallationAccount{ID: 10, Login: "alpha-gh", Type: "Organization"},
				RepositorySelection: "selected",
				Permissions:         map[string]string{"contents": "read", "metadata": "read"},
			},
			7002: {
				ID:                  7002,
				AppID:               9911,
				Account:             githubapp.InstallationAccount{ID: 11, Login: "suspended-gh", Type: "Organization"},
				RepositorySelection: "all",
				SuspendedAt:         func() *time.Time { tm := time.Now().UTC(); return &tm }(),
			},
		},
	}
	srv.SetGitHubApp(stub)

	// 2. RBAC & Cross-Tenant 404 isolation
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/installations/start", nil, memberAJWT, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected member start=403, got %d", rec.Code)
	}
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/installations/start", nil, ownerBJWT, nil, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected non-member start=404, got %d", rec.Code)
	}

	// 3. Initiate installation
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/installations/start", nil, ownerAJWT, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("start failed: %d %s", rec.Code, rec.Body.String())
	}
	var startResp struct {
		InstallURL string `json:"install_url"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	stateA := extractStateParam(t, startResp.InstallURL)

	// 4. Reject callback for wrong user in same org (state bound to ownerA, not adminA)
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/callback", map[string]any{
		"state":           stateA,
		"installation_id": 7001,
		"code":            "oauth_code_secret_1",
		"setup_action":    "install",
	}, adminAJWT, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected wrong user state consumption=403, got %d", rec.Code)
	}

	// 5. Reject callback for wrong org with ownerA token (404)
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgB.ID.String()+"/integrations/github/callback", map[string]any{
		"state":           stateA,
		"installation_id": 7001,
		"code":            "oauth_code_secret_1",
		"setup_action":    "install",
	}, ownerAJWT, nil, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected wrong org=404, got %d", rec.Code)
	}

	// 6. Reject installation spoofing (installation 8888 not owned by user -> consumes state, creates 0 installations)
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/callback", map[string]any{
		"state":           stateA,
		"installation_id": 8888,
		"code":            "oauth_code_secret_spoof",
		"setup_action":    "install",
	}, ownerAJWT, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected installation spoofing=403, got %d (%s)", rec.Code, rec.Body.String())
	}
	if items, _, _ := st.ListGitHubInstallations(ctx, orgA.ID, 1, 25); len(items) != 0 {
		t.Fatalf("expected 0 installations after spoofing attempt, got %d", len(items))
	}

	// 7. State cannot be replayed after single-use consumption
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/callback", map[string]any{
		"state":           stateA,
		"installation_id": 7001,
		"code":            "oauth_code_secret_replay",
		"setup_action":    "install",
	}, ownerAJWT, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected state replay=403, got %d", rec.Code)
	}

	// 8. Concurrent replay test: fresh state sent concurrently 5x -> only 1 succeeds with OAuth call
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/installations/start", nil, ownerAJWT, nil, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	stateRace := extractStateParam(t, startResp.InstallURL)
	beforeExchange := stub.exchangeCalls.Load()

	var okCount, forbidCount atomic.Int32
	var wg sync.WaitGroup
	gate := make(chan struct{})
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-gate
			r := doReq(h, http.MethodPost, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/callback", map[string]any{
				"state":           stateRace,
				"installation_id": 7001,
				"code":            "oauth_code_race_secret",
				"setup_action":    "install",
			}, ownerAJWT, nil, "")
			switch r.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusForbidden:
				forbidCount.Add(1)
			default:
				t.Errorf("unexpected race status: %d (%s)", r.Code, r.Body.String())
			}
		}()
	}
	close(gate)
	wg.Wait()
	if okCount.Load() != 1 || forbidCount.Load() != 4 {
		t.Fatalf("expected 1 OK and 4 Forbidden under concurrent replay, got ok=%d forbid=%d", okCount.Load(), forbidCount.Load())
	}
	if stub.exchangeCalls.Load()-beforeExchange != 1 {
		t.Fatalf("expected OAuth code exchange called strictly once during race, got %d", stub.exchangeCalls.Load()-beforeExchange)
	}

	// 9. Cross-org hijacking prevented (Org B cannot claim Org A's active installation 7001)
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgB.ID.String()+"/integrations/github/installations/start", nil, ownerBJWT, nil, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	stateB := extractStateParam(t, startResp.InstallURL)
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgB.ID.String()+"/integrations/github/callback", map[string]any{
		"state":           stateB,
		"installation_id": 7001,
		"code":            "oauth_code_hijack",
		"setup_action":    "install",
	}, ownerBJWT, nil, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected cross-org installation conflict=409, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 10. OAuth failure & suspended installation & setup_action=request rejected cleanly without DB writes
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgB.ID.String()+"/integrations/github/installations/start", nil, ownerBJWT, nil, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	stateB2 := extractStateParam(t, startResp.InstallURL)
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgB.ID.String()+"/integrations/github/callback", map[string]any{
		"state":           stateB2,
		"installation_id": 7001,
		"code":            "bad-oauth-code",
		"setup_action":    "install",
	}, ownerBJWT, nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected invalid OAuth code=401, got %d", rec.Code)
	}

	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgB.ID.String()+"/integrations/github/installations/start", nil, ownerBJWT, nil, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &startResp)
	stateB3 := extractStateParam(t, startResp.InstallURL)
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgB.ID.String()+"/integrations/github/callback", map[string]any{
		"state":           stateB3,
		"installation_id": 7002,
		"code":            "oauth_code_suspended",
		"setup_action":    "install",
	}, ownerBJWT, nil, "")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected suspended installation=422, got %d", rec.Code)
	}
	rec = doReq(h, http.MethodPost, "/api/v1/orgs/"+orgB.ID.String()+"/integrations/github/callback", map[string]any{
		"state":           "any",
		"installation_id": 7001,
		"code":            "any",
		"setup_action":    "request",
	}, ownerBJWT, nil, "")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected setup_action=request=422, got %d", rec.Code)
	}

	// 11. Member can list installations; Org B cannot see Org A's installation
	rec = doReq(h, http.MethodGet, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/installations", nil, memberAJWT, nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected member list=200, got %d", rec.Code)
	}
	var listResp struct {
		Data []store.GitHubInstallation `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &listResp)
	if len(listResp.Data) != 1 || listResp.Data[0].AccountLogin != "alpha-gh" {
		t.Fatalf("unexpected installation list: %+v", listResp.Data)
	}
	instUUID := listResp.Data[0].ID

	// Org B gets 404 attempting to delete Org A's installation; member gets 403
	rec = doReq(h, http.MethodDelete, "/api/v1/orgs/"+orgB.ID.String()+"/integrations/github/installations/"+instUUID.String(), nil, ownerBJWT, nil, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected cross-tenant delete=404, got %d", rec.Code)
	}
	rec = doReq(h, http.MethodDelete, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/installations/"+instUUID.String(), nil, memberAJWT, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected member delete=403, got %d", rec.Code)
	}

	// 12. Deactivate / uninstall installation
	rec = doReq(h, http.MethodDelete, "/api/v1/orgs/"+orgA.ID.String()+"/integrations/github/installations/"+instUUID.String(), nil, adminAJWT, nil, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected admin delete=204, got %d (%s)", rec.Code, rec.Body.String())
	}
	if items, _, _ := st.ListGitHubInstallations(ctx, orgA.ID, 1, 25); len(items) != 0 {
		t.Fatalf("expected 0 active installations after delete, got %d", len(items))
	}

	// 13. Audit events recorded and ZERO secrets leaked into logs
	logs := logBuf.String()
	for _, sensitive := range []string{
		"ss_ghs_",
		"ghu_super_sensitive_user_token_value",
		"oauth_code_secret",
		"oauth_code_race_secret",
		"oauth_code_hijack",
	} {
		if strings.Contains(logs, sensitive) {
			t.Fatalf("sensitive value %q leaked into server logs: %s", sensitive, logs)
		}
	}
	audits := st.Audits()
	wantActions := map[string]bool{
		"github.installation_started":             false,
		"github.installation_verification_denied": false,
		"github.installation_connected":           false,
		"github.installation_uninstalled":         false,
	}
	for _, a := range audits {
		if _, ok := wantActions[a.Action]; ok {
			wantActions[a.Action] = true
		}
	}
	for act, seen := range wantActions {
		if !seen {
			t.Fatalf("expected audit action %q to be recorded", act)
		}
	}
}
