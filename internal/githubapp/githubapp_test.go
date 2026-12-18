package githubapp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/securestack/securestack/internal/netguard"
)

func genRSAKeyPEM(t *testing.T, bits int, pkcs8 bool) ([]byte, *rsa.PrivateKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	if pkcs8 {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), k
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}), k
}

func TestParseRSAPrivateKeyAndAppJWT(t *testing.T) {
	pem1, _ := genRSAKeyPEM(t, 2048, false)
	pem8, _ := genRSAKeyPEM(t, 2048, true)
	otherPEM, _ := genRSAKeyPEM(t, 2048, false)
	weakPEM, _ := genRSAKeyPEM(t, 1024, false)

	if _, err := ParseRSAPrivateKey(pem1); err != nil {
		t.Fatalf("PKCS#1 parse failed: %v", err)
	}
	if _, err := ParseRSAPrivateKey(pem8); err != nil {
		t.Fatalf("PKCS#8 parse failed: %v", err)
	}
	if _, err := ParseRSAPrivateKey(weakPEM); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("expected weak 1024-bit RSA key rejection, got %v", err)
	}
	if _, err := ParseRSAPrivateKey([]byte("invalid pem")); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatalf("expected invalid PEM rejection, got %v", err)
	}

	signer, err := NewAppTokenSigner(98765, pem8)
	if err != nil {
		t.Fatal(err)
	}
	fixedNow := time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)
	signer.SetNowFunc(func() time.Time { return fixedNow })

	tok, err := signer.MintAppJWT()
	if err != nil {
		t.Fatalf("MintAppJWT failed: %v", err)
	}
	claims, err := VerifyAppJWT(tok, signer.PublicKey(), 98765, fixedNow)
	if err != nil {
		t.Fatalf("VerifyAppJWT failed: %v", err)
	}
	if claims.Iss != "98765" || claims.Iat != fixedNow.Add(-60*time.Second).Unix() || claims.Exp != fixedNow.Add(9*time.Minute).Unix() {
		t.Fatalf("unexpected JWT claims: %+v", claims)
	}

	// Expired JWT fails
	if _, err := VerifyAppJWT(tok, signer.PublicKey(), 98765, fixedNow.Add(10*time.Minute)); !errors.Is(err, ErrInvalidAppJWT) {
		t.Fatalf("expected expired JWT to fail")
	}
	// Wrong App ID fails
	if _, err := VerifyAppJWT(tok, signer.PublicKey(), 11111, fixedNow); !errors.Is(err, ErrInvalidAppJWT) {
		t.Fatalf("expected wrong App ID verification to fail")
	}
	// Wrong key fails
	otherKey, _ := ParseRSAPrivateKey(otherPEM)
	if _, err := VerifyAppJWT(tok, &otherKey.PublicKey, 98765, fixedNow); !errors.Is(err, ErrInvalidAppJWT) {
		t.Fatalf("expected wrong public key verification to fail")
	}
}

func TestClientOAuthVerificationAndHostAllowlist(t *testing.T) {
	pemBytes, _ := genRSAKeyPEM(t, 2048, false)
	prodCfg := ClientConfig{
		AppID:         424242,
		AppSlug:       "securestack-app",
		ClientID:      "Iv1.client123",
		ClientSecret:  []byte("super-secret-oauth-client-secret"),
		PrivateKeyPEM: pemBytes,
	}

	// Production NewClient locks host allowlists to api.github.com and github.com
	prodClient, err := NewClient(prodCfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	if u := prodClient.InstallURL("ss_ghs_abc+123="); !strings.HasPrefix(u, "https://github.com/apps/securestack-app/installations/new?state=ss_ghs_abc%2B123%3D") {
		t.Fatalf("unexpected install URL: %s", u)
	}
	// Production HTTP client must reject arbitrary non-github hosts at hop 0
	req, _ := http.NewRequest(http.MethodGet, "https://evil.example/app/installations/1", nil)
	if _, err := prodClient.apiHTTP.Do(req); !errors.Is(err, netguard.ErrRedirectBlocked) {
		t.Fatalf("expected apiHTTP to reject non-api.github.com host, got %v", err)
	}

	// Mock GitHub OAuth & REST API
	const mockUserToken = "ghu_very_secret_oauth_token"
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/login/oauth/access_token":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["code"] == "bad-code" {
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad_verification_code"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": mockUserToken, "token_type": "bearer"})
		case r.Method == http.MethodGet && r.URL.Path == "/user":
			if r.Header.Get("Authorization") != "Bearer "+mockUserToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(GitHubUser{ID: 777, Login: "octocat"})
		case r.Method == http.MethodGet && r.URL.Path == "/user/installations":
			if r.Header.Get("Authorization") != "Bearer "+mockUserToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_count": 1,
				"installations": []map[string]any{
					{"id": 9001, "app_id": 424242},
					{"id": 9002, "app_id": 999999}, // wrong app_id
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/app/installations/9001":
			authHdr := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if _, verr := VerifyAppJWT(authHdr, prodClient.signer.PublicKey(), 424242, time.Now()); verr != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(Installation{
				ID:                  9001,
				AppID:               424242,
				Account:             InstallationAccount{ID: 1001, Login: "acme-org", Type: "Organization"},
				RepositorySelection: "selected",
				Permissions:         map[string]string{"contents": "read", "metadata": "read"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/app/installations/9999":
			_ = json.NewEncoder(w).Encode(Installation{
				ID:                  9998, // mismatched ID!
				AppID:               424242,
				Account:             InstallationAccount{ID: 1001, Login: "acme-org", Type: "Organization"},
				RepositorySelection: "all",
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/app/installations/9001":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/app/installations/4040":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockSrv.Close()

	client, err := NewClientWithHTTP(prodCfg, mockSrv.URL, mockSrv.URL, mockSrv.Client(), mockSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Bad OAuth code must fail without echoing secret
	if _, err := client.ExchangeOAuthCode(ctx, "bad-code"); !errors.Is(err, ErrOAuthExchangeFailed) || strings.Contains(err.Error(), "bad-code") || strings.Contains(err.Error(), "super-secret") {
		t.Fatalf("expected ErrOAuthExchangeFailed without secret echo, got %v", err)
	}

	tok, err := client.ExchangeOAuthCode(ctx, "good-code")
	if err != nil || string(tok) != mockUserToken {
		t.Fatalf("ExchangeOAuthCode failed: err=%v", err)
	}

	u, err := client.GetAuthenticatedUser(ctx, tok)
	if err != nil || u.Login != "octocat" || u.ID != 777 {
		t.Fatalf("GetAuthenticatedUser failed: %+v err=%v", u, err)
	}

	ok, err := client.VerifyUserInstallation(ctx, tok, 9001)
	if err != nil || !ok {
		t.Fatalf("expected installation 9001 to be verified, ok=%v err=%v", ok, err)
	}
	// Installation owned by another app or unknown ID must return false
	if ok, err := client.VerifyUserInstallation(ctx, tok, 9002); err != nil || ok {
		t.Fatalf("expected wrong app_id installation to fail, ok=%v err=%v", ok, err)
	}
	if ok, err := client.VerifyUserInstallation(ctx, tok, 555555); err != nil || ok {
		t.Fatalf("expected unowned installation spoofing attempt to return false, ok=%v err=%v", ok, err)
	}

	inst, err := client.GetInstallation(ctx, 9001)
	if err != nil || inst.Account.Login != "acme-org" || inst.Account.Type != "Organization" {
		t.Fatalf("GetInstallation failed: %+v err=%v", inst, err)
	}
	if _, err := client.GetInstallation(ctx, 9999); !errors.Is(err, ErrInvalidGitHubResponse) {
		t.Fatalf("expected mismatched installation ID rejection, got %v", err)
	}
	if err := client.DeleteInstallation(ctx, 9001); err != nil {
		t.Fatalf("DeleteInstallation 204 failed: %v", err)
	}
	if err := client.DeleteInstallation(ctx, 4040); err != nil {
		t.Fatalf("DeleteInstallation 404 idempotent check failed: %v", err)
	}
}
