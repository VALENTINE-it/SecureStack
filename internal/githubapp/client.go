package githubapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/securestack/securestack/internal/netguard"
)

const (
	DefaultAPIBaseURL   = "https://api.github.com"
	DefaultOAuthBaseURL = "https://github.com"
	maxAPIResponseBytes = 4 << 20 // 4 MiB
	maxInstallPages     = 20
)

var (
	ErrOAuthExchangeFailed   = errors.New("github oauth code exchange failed")
	ErrGitHubAPI             = errors.New("github api request failed")
	ErrInstallationNotFound  = errors.New("github installation not found")
	ErrInvalidGitHubResponse = errors.New("invalid github api response")
	appSlugRegex             = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
)

// ClientConfig holds validated runtime settings for the GitHub App client.
type ClientConfig struct {
	AppID         int64
	AppSlug       string
	ClientID      string
	ClientSecret  []byte
	PrivateKeyPEM []byte
}

// GitHubUser represents verified identity attributes from GitHub GET /user.
type GitHubUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// InstallationAccount describes the GitHub account owning an installation.
type InstallationAccount struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Type  string `json:"type"`
}

// Installation describes a verified GitHub App installation returned by GET /app/installations/{id}.
type Installation struct {
	ID                  int64               `json:"id"`
	AppID               int64               `json:"app_id"`
	Account             InstallationAccount `json:"account"`
	RepositorySelection string              `json:"repository_selection"`
	Permissions         map[string]string   `json:"permissions"`
	SuspendedAt         *time.Time          `json:"suspended_at"`
}

// InstallationClient defines the Stage A GitHub App integration boundary.
type InstallationClient interface {
	AppID() int64
	InstallURL(state string) string
	ExchangeOAuthCode(ctx context.Context, code string) ([]byte, error)
	GetAuthenticatedUser(ctx context.Context, userAccessToken []byte) (GitHubUser, error)
	VerifyUserInstallation(ctx context.Context, userAccessToken []byte, installationID int64) (bool, error)
	GetInstallation(ctx context.Context, installationID int64) (Installation, error)
	DeleteInstallation(ctx context.Context, installationID int64) error
}

// Client communicates exclusively with api.github.com and github.com over SafeHTTPClient.
type Client struct {
	appID        int64
	appSlug      string
	clientID     string
	clientSecret []byte
	signer       *AppTokenSigner
	apiBaseURL   string
	oauthBaseURL string
	apiHTTP      *http.Client
	oauthHTTP    *http.Client
}

// NewClient constructs a production GitHub App client locked to api.github.com and github.com.
func NewClient(cfg ClientConfig) (*Client, error) {
	apiHTTP := netguard.SafeHTTPClient(nil, []string{"api.github.com"})
	oauthHTTP := netguard.SafeHTTPClient(nil, []string{"github.com"})
	return NewClientWithHTTP(cfg, DefaultAPIBaseURL, DefaultOAuthBaseURL, apiHTTP, oauthHTTP)
}

// NewClientWithHTTP allows injecting mock HTTP clients/base URLs strictly for unit tests.
func NewClientWithHTTP(cfg ClientConfig, apiBaseURL, oauthBaseURL string, apiHTTP, oauthHTTP *http.Client) (*Client, error) {
	if !appSlugRegex.MatchString(strings.ToLower(strings.TrimSpace(cfg.AppSlug))) {
		return nil, errors.New("invalid github app slug")
	}
	if strings.TrimSpace(cfg.ClientID) == "" || len(cfg.ClientSecret) == 0 {
		return nil, errors.New("github oauth client credentials are required")
	}
	signer, err := NewAppTokenSigner(cfg.AppID, cfg.PrivateKeyPEM)
	if err != nil {
		return nil, err
	}
	if apiHTTP == nil || oauthHTTP == nil {
		return nil, errors.New("http clients must not be nil")
	}
	secretCopy := make([]byte, len(cfg.ClientSecret))
	copy(secretCopy, cfg.ClientSecret)
	return &Client{
		appID:        cfg.AppID,
		appSlug:      strings.ToLower(strings.TrimSpace(cfg.AppSlug)),
		clientID:     strings.TrimSpace(cfg.ClientID),
		clientSecret: secretCopy,
		signer:       signer,
		apiBaseURL:   strings.TrimRight(apiBaseURL, "/"),
		oauthBaseURL: strings.TrimRight(oauthBaseURL, "/"),
		apiHTTP:      apiHTTP,
		oauthHTTP:    oauthHTTP,
	}, nil
}

func (c *Client) AppID() int64 {
	return c.appID
}

// InstallURL builds the GitHub App installation URL carrying an opaque CSRF state token.
func (c *Client) InstallURL(state string) string {
	return fmt.Sprintf("%s/apps/%s/installations/new?state=%s",
		c.oauthBaseURL,
		url.PathEscape(c.appSlug),
		url.QueryEscape(state),
	)
}

// ExchangeOAuthCode exchanges an OAuth installation callback code for a short-lived user token.
// Callers must immediately clear the returned byte slice when done.
func (c *Client) ExchangeOAuthCode(ctx context.Context, code string) ([]byte, error) {
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, fmt.Errorf("%w: empty code", ErrOAuthExchangeFailed)
	}
	bodyBytes, err := json.Marshal(map[string]string{
		"client_id":     c.clientID,
		"client_secret": string(c.clientSecret),
		"code":          code,
	})
	if err != nil {
		return nil, err
	}
	defer clear(bodyBytes)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.oauthBaseURL+"/login/oauth/access_token", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SecureStack-GitHubApp/1.1")

	resp, err := c.oauthHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: network error", ErrGitHubAPI)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("%w: read response failed", ErrGitHubAPI)
	}
	defer clear(raw)

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrOAuthExchangeFailed, resp.StatusCode)
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("%w: invalid response payload", ErrOAuthExchangeFailed)
	}
	if parsed.Error != "" || strings.TrimSpace(parsed.AccessToken) == "" {
		return nil, ErrOAuthExchangeFailed
	}
	tok := []byte(strings.TrimSpace(parsed.AccessToken))
	return tok, nil
}

// GetAuthenticatedUser retrieves the authenticated GitHub user identity using a user OAuth token.
func (c *Client) GetAuthenticatedUser(ctx context.Context, userAccessToken []byte) (GitHubUser, error) {
	if len(userAccessToken) == 0 {
		return GitHubUser{}, ErrOAuthExchangeFailed
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiBaseURL+"/user", nil)
	if err != nil {
		return GitHubUser{}, err
	}
	setGitHubAPIHeaders(req, string(userAccessToken))

	resp, err := c.apiHTTP.Do(req)
	if err != nil {
		return GitHubUser{}, fmt.Errorf("%w: network error", ErrGitHubAPI)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return GitHubUser{}, fmt.Errorf("%w: user lookup status %d", ErrGitHubAPI, resp.StatusCode)
	}
	var out GitHubUser
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIResponseBytes)).Decode(&out); err != nil {
		return GitHubUser{}, fmt.Errorf("%w: decode user failed", ErrInvalidGitHubResponse)
	}
	if out.ID <= 0 || strings.TrimSpace(out.Login) == "" {
		return GitHubUser{}, fmt.Errorf("%w: incomplete user profile", ErrInvalidGitHubResponse)
	}
	return out, nil
}

// VerifyUserInstallation verifies via GET /user/installations that the OAuth-authenticated
// GitHub user has authorized access to installationID for this App.
func (c *Client) VerifyUserInstallation(ctx context.Context, userAccessToken []byte, installationID int64) (bool, error) {
	if len(userAccessToken) == 0 || installationID <= 0 {
		return false, nil
	}
	for page := 1; page <= maxInstallPages; page++ {
		u := fmt.Sprintf("%s/user/installations?per_page=100&page=%d", c.apiBaseURL, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return false, err
		}
		setGitHubAPIHeaders(req, string(userAccessToken))

		resp, err := c.apiHTTP.Do(req)
		if err != nil {
			return false, fmt.Errorf("%w: network error", ErrGitHubAPI)
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
		_ = resp.Body.Close()
		if rerr != nil {
			return false, fmt.Errorf("%w: read installations failed", ErrGitHubAPI)
		}
		if resp.StatusCode != http.StatusOK {
			return false, fmt.Errorf("%w: user installations status %d", ErrGitHubAPI, resp.StatusCode)
		}

		var body struct {
			TotalCount    int `json:"total_count"`
			Installations []struct {
				ID    int64 `json:"id"`
				AppID int64 `json:"app_id"`
			} `json:"installations"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			return false, fmt.Errorf("%w: decode user installations failed", ErrInvalidGitHubResponse)
		}
		for _, inst := range body.Installations {
			if inst.ID == installationID {
				if inst.AppID != 0 && inst.AppID != c.appID {
					return false, nil
				}
				return true, nil
			}
		}
		if len(body.Installations) < 100 || page*100 >= body.TotalCount {
			break
		}
	}
	return false, nil
}

// GetInstallation fetches installation metadata using an RS256 App JWT and validates identity invariants.
func (c *Client) GetInstallation(ctx context.Context, installationID int64) (Installation, error) {
	if installationID <= 0 {
		return Installation{}, ErrInvalidGitHubResponse
	}
	appJWT, err := c.signer.MintAppJWT()
	if err != nil {
		return Installation{}, err
	}

	u := fmt.Sprintf("%s/app/installations/%s", c.apiBaseURL, strconv.FormatInt(installationID, 10))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return Installation{}, err
	}
	setGitHubAPIHeaders(req, appJWT)

	resp, err := c.apiHTTP.Do(req)
	if err != nil {
		return Installation{}, fmt.Errorf("%w: network error", ErrGitHubAPI)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return Installation{}, ErrInstallationNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return Installation{}, fmt.Errorf("%w: installation lookup status %d", ErrGitHubAPI, resp.StatusCode)
	}

	var out Installation
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAPIResponseBytes)).Decode(&out); err != nil {
		return Installation{}, fmt.Errorf("%w: decode installation failed", ErrInvalidGitHubResponse)
	}
	if out.ID != installationID {
		return Installation{}, fmt.Errorf("%w: installation id mismatch", ErrInvalidGitHubResponse)
	}
	if out.AppID != 0 && out.AppID != c.appID {
		return Installation{}, fmt.Errorf("%w: app id mismatch", ErrInvalidGitHubResponse)
	}
	if out.Account.ID <= 0 || strings.TrimSpace(out.Account.Login) == "" {
		return Installation{}, fmt.Errorf("%w: missing installation account", ErrInvalidGitHubResponse)
	}
	if out.Account.Type != "User" && out.Account.Type != "Organization" {
		return Installation{}, fmt.Errorf("%w: invalid account type", ErrInvalidGitHubResponse)
	}
	if out.RepositorySelection != "all" && out.RepositorySelection != "selected" {
		return Installation{}, fmt.Errorf("%w: invalid repository selection", ErrInvalidGitHubResponse)
	}
	return out, nil
}

// DeleteInstallation uninstalls a GitHub App installation via DELETE /app/installations/{id}.
// HTTP 404 is treated as idempotent success since the installation is already removed on GitHub.
func (c *Client) DeleteInstallation(ctx context.Context, installationID int64) error {
	if installationID <= 0 {
		return ErrInvalidGitHubResponse
	}
	appJWT, err := c.signer.MintAppJWT()
	if err != nil {
		return err
	}

	u := fmt.Sprintf("%s/app/installations/%s", c.apiBaseURL, strconv.FormatInt(installationID, 10))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	setGitHubAPIHeaders(req, appJWT)

	resp, err := c.apiHTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%w: network error", ErrGitHubAPI)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotFound {
		return nil
	}
	return fmt.Errorf("%w: delete installation status %d", ErrGitHubAPI, resp.StatusCode)
}

func setGitHubAPIHeaders(req *http.Request, bearerToken string) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "SecureStack-GitHubApp/1.1")
	req.Header.Set("Authorization", "Bearer "+bearerToken)
}
