package scanner

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/securestack/securestack/internal/netguard"
)

func createTestBareRepo(t *testing.T) (bareDir string, commitSHA string) {
	t.Helper()
	root := t.TempDir()
	workDir := filepath.Join(root, "work")
	bareDir = filepath.Join(root, "bare.git")

	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=/usr/bin:/bin",
			"HOME=" + root,
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "init", "-b", "main")
	runGit(workDir, "config", "user.name", "Test User")
	runGit(workDir, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(workDir, "README.md"), []byte("# SecureStack Test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", "README.md")
	runGit(workDir, "commit", "-m", "initial commit")
	commitSHA = runGit(workDir, "rev-parse", "HEAD")

	runGit(root, "clone", "--bare", workDir, bareDir)
	return bareDir, commitSHA
}

func startSmartHTTPGitServer(t *testing.T, bareDir string, expectedPAT string, rejectWithEcho bool) (*httptest.Server, *string) {
	t.Helper()
	var seenPAT string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		seenPAT = pass
		if rejectWithEcho || !ok || user != "x-access-token" || pass != expectedPAT {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			body := fmt.Sprintf("unauthorized token=%s b64=%s", expectedPAT, base64.StdEncoding.EncodeToString([]byte(expectedPAT)))
			http.Error(w, body, http.StatusUnauthorized)
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repo.git/info/refs" && r.URL.Query().Get("service") == "git-upload-pack":
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			pkt := "# service=git-upload-pack\n"
			_, _ = fmt.Fprintf(w, "%04x%s0000", len(pkt)+4, pkt)
			cmd := exec.CommandContext(r.Context(), "git", "upload-pack", "--stateless-rpc", "--advertise-refs", bareDir)
			out, err := cmd.Output()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(out)

		case r.Method == http.MethodPost && r.URL.Path == "/repo.git/git-upload-pack":
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
			var reqBody io.Reader = r.Body
			if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
				gz, err := gzip.NewReader(r.Body)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				defer gz.Close()
				reqBody = gz
			}
			cmd := exec.CommandContext(r.Context(), "git", "upload-pack", "--stateless-rpc", bareDir)
			cmd.Stdin = reqBody
			var out bytes.Buffer
			cmd.Stdout = &out
			if err := cmd.Run(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(out.Bytes())

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &seenPAT
}

func TestCloneGitRepository_AdversarialPATsNoShellExecution(t *testing.T) {
	bareDir, expectedSHA := createTestBareRepo(t)
	canaryDir := t.TempDir()

	tests := []struct {
		name  string
		token string
	}{
		{
			name:  "command substitution dollar parens",
			token: "$(touch " + filepath.Join(canaryDir, "pwn_dollar") + ")",
		},
		{
			name:  "backtick execution",
			token: "`touch " + filepath.Join(canaryDir, "pwn_backtick") + "`",
		},
		{
			name:  "double and single quotes",
			token: `tok"double'single`,
		},
		{
			name:  "semicolons",
			token: "tok;touch " + filepath.Join(canaryDir, "pwn_semi") + ";echo",
		},
		{
			name:  "dollar variable expansion",
			token: "$HOME$PATH$IFS$(id)",
		},
		{
			name:  "newlines and INI-style injection",
			token: "line1\n$(touch " + filepath.Join(canaryDir, "pwn_nl") + ")\n[core]\nsshCommand=touch " + filepath.Join(canaryDir, "pwn_ini"),
		},
		{
			name:  "shell metacharacters",
			token: `a|b&c>d<e\f!g*h?i~j`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, seenPAT := startSmartHTTPGitServer(t, bareDir, tc.token, false)
			destDir := filepath.Join(t.TempDir(), "checkout")
			var capturedAuxDir string

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			sha, err := cloneGitRepository(ctx, srv.URL+"/repo.git", "main", []byte(tc.token), destDir, gitCloneOptions{
				allowUnsafeTestTransport: true,
				skipProxy:                true,
				onAuxDir: func(d string) {
					capturedAuxDir = d
				},
			})
			if err != nil {
				t.Fatalf("cloneGitRepository failed for adversarial token %q: %v", tc.token, err)
			}
			if sha != expectedSHA {
				t.Fatalf("expected commit %s, got %s", expectedSHA, sha)
			}
			if *seenPAT != tc.token {
				t.Fatalf("server received %q, want exact %q", *seenPAT, tc.token)
			}

			// Verify .git directory was removed post-clone
			if _, err := os.Stat(filepath.Join(destDir, ".git")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected .git directory to be removed, stat err=%v", err)
			}
			// Verify README.md cloned intact
			if _, err := os.Stat(filepath.Join(destDir, "README.md")); err != nil {
				t.Fatalf("expected cloned README.md: %v", err)
			}
			// Verify temporary credential directory and files were completely removed
			if capturedAuxDir == "" {
				t.Fatalf("expected auxDir callback to fire")
			}
			if _, err := os.Stat(capturedAuxDir); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected auxDir %s to be cleaned up, stat err=%v", capturedAuxDir, err)
			}
		})
	}

	// Confirm zero canary files were created by any shell execution
	entries, err := os.ReadDir(canaryDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("COMMAND INJECTION DETECTED: canary files created: %v", entries)
	}
}

func TestCloneGitRepository_FailureCleanupAndCredentialScrubbing(t *testing.T) {
	bareDir, _ := createTestBareRepo(t)
	secretPAT := "$(id)_secret_pat_never_leak_987654"
	srv, _ := startSmartHTTPGitServer(t, bareDir, secretPAT, true)
	destDir := filepath.Join(t.TempDir(), "checkout-fail")

	var capturedAuxDir string
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	_, err := cloneGitRepository(ctx, srv.URL+"/repo.git", "main", []byte(secretPAT), destDir, gitCloneOptions{
		allowUnsafeTestTransport: true,
		skipProxy:                true,
		onAuxDir: func(d string) {
			capturedAuxDir = d
		},
	})
	if err == nil {
		t.Fatalf("expected clone failure on 401")
	}

	errText := err.Error()
	rawB64 := base64.StdEncoding.EncodeToString([]byte(secretPAT))
	basicB64 := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + secretPAT))
	for _, leak := range []string{secretPAT, rawB64, basicB64} {
		if strings.Contains(errText, leak) {
			t.Fatalf("credential material %q leaked in error: %s", leak, errText)
		}
	}

	if capturedAuxDir == "" {
		t.Fatalf("expected auxDir callback to fire")
	}
	if _, statErr := os.Stat(capturedAuxDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected auxDir %s to be cleaned up on failure, stat err=%v", capturedAuxDir, statErr)
	}
}

func TestCloneGitRepository_RejectsUnsafeURLAndBranch(t *testing.T) {
	destDir := filepath.Join(t.TempDir(), "out")
	if _, err := CloneGitRepository(context.Background(), "http://127.0.0.1/repo.git", "main", nil, destDir); !errors.Is(err, netguard.ErrInvalidRepoURL) {
		t.Fatalf("expected ErrInvalidRepoURL, got %v", err)
	}
	if _, err := CloneGitRepository(context.Background(), "https://github.com/acme/repo.git", "-u=evil", nil, destDir); !errors.Is(err, netguard.ErrInvalidBranchRef) {
		t.Fatalf("expected ErrInvalidBranchRef, got %v", err)
	}
}
