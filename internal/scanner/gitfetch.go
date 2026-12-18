package scanner

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/securestack/securestack/internal/netguard"
)

const MaxGitPackBytes int64 = 100 * 1024 * 1024

type gitCloneOptions struct {
	allowUnsafeTestTransport bool
	skipProxy                bool
	onAuxDir                 func(string)
}

// CloneGitRepository performs a hardened shallow Git clone into destDir using an
// isolated environment, disabled submodules/hooks/symlinks/redirects, an in-process
// pinned-IP CONNECT proxy, shell-free ephemeral credential config, and immediate .git/ removal.
func CloneGitRepository(
	ctx context.Context,
	repoURL string,
	branch string,
	token []byte,
	destDir string,
) (commitSHA string, err error) {
	return cloneGitRepository(ctx, repoURL, branch, token, destDir, gitCloneOptions{})
}

func cloneGitRepository(
	ctx context.Context,
	repoURL string,
	branch string,
	token []byte,
	destDir string,
	opts gitCloneOptions,
) (commitSHA string, err error) {
	var parsedURL *url.URL
	if opts.allowUnsafeTestTransport {
		parsedURL, err = url.Parse(strings.TrimSpace(repoURL))
		if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
			return "", netguard.ErrInvalidRepoURL
		}
	} else {
		parsedURL, err = netguard.ValidateRepositoryURL(repoURL)
		if err != nil {
			return "", err
		}
	}
	if err := netguard.ValidateBranchRef(branch); err != nil {
		return "", err
	}

	origin, err := safeGitOrigin(parsedURL)
	if err != nil {
		return "", err
	}

	var proxyURL string
	var proxyAuthToken string
	if !opts.skipProxy {
		dialer := netguard.NewPinnedDialer(nil)
		proxy, perr := netguard.StartConnectProxy(dialer.DialContext, MaxGitPackBytes)
		if perr != nil {
			return "", fmt.Errorf("start connect proxy: %w", perr)
		}
		defer proxy.Close()
		proxyURL = proxy.URL()
		proxyAuthToken = proxy.AuthToken()
	}

	// Isolated 0700 HOME & credential directory outside the scanned checkout
	auxDir, err := os.MkdirTemp("", "ss-git-aux-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(auxDir)
	_ = os.Chmod(auxDir, 0o700)
	if opts.onAuxDir != nil {
		opts.onAuxDir(auxDir)
	}

	homeDir := filepath.Join(auxDir, "home")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return "", err
	}

	baseEnv := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + homeDir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
	}
	if opts.allowUnsafeTestTransport {
		baseEnv = append(baseEnv, "GIT_ALLOW_PROTOCOL=https:http")
	} else {
		baseEnv = append(baseEnv, "GIT_ALLOW_PROTOCOL=https")
	}

	cloneEnv := append([]string(nil), baseEnv...)
	var credCfgPath string
	var cleanupCredFile func()
	if len(token) > 0 {
		var cerr error
		credCfgPath, cerr = writeBasicAuthGitConfig(auxDir, origin, token)
		if cerr != nil {
			return "", cerr
		}
		cleanupCredFile = func() {
			wipeAndRemoveFile(credCfgPath)
		}
		defer cleanupCredFile()
		cloneEnv = append(cloneEnv, "GIT_CONFIG_GLOBAL="+credCfgPath)
	} else {
		cloneEnv = append(cloneEnv, "GIT_CONFIG_GLOBAL=/dev/null")
	}

	revEnv := append(append([]string(nil), baseEnv...), "GIT_CONFIG_GLOBAL=/dev/null")

	args := []string{
		"-c", "protocol.allow=never",
	}
	if opts.allowUnsafeTestTransport {
		args = append(args, "-c", "protocol.http.allow=always")
	}
	args = append(args,
		"-c", "protocol.https.allow=always",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.symlinks=false",
		"-c", "core.fsmonitor=false",
		"-c", "core.sshCommand=/bin/false",
		"-c", "core.pager=cat",
		"-c", "credential.helper=",
		"-c", "filter.lfs.process=",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.clean=",
		"-c", "submodule.recurse=false",
		"-c", "http.followRedirects=false",
	)
	if proxyURL != "" {
		args = append(args, "-c", "http.proxy="+proxyURL)
	}
	args = append(args,
		"-c", "transfer.fsckObjects=true",
		"-c", "fetch.fsckObjects=true",
		"clone",
		"--depth=1",
		"--single-branch",
		"--no-tags",
		"--branch", branch,
		"--",
		repoURL,
		destDir,
	)

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = cloneEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second

	runErr := cmd.Run()
	if cleanupCredFile != nil {
		cleanupCredFile()
	}
	if runErr != nil {
		scrubbed := scrubSecretFromBytes(stderr.Bytes(), token)
		if proxyAuthToken != "" {
			scrubbed = scrubSecretFromBytes(scrubbed, []byte(proxyAuthToken))
		}
		if proxyURL != "" {
			scrubbed = scrubSecretFromBytes(scrubbed, []byte(proxyURL))
		}
		return "", fmt.Errorf("git clone failed: %s", strings.TrimSpace(string(scrubbed)))
	}

	// Capture HEAD commit SHA, then remove .git/ before Phase 2 scanning
	revCmd := exec.CommandContext(ctx, "git", "-C", destDir, "rev-parse", "HEAD")
	revCmd.Env = revEnv
	if shaBytes, revErr := revCmd.Output(); revErr == nil {
		commitSHA = strings.TrimSpace(string(shaBytes))
	}
	if err := os.RemoveAll(filepath.Join(destDir, ".git")); err != nil {
		return "", fmt.Errorf("remove .git metadata: %w", err)
	}

	// Verify no symlinks or oversized files escaped into checkout
	var totalSize int64
	var fileCount int
	err = filepath.WalkDir(destDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("repository contains forbidden symlink")
		}
		if !d.IsDir() {
			fileCount++
			if fileCount > MaxArchiveEntries {
				return ErrArchiveTooLarge
			}
			info, ierr := d.Info()
			if ierr == nil {
				totalSize += info.Size()
				if totalSize > MaxArchiveUncompressedBytes {
					return ErrArchiveTooLarge
				}
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}

	return commitSHA, nil
}

func safeGitOrigin(u *url.URL) (string, error) {
	origin := strings.ToLower(u.Scheme) + "://" + u.Host + "/"
	if strings.ContainsAny(origin, "\r\n\"\\[]\x00") {
		return "", netguard.ErrInvalidRepoURL
	}
	return origin, nil
}

// writeBasicAuthGitConfig writes an origin-scoped Git extraHeader configuration file
// containing strictly base64-encoded Basic credentials. No shell interpreter is ever invoked
// and base64 output is strictly [A-Za-z0-9+/=], preventing INI/header/shell injection.
func writeBasicAuthGitConfig(auxDir, origin string, token []byte) (string, error) {
	const userPrefix = "x-access-token:"
	rawCred := make([]byte, 0, len(userPrefix)+len(token))
	rawCred = append(rawCred, userPrefix...)
	rawCred = append(rawCred, token...)
	defer clear(rawCred)

	b64Buf := make([]byte, base64.StdEncoding.EncodedLen(len(rawCred)))
	base64.StdEncoding.Encode(b64Buf, rawCred)
	defer clear(b64Buf)

	var cfg bytes.Buffer
	defer clear(cfg.Bytes())
	cfg.WriteString("[http \"")
	cfg.WriteString(origin)
	cfg.WriteString("\"]\n\textraHeader = Authorization: Basic ")
	cfg.Write(b64Buf)
	cfg.WriteByte('\n')

	credCfgPath := filepath.Join(auxDir, "cred.cfg")
	f, err := os.OpenFile(credCfgPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("create credential config: %w", err)
	}
	_, werr := f.Write(cfg.Bytes())
	cerr := f.Close()
	if werr != nil {
		wipeAndRemoveFile(credCfgPath)
		return "", fmt.Errorf("write credential config: %w", werr)
	}
	if cerr != nil {
		wipeAndRemoveFile(credCfgPath)
		return "", fmt.Errorf("close credential config: %w", cerr)
	}
	return credCfgPath, nil
}

func wipeAndRemoveFile(path string) {
	if path == "" {
		return
	}
	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		if f, oerr := os.OpenFile(path, os.O_WRONLY, 0o600); oerr == nil {
			zeros := make([]byte, info.Size())
			_, _ = f.WriteAt(zeros, 0)
			_ = f.Close()
		}
	}
	_ = os.Remove(path)
}

func scrubSecretFromBytes(msg, token []byte) []byte {
	out := append([]byte(nil), msg...)
	if len(token) == 0 {
		return out
	}

	rawCred := make([]byte, 0, len("x-access-token:")+len(token))
	rawCred = append(rawCred, "x-access-token:"...)
	rawCred = append(rawCred, token...)
	defer clear(rawCred)

	candidates := [][]byte{
		token,
		[]byte(base64.StdEncoding.EncodeToString(token)),
		[]byte(base64.StdEncoding.EncodeToString(rawCred)),
	}
	tokenStr := string(token)
	if qe := url.QueryEscape(tokenStr); qe != "" && qe != tokenStr {
		candidates = append(candidates, []byte(qe))
	}
	if pe := url.PathEscape(tokenStr); pe != "" && pe != tokenStr {
		candidates = append(candidates, []byte(pe))
	}

	redacted := []byte("[REDACTED]")
	for _, c := range candidates {
		if len(c) > 0 {
			out = bytes.ReplaceAll(out, c, redacted)
		}
	}
	return out
}
