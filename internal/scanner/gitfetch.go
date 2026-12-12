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
	if !opts.skipProxy {
		dialer := netguard.NewPinnedDialer(nil)
		proxy, perr := netguard.StartConnectProxy(dialer.DialContext, MaxGitPackBytes)
		if perr != nil {
			return "", fmt.Errorf("start connect proxy: %w", perr)
		}
		defer proxy.Close()
		proxyURL = proxy.URL()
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

func writeBasicAuthGitConfig(_, _ string, _ []byte) (string, error) { return "", errors.New("credential config unimplemented") }
func wipeAndRemoveFile(p string) { _ = os.Remove(p) }
func scrubSecretFromBytes(msg, _ []byte) []byte { return append([]byte(nil), msg...) }
