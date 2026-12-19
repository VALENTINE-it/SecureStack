package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/netguard"
	"github.com/securestack/securestack/internal/scanner"
	"github.com/securestack/securestack/internal/scanner/dast"
	"github.com/securestack/securestack/internal/scanner/dependency"
	"github.com/securestack/securestack/internal/scanner/secrets"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
)

const (
	ScanDeadline      = 5 * time.Minute
	PerScannerTimeout = 2 * time.Minute
	HeartbeatInterval = 30 * time.Second
)

// Runner executes claimed scans inside isolated 0700 ephemeral workspaces.
type Runner struct {
	workerID    string
	maxOrgRun   int
	store       store.Store
	blobs       storage.BlobStore
	credCipher  *auth.CredentialCipher
	scanners    []scanner.Scanner
	dastEnabled bool
	dastScanner *dast.Scanner
	logger      *slog.Logger
}

func NewRunner(
	workerID string,
	maxOrgRun int,
	st store.Store,
	blobs storage.BlobStore,
	credCipher *auth.CredentialCipher,
	pepper []byte,
	logger *slog.Logger,
) (*Runner, error) {
	secScanner, err := secrets.NewScanner(pepper)
	if err != nil {
		return nil, err
	}
	depScanner := dependency.NewScanner(st)
	return &Runner{
		workerID:    workerID,
		maxOrgRun:   maxOrgRun,
		store:       st,
		blobs:       blobs,
		credCipher:  credCipher,
		scanners:    []scanner.Scanner{depScanner, secScanner},
		dastScanner: dast.NewScanner(dast.DefaultConfig(), pepper),
		logger:      logger,
	}, nil
}

// SetDASTEnabled toggles authorized passive website scanning on this worker runner.
func (r *Runner) SetDASTEnabled(enabled bool) {
	r.dastEnabled = enabled
}

// SetDASTScanner overrides the passive DAST scanner (used for deterministic unit tests).
func (r *Runner) SetDASTScanner(sc *dast.Scanner) {
	r.dastScanner = sc
}

// RunPollLoop polls for queued/expired scans until ctx is canceled.
func (r *Runner) RunPollLoop(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	reapTicker := time.NewTicker(30 * time.Second)
	defer reapTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-reapTicker.C:
			if _, err := r.store.FailExhaustedScans(ctx); err != nil && !errors.Is(err, context.Canceled) {
				r.logger.Warn("fail exhausted scans error", "error", err)
			}
		case <-ticker.C:
			for {
				claimed, err := r.store.ClaimNextScan(ctx, r.workerID, r.maxOrgRun)
				if err != nil {
					if !errors.Is(err, context.Canceled) {
						r.logger.Warn("claim_next_scan failed", "error", err)
					}
					break
				}
				if claimed == nil {
					break
				}
				r.processScan(ctx, *claimed)
			}
		}
	}
}

// RunScan executes a single claimed scan immediately in an isolated workspace.
func (r *Runner) RunScan(ctx context.Context, job store.ClaimedScan) {
	r.processScan(ctx, job)
}

func (r *Runner) processScan(parentCtx context.Context, job store.ClaimedScan) {
	scanCtx, cancel := context.WithTimeout(parentCtx, ScanDeadline)
	defer cancel()

	// Lease heartbeat + cooperative cancellation listener
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		t := time.NewTicker(HeartbeatInterval)
		defer t.Stop()
		for {
			select {
			case <-scanCtx.Done():
				return
			case <-t.C:
				canceled, err := r.store.RenewScanLease(scanCtx, job.OrganizationID, job.ScanID)
				if err == nil && canceled {
					cancel()
					return
				}
			}
		}
	}()
	defer func() {
		cancel()
		<-hbDone
	}()

	proj, err := r.store.GetProject(scanCtx, job.OrganizationID, job.ProjectID)
	if err != nil {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "PROJECT_UNAVAILABLE", "Project unavailable or deleted", false, time.Now())
		return
	}
	sc, err := r.store.GetScan(scanCtx, job.OrganizationID, job.ScanID)
	if err != nil {
		return
	}

	// Authorized passive website scan (DAST): runs without local source workspace or OSV dataset.
	if sc.ScanMode == "dast" || sc.TriggerType == "dast" {
		r.processDASTScan(parentCtx, scanCtx, job, sc)
		return
	}

	workDir, err := os.MkdirTemp("", "ss-scan-"+job.ScanID.String()+"-")
	if err != nil {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "WORKSPACE_ERROR", "Unable to create isolated workspace", true, time.Now().Add(30*time.Second))
		return
	}
	_ = os.Chmod(workDir, 0o700)
	defer os.RemoveAll(workDir)

	dsState, err := r.store.GetDatasetState(scanCtx)
	if err != nil || dsState.ActiveVersion <= 0 {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "ADVISORY_DATASET_MISSING", "Active OSV advisory dataset is missing", false, time.Now())
		return
	}

	// Phase 1: Fetch untrusted code into isolated workspace
	var commitSHA string
	if proj.SourceType == "git_url" {
		if proj.RepositoryURL == nil {
			_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "INVALID_PROJECT", "Missing repository URL", false, time.Now())
			return
		}
		var pat []byte
		if len(proj.EncryptedCredential) > 0 && r.credCipher != nil {
			pat, err = r.credCipher.Decrypt(job.OrganizationID, job.ProjectID, proj.EncryptedCredential, proj.CredentialNonce)
			if err != nil {
				_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "CREDENTIAL_ERROR", "Unable to decrypt repository token", false, time.Now())
				return
			}
			defer clear(pat)
		}
		branch := proj.DefaultBranch
		if sc.Branch != nil && *sc.Branch != "" {
			branch = *sc.Branch
		}
		commitSHA, err = scanner.CloneGitRepository(scanCtx, *proj.RepositoryURL, branch, pat, workDir)
		clear(pat)
		if err != nil {
			if errors.Is(scanCtx.Err(), context.Canceled) {
				_ = r.store.MarkScanCanceled(parentCtx, job.OrganizationID, job.ScanID)
				return
			}
			r.logger.Warn("git clone failed", "organization_id", job.OrganizationID, "scan_id", job.ScanID, "error", err)
			_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "GIT_CLONE_FAILED", sanitizeCloneError(err), false, time.Now())
			return
		}
	} else {
		if sc.ArchiveStorageKey == nil || *sc.ArchiveStorageKey == "" {
			_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "ARCHIVE_MISSING", "Uploaded archive missing", false, time.Now())
			return
		}
		sha := ""
		if sc.ArchiveSHA256 != nil {
			sha = *sc.ArchiveSHA256
		}
		rc, oerr := r.blobs.Open(scanCtx, *sc.ArchiveStorageKey, sha)
		if oerr != nil {
			_ = r.blobs.Delete(parentCtx, *sc.ArchiveStorageKey)
			_ = r.store.ClearScanArchiveKey(parentCtx, job.OrganizationID, job.ScanID)
			_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "ARCHIVE_OPEN_FAILED", "Archive validation failed", false, time.Now())
			return
		}
		tmpZip := filepath.Join(workDir, ".archive.bin")
		outFile, cerr := os.OpenFile(tmpZip, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if cerr == nil {
			_, cerr = io.Copy(outFile, rc)
			_ = outFile.Close()
		}
		_ = rc.Close()
		_ = r.blobs.Delete(parentCtx, *sc.ArchiveStorageKey)
		_ = r.store.ClearScanArchiveKey(parentCtx, job.OrganizationID, job.ScanID)
		if cerr != nil {
			_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "ARCHIVE_STAGE_FAILED", "Unable to stage archive", false, time.Now())
			return
		}
		extractDir := filepath.Join(workDir, "src")
		eerr := scanner.ExtractArchive(tmpZip, extractDir)
		_ = os.Remove(tmpZip)
		if eerr != nil {
			r.logger.Warn("archive extraction failed", "organization_id", job.OrganizationID, "scan_id", job.ScanID, "error", eerr)
			_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "ARCHIVE_INVALID", sanitizeArchiveError(eerr), false, time.Now())
			return
		}
		workDir = extractDir
	}

	// Phase 2: Offline Static Scanning
	target := scanner.ScanTarget{
		OrganizationID:         job.OrganizationID,
		ProjectID:              job.ProjectID,
		ScanID:                 job.ScanID,
		RootDir:                workDir,
		CommitSHA:              commitSHA,
		AdvisoryDatasetVersion: dsState.ActiveVersion,
	}

	var allFindings []scanner.RawFinding
	for _, scImpl := range r.scanners {
		if errors.Is(scanCtx.Err(), context.Canceled) {
			_ = r.store.MarkScanCanceled(parentCtx, job.OrganizationID, job.ScanID)
			return
		}
		subCtx, subCancel := context.WithTimeout(scanCtx, PerScannerTimeout)
		emitted, serr := scImpl.Scan(subCtx, target)
		subCancel()
		if serr != nil {
			_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "SCANNER_ERROR", fmt.Sprintf("%s scanner failed", scImpl.Name()), false, time.Now())
			return
		}
		allFindings = append(allFindings, emitted...)
	}

	// Phase 3: Transactional Category-Scoped Finding Reconciliation
	executedTypes := []scanner.FindingType{scanner.FindingTypeDependency, scanner.FindingTypeSecret}
	if _, _, _, err := r.store.ReconcileScanResults(scanCtx, job.OrganizationID, job.ProjectID, job.ScanID, commitSHA, dsState.ActiveVersion, allFindings, executedTypes); err != nil {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "RECONCILE_ERROR", "Failed to persist findings", true, time.Now().Add(30*time.Second))
		return
	}
	r.logger.Info("scan completed", "organization_id", job.OrganizationID, "scan_id", job.ScanID, "findings", len(allFindings))
}

func (r *Runner) processDASTScan(parentCtx, scanCtx context.Context, job store.ClaimedScan, sc store.Scan) {
	if !r.dastEnabled {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "DAST_DISABLED", "Website scanning (DAST) is disabled on this worker", false, time.Now())
		return
	}
	if sc.DASTTargetID == nil {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "TARGET_MISSING", "Website target identifier is missing", false, time.Now())
		return
	}
	target, err := r.store.GetDASTTarget(scanCtx, job.OrganizationID, *sc.DASTTargetID)
	if err != nil || target.ProjectID != job.ProjectID {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "TARGET_UNAVAILABLE", "Website target unavailable or deleted", false, time.Now())
		return
	}
	if target.Status != "verified" || target.ExpiresAt == nil || !target.ExpiresAt.After(time.Now().UTC()) {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "TARGET_UNVERIFIED", "Domain ownership verification is missing or expired", false, time.Now())
		return
	}
	if r.dastScanner == nil {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "SCANNER_ERROR", "DAST scanner not configured", false, time.Now())
		return
	}

	subCtx, subCancel := context.WithTimeout(scanCtx, PerScannerTimeout)
	findings, serr := r.dastScanner.Scan(subCtx, dast.Target{
		OrganizationID: job.OrganizationID,
		ProjectID:      job.ProjectID,
		ScanID:         job.ScanID,
		TargetID:       target.ID,
		Origin:         target.Origin,
		Hostname:       target.Hostname,
	})
	subCancel()
	if serr != nil {
		if errors.Is(scanCtx.Err(), context.Canceled) {
			_ = r.store.MarkScanCanceled(parentCtx, job.OrganizationID, job.ScanID)
			return
		}
		r.logger.Warn("dast scan failed", "organization_id", job.OrganizationID, "scan_id", job.ScanID, "target_id", target.ID, "error", serr)
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "DAST_SCAN_FAILED", sanitizeDASTError(serr), false, time.Now())
		return
	}

	executedTypes := []scanner.FindingType{scanner.FindingTypeDAST}
	if _, _, _, err := r.store.ReconcileScanResults(scanCtx, job.OrganizationID, job.ProjectID, job.ScanID, "", 0, findings, executedTypes); err != nil {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "RECONCILE_ERROR", "Failed to persist DAST findings", true, time.Now().Add(30*time.Second))
		return
	}
	r.logger.Info("dast scan completed", "organization_id", job.OrganizationID, "scan_id", job.ScanID, "findings", len(findings))
}

func sanitizeDASTError(err error) string {
	switch {
	case errors.Is(err, netguard.ErrSSRFBlocked):
		return "Target host blocked by SSRF network policy"
	case errors.Is(err, netguard.ErrRedirectBlocked):
		return "Target redirected to a disallowed origin or non-HTTPS scheme"
	case errors.Is(err, context.DeadlineExceeded):
		return "Website scan timed out"
	default:
		return "Unable to complete passive website scan"
	}
}

func sanitizeCloneError(err error) string {
	switch {
	case errors.Is(err, netguard.ErrInvalidRepoURL):
		return "Repository URL rejected by security policy"
	case errors.Is(err, netguard.ErrInvalidBranchRef):
		return "Invalid branch reference"
	case errors.Is(err, netguard.ErrSSRFBlocked):
		return "Repository host blocked by SSRF network policy"
	case errors.Is(err, scanner.ErrArchiveTooLarge):
		return "Repository checkout exceeds maximum size or file count limit"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "blocked by ssrf"):
		return "Repository host blocked by SSRF network policy"
	case strings.Contains(lower, "authentication failed"), strings.Contains(lower, "could not read username"), strings.Contains(lower, "invalid credentials"):
		return "Git authentication failed; verify repository access token"
	case strings.Contains(lower, "remote branch") && strings.Contains(lower, "not found"):
		return "Target branch not found in repository"
	case strings.Contains(lower, "repository not found"), strings.Contains(lower, "not found"):
		return "Repository not found or inaccessible"
	case strings.Contains(lower, "forbidden symlink"):
		return "Repository contains forbidden symlink"
	case strings.Contains(lower, "deadline exceeded"), strings.Contains(lower, "timed out"):
		return "Repository clone timed out"
	default:
		return "Unable to clone repository from remote URL"
	}
}

func sanitizeArchiveError(err error) string {
	switch {
	case errors.Is(err, scanner.ErrZipSlip):
		return "Archive rejected: invalid entry path traversal"
	case errors.Is(err, scanner.ErrSymlinkEntry):
		return "Archive rejected: forbidden symlink, hardlink, or special file"
	case errors.Is(err, scanner.ErrArchiveTooLarge):
		return "Archive rejected: exceeds uncompressed size, entry count, or nesting limit"
	case errors.Is(err, scanner.ErrUnsupportedFormat):
		return "Archive rejected: expected .zip or .tar.gz format"
	default:
		return "Archive rejected: invalid or corrupt archive"
	}
}
