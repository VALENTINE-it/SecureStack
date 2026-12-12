package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/scanner"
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
	workerID   string
	maxOrgRun  int
	store      store.Store
	blobs      storage.BlobStore
	credCipher *auth.CredentialCipher
	scanners   []scanner.Scanner
	logger     *slog.Logger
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
		workerID:   workerID,
		maxOrgRun:  maxOrgRun,
		store:      st,
		blobs:      blobs,
		credCipher: credCipher,
		scanners:   []scanner.Scanner{depScanner, secScanner},
		logger:     logger,
	}, nil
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

	workDir, err := os.MkdirTemp("", "ss-scan-"+job.ScanID.String()+"-")
	if err != nil {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "WORKSPACE_ERROR", "Unable to create isolated workspace", true, time.Now().Add(30*time.Second))
		return
	}
	_ = os.Chmod(workDir, 0o700)
	defer os.RemoveAll(workDir)

	proj, err := r.store.GetProject(scanCtx, job.OrganizationID, job.ProjectID)
	if err != nil {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "PROJECT_UNAVAILABLE", "Project unavailable or deleted", false, time.Now())
		return
	}
	sc, err := r.store.GetScan(scanCtx, job.OrganizationID, job.ScanID)
	if err != nil {
		return
	}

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
			_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "GIT_CLONE_FAILED", err.Error(), false, time.Now())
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
			_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "ARCHIVE_INVALID", fmt.Sprintf("Archive rejected: %v", eerr), false, time.Now())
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

	// Phase 3: Transactional Finding Reconciliation
	if _, _, _, err := r.store.ReconcileScanResults(scanCtx, job.OrganizationID, job.ProjectID, job.ScanID, commitSHA, dsState.ActiveVersion, allFindings); err != nil {
		_ = r.store.MarkScanFailed(parentCtx, job.OrganizationID, job.ScanID, "RECONCILE_ERROR", "Failed to persist findings", true, time.Now().Add(30*time.Second))
		return
	}
	r.logger.Info("scan completed", "organization_id", job.OrganizationID, "scan_id", job.ScanID, "findings", len(allFindings))
}
