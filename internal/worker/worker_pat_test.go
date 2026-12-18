package worker

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/scanner/dependency"
	"github.com/securestack/securestack/internal/storage"
	"github.com/securestack/securestack/internal/store"
)

func TestWorkerProcessScanDecryptsPreservedProjectPAT(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemStore()
	blobs, err := storage.NewLocalBlobStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := auth.NewCredentialCipher([]byte("worker-aes256-gcm-key-32-bytes!!"), 1)
	if err != nil {
		t.Fatal(err)
	}
	pepper := []byte("0123456789abcdef0123456789abcdef")
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	runner, err := NewRunner("worker-test", 3, st, blobs, cipher, pepper, logger)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = st.ReplaceDataset(ctx, "offline", "seed", "sha", []dependency.Advisory{}, true)
	u, _ := st.CreateUser(ctx, "w@acme.test", "Worker Owner", "hash")
	org, _ := st.CreateOrganization(ctx, u.ID, "Worker Org", "worker-org")

	callerProjID := uuid.New()
	rawPAT := []byte("pat_worker_roundtrip_aad_ok")
	ct, nonce, ver, err := cipher.Encrypt(org.ID, callerProjID, rawPAT)
	if err != nil {
		t.Fatal(err)
	}

	repoURL := "https://nonexistent.invalid/acme/private.git"
	proj, err := st.CreateProject(ctx, store.Project{
		ID:                   callerProjID,
		OrganizationID:       org.ID,
		Name:                 "Private Repo",
		Slug:                 "private-repo",
		SourceType:           "git_url",
		RepositoryURL:        &repoURL,
		DefaultBranch:        "main",
		EncryptedCredential:  ct,
		CredentialNonce:      nonce,
		CredentialKeyVersion: &ver,
	})
	if err != nil {
		t.Fatal(err)
	}
	if proj.ID != callerProjID {
		t.Fatalf("expected store to preserve caller project ID %s, got %s", callerProjID, proj.ID)
	}

	// Case 1: valid preserved ID -> worker decrypts PAT cleanly and moves on to Git clone (not CREDENTIAL_ERROR)
	_, err = st.CreateScan(ctx, store.Scan{
		OrganizationID: org.ID,
		ProjectID:      proj.ID,
		TriggeredBy:    &u.ID,
		TriggerType:    "manual",
	}, 3)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := st.ClaimNextScan(ctx, "worker-test", 3)
	if err != nil || claimed == nil {
		t.Fatalf("ClaimNextScan failed: claimed=%v err=%v", claimed, err)
	}
	runner.processScan(ctx, *claimed)

	scAfter, err := st.GetScan(ctx, org.ID, claimed.ScanID)
	if err != nil {
		t.Fatal(err)
	}
	if scAfter.ErrorCode != nil && *scAfter.ErrorCode == "CREDENTIAL_ERROR" {
		t.Fatalf("unexpected CREDENTIAL_ERROR: persisted project ID broke AAD decryption")
	}
	if scAfter.ErrorCode == nil || *scAfter.ErrorCode != "GIT_CLONE_FAILED" {
		t.Fatalf("expected scan to proceed past PAT decryption to GIT_CLONE_FAILED, got code=%v msg=%v", scAfter.ErrorCode, scAfter.ErrorMessage)
	}
	if scAfter.ErrorMessage == nil || strings.Contains(*scAfter.ErrorMessage, "127.0.0.1") || strings.Contains(*scAfter.ErrorMessage, "pat_worker") || strings.Contains(*scAfter.ErrorMessage, "ss:") {
		t.Fatalf("expected sanitized ErrorMessage without proxy/PAT/IP details, got %v", scAfter.ErrorMessage)
	}

	// Case 2: corrupted/mismatched project ID AAD -> worker must fail closed with CREDENTIAL_ERROR
	wrongProjID := uuid.New()
	badCT, badNonce, ver2, _ := cipher.Encrypt(org.ID, wrongProjID, rawPAT)
	badProj, err := st.CreateProject(ctx, store.Project{
		ID:                   uuid.New(),
		OrganizationID:       org.ID,
		Name:                 "Mismatched AAD Repo",
		Slug:                 "mismatched-aad",
		SourceType:           "git_url",
		RepositoryURL:        &repoURL,
		DefaultBranch:        "main",
		EncryptedCredential:  badCT,
		CredentialNonce:      badNonce,
		CredentialKeyVersion: &ver2,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.CreateScan(ctx, store.Scan{
		OrganizationID: org.ID,
		ProjectID:      badProj.ID,
		TriggeredBy:    &u.ID,
		TriggerType:    "manual",
	}, 3)
	claimedBad, _ := st.ClaimNextScan(ctx, "worker-test", 3)
	runner.processScan(ctx, *claimedBad)

	scBad, _ := st.GetScan(ctx, org.ID, claimedBad.ScanID)
	if scBad.ErrorCode == nil || *scBad.ErrorCode != "CREDENTIAL_ERROR" {
		t.Fatalf("expected CREDENTIAL_ERROR on mismatched project ID AAD, got code=%v", scBad.ErrorCode)
	}
}
