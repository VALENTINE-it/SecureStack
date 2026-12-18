package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/securestack/securestack/internal/db"
)

func TestPGGitHubStageAIntegration(t *testing.T) {
	apiDSN := os.Getenv("SECURESTACK_TEST_PG_URL")
	workerDSN := os.Getenv("SECURESTACK_TEST_WORKER_PG_URL")
	ownerDSN := os.Getenv("SECURESTACK_TEST_OWNER_PG_URL")
	if apiDSN == "" || workerDSN == "" || ownerDSN == "" {
		t.Skip("live PG Stage A env vars not set; skipping")
	}

	ctx := context.Background()
	apiPool, err := db.Connect(ctx, apiDSN)
	if err != nil {
		t.Fatalf("api connect: %v", err)
	}
	defer apiPool.Close()

	workerPool, err := db.Connect(ctx, workerDSN)
	if err != nil {
		t.Fatalf("worker connect: %v", err)
	}
	defer workerPool.Close()

	ownerPool, err := db.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatalf("owner connect: %v", err)
	}
	defer ownerPool.Close()

	apiStore := NewPGStore(apiPool, nil)
	workerStore := NewPGStore(workerPool, nil)

	u1, err := apiStore.CreateUser(ctx, "gh-a-u1-"+uuid.NewString()+"@example.test", "GH User 1", "hash1")
	if err != nil {
		t.Fatalf("CreateUser u1: %v", err)
	}
	u2, err := apiStore.CreateUser(ctx, "gh-a-u2-"+uuid.NewString()+"@example.test", "GH User 2", "hash2")
	if err != nil {
		t.Fatalf("CreateUser u2: %v", err)
	}
	orgA, err := apiStore.CreateOrganization(ctx, u1.ID, "GH Org A", "gh-a-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("CreateOrganization A: %v", err)
	}
	orgB, err := apiStore.CreateOrganization(ctx, u2.ID, "GH Org B", "gh-b-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("CreateOrganization B: %v", err)
	}

	// 1. State creation, single-use consumption, and expiry enforcement under FORCE RLS
	stateSum := sha256.Sum256([]byte("ss_ghs_pg_test_" + uuid.NewString()))
	if err := apiStore.CreateGitHubInstallState(ctx, orgA.ID, u1.ID, stateSum[:], time.Now().UTC().Add(10*time.Minute)); err != nil {
		t.Fatalf("CreateGitHubInstallState: %v", err)
	}

	// Without app.current_org_id GUC, FORCE RLS must yield 0 rows
	var rawStateCnt int
	if err := apiPool.QueryRow(ctx, `SELECT COUNT(*) FROM github_install_states`).Scan(&rawStateCnt); err != nil {
		t.Fatalf("raw state query: %v", err)
	}
	if rawStateCnt != 0 {
		t.Fatalf("expected 0 states without RLS GUC, got %d", rawStateCnt)
	}

	// Wrong org cannot consume state
	if err := apiStore.ConsumeGitHubInstallState(ctx, orgB.ID, u1.ID, stateSum[:]); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected wrong org ConsumeGitHubInstallState=ErrForbidden, got %v", err)
	}
	// Correct org & user consumes once, then replay returns ErrForbidden
	if err := apiStore.ConsumeGitHubInstallState(ctx, orgA.ID, u1.ID, stateSum[:]); err != nil {
		t.Fatalf("ConsumeGitHubInstallState valid failed: %v", err)
	}
	if err := apiStore.ConsumeGitHubInstallState(ctx, orgA.ID, u1.ID, stateSum[:]); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected replayed state ConsumeGitHubInstallState=ErrForbidden, got %v", err)
	}

	// 2. Installation association, FORCE RLS, and cross-org uniqueness enforcement
	const extInstallID int64 = 88442211
	created, err := apiStore.AssociateGitHubInstallation(ctx, GitHubInstallation{
		OrganizationID:       orgA.ID,
		GitHubInstallationID: extInstallID,
		AccountID:            55501,
		AccountLogin:         "acme-sec",
		AccountType:          "Organization",
		RepositorySelection:  "selected",
		Permissions:          map[string]string{"contents": "read", "metadata": "read"},
		ConnectedByUserID:    &u1.ID,
	}, AuditEntry{
		OrganizationID: &orgA.ID,
		ActorUserID:    &u1.ID,
		Action:         "github.installation_connected",
		ResourceType:   "github_installation",
		Metadata:       map[string]any{"github_installation_id": extInstallID},
	})
	if err != nil {
		t.Fatalf("AssociateGitHubInstallation orgA: %v", err)
	}

	// Cross-org binding attempt for same github_installation_id must fail with ErrConflict
	if _, err := apiStore.AssociateGitHubInstallation(ctx, GitHubInstallation{
		OrganizationID:       orgB.ID,
		GitHubInstallationID: extInstallID,
		AccountID:            55501,
		AccountLogin:         "acme-sec",
		AccountType:          "Organization",
		RepositorySelection:  "selected",
		ConnectedByUserID:    &u2.ID,
	}, AuditEntry{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected cross-org active github_installation_id conflict=ErrConflict, got %v", err)
	}

	// Negative RLS check without GUC and inside orgB context
	var rawInstCnt, crossInstCnt int
	if err := apiPool.QueryRow(ctx, `SELECT COUNT(*) FROM github_installations`).Scan(&rawInstCnt); err != nil {
		t.Fatalf("raw inst query: %v", err)
	}
	if rawInstCnt != 0 {
		t.Fatalf("expected 0 installations without RLS GUC, got %d", rawInstCnt)
	}
	if err := db.WithTenantTx(ctx, apiPool, orgB.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COUNT(*) FROM github_installations WHERE id = $1`, created.ID).Scan(&crossInstCnt)
	}); err != nil {
		t.Fatalf("cross-tenant inst query: %v", err)
	}
	if crossInstCnt != 0 {
		t.Fatalf("expected 0 installations visible across org boundary, got %d", crossInstCnt)
	}

	// Verify audit row written atomically
	var auditCnt int
	if err := ownerPool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE organization_id = $1 AND action = 'github.installation_connected' AND resource_id = $2`, orgA.ID, created.ID).Scan(&auditCnt); err != nil {
		t.Fatalf("check audit row: %v", err)
	}
	if auditCnt != 1 {
		t.Fatalf("expected 1 atomic audit log entry, got %d", auditCnt)
	}

	// 3. Deactivation sets uninstalled_at and frees ext ID for re-association
	if err := apiStore.DeactivateGitHubInstallation(ctx, orgA.ID, created.ID, AuditEntry{
		OrganizationID: &orgA.ID,
		ActorUserID:    &u1.ID,
		Action:         "github.installation_uninstalled",
		ResourceType:   "github_installation",
	}); err != nil {
		t.Fatalf("DeactivateGitHubInstallation: %v", err)
	}
	if list, total, err := apiStore.ListGitHubInstallations(ctx, orgA.ID, 1, 25); err != nil || total != 0 || len(list) != 0 {
		t.Fatalf("expected 0 active installations after deactivation, got len=%d total=%d err=%v", len(list), total, err)
	}

	// Backdate uninstalled_at and verify SECURITY DEFINER retention purger cleans it up via worker
	if _, err := ownerPool.Exec(ctx, `UPDATE github_installations SET uninstalled_at = NOW() - INTERVAL '45 days' WHERE id = $1`, created.ID); err != nil {
		t.Fatalf("backdate uninstalled_at: %v", err)
	}
	if err := workerStore.PurgeRetention(ctx, 30*24*time.Hour, 0, 180*24*time.Hour, 365*24*time.Hour); err != nil {
		t.Fatalf("PurgeRetention: %v", err)
	}
	var remainingInst int
	if err := ownerPool.QueryRow(ctx, `SELECT COUNT(*) FROM github_installations WHERE id = $1`, created.ID).Scan(&remainingInst); err != nil {
		t.Fatalf("verify purged inst: %v", err)
	}
	if remainingInst != 0 {
		t.Fatalf("expected old uninstalled installation to be purged by retention definer, got %d", remainingInst)
	}

	// Confirm orgB can cleanly associate the previously uninstalled external installation ID
	if _, err := apiStore.AssociateGitHubInstallation(ctx, GitHubInstallation{
		OrganizationID:       orgB.ID,
		GitHubInstallationID: extInstallID,
		AccountID:            55501,
		AccountLogin:         "acme-sec",
		AccountType:          "Organization",
		RepositorySelection:  "selected",
		ConnectedByUserID:    &u2.ID,
	}, AuditEntry{}); err != nil {
		t.Fatalf("re-associate uninstalled ext id failed: %v", err)
	}
	var remainingOldStates int
	if err := ownerPool.QueryRow(ctx, `SELECT COUNT(*) FROM github_install_states WHERE state_hash = $1`, stateSum[:]).Scan(&remainingOldStates); err != nil {
		t.Fatalf("verify purged install state: %v", err)
	}
	if remainingOldStates != 0 {
		t.Fatalf("expected consumed state to be purged when tokenRetention=0, got %d", remainingOldStates)
	}
}
