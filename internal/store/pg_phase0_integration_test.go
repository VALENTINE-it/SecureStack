package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/securestack/securestack/internal/db"
	"github.com/securestack/securestack/internal/scanner"
	"github.com/securestack/securestack/internal/scanner/dependency"
	"github.com/securestack/securestack/internal/tenant"
)

func TestPGPhase0SecurityHardeningIntegration(t *testing.T) {
	apiDSN := os.Getenv("SECURESTACK_TEST_PG_URL")
	workerDSN := os.Getenv("SECURESTACK_TEST_WORKER_PG_URL")
	syncDSN := os.Getenv("SECURESTACK_TEST_SYNC_PG_URL")
	ownerDSN := os.Getenv("SECURESTACK_TEST_OWNER_PG_URL")
	if apiDSN == "" || workerDSN == "" || syncDSN == "" || ownerDSN == "" {
		t.Skip("live PG Phase 0 env vars (SECURESTACK_TEST_{PG,WORKER_PG,SYNC_PG,OWNER_PG}_URL) not set; skipping")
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

	syncPool, err := db.Connect(ctx, syncDSN)
	if err != nil {
		t.Fatalf("sync connect: %v", err)
	}
	defer syncPool.Close()

	ownerPool, err := db.Connect(ctx, ownerDSN)
	if err != nil {
		t.Fatalf("owner connect: %v", err)
	}
	defer ownerPool.Close()

	apiStore := NewPGStore(apiPool, syncPool)
	workerStore := NewPGStore(workerPool, syncPool)

	// 1. GAP-D14: RLS on organization_memberships and organization_invitations
	u1, err := apiStore.CreateUser(ctx, "phase0-u1-"+uuid.NewString()+"@example.test", "User One", "hash1")
	if err != nil {
		t.Fatalf("CreateUser u1: %v", err)
	}
	u2Email := "phase0-u2-" + uuid.NewString() + "@example.test"
	u2, err := apiStore.CreateUser(ctx, u2Email, "User Two", "hash2")
	if err != nil {
		t.Fatalf("CreateUser u2: %v", err)
	}

	orgA, err := apiStore.CreateOrganization(ctx, u1.ID, "Org A", "org-a-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("CreateOrganization orgA: %v", err)
	}
	orgB, err := apiStore.CreateOrganization(ctx, u2.ID, "Org B", "org-b-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("CreateOrganization orgB: %v", err)
	}

	// Negative RLS check: direct query without session GUC sees 0 memberships & 0 invitations
	var rawMemberCount, rawInviteCount int
	if err := apiPool.QueryRow(ctx, `SELECT COUNT(*) FROM organization_memberships WHERE organization_id IN ($1, $2)`, orgA.ID, orgB.ID).Scan(&rawMemberCount); err != nil {
		t.Fatalf("raw membership query: %v", err)
	}
	if rawMemberCount != 0 {
		t.Fatalf("expected 0 memberships visible without RLS GUC, got %d", rawMemberCount)
	}
	if err := apiPool.QueryRow(ctx, `SELECT COUNT(*) FROM organization_invitations`).Scan(&rawInviteCount); err != nil {
		t.Fatalf("raw invite query: %v", err)
	}
	if rawInviteCount != 0 {
		t.Fatalf("expected 0 invitations visible without RLS GUC, got %d", rawInviteCount)
	}

	// Cross-tenant RLS check inside orgB context must not see orgA memberships
	var crossCount int
	if err := db.WithTenantTx(ctx, apiPool, orgB.ID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COUNT(*) FROM organization_memberships WHERE organization_id = $1`, orgA.ID).Scan(&crossCount)
	}); err != nil {
		t.Fatalf("cross-tenant membership query: %v", err)
	}
	if crossCount != 0 {
		t.Fatalf("expected 0 cross-tenant memberships, got %d", crossCount)
	}

	// Positive invitation + accept flow under RLS
	tokSum := sha256.Sum256([]byte("ss_inv_test_" + uuid.NewString()))
	inv, err := apiStore.CreateInvitation(ctx, orgA.ID, u1.ID, u2Email, tenant.RoleMember, tokSum[:], time.Now().UTC().Add(24*time.Hour))
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}
	accOrgID, accRole, err := apiStore.AcceptInvitation(ctx, tokSum[:], u2.ID, u2Email)
	if err != nil || accOrgID != orgA.ID || accRole != tenant.RoleMember {
		t.Fatalf("AcceptInvitation failed: org=%s role=%s err=%v (inv=%s)", accOrgID, accRole, err, inv.ID)
	}
	orgsForU2, _, err := apiStore.ListOrganizationsForUser(ctx, u2.ID, 1, 50)
	if err != nil || len(orgsForU2) != 2 {
		t.Fatalf("expected u2 to belong to 2 orgs via WithUserTx, got %d err=%v", len(orgsForU2), err)
	}

	// 2. GAP-M07: Per-org advisory lock serializes concurrent CreateScan against maxOrgActive=3
	proj, err := apiStore.CreateProject(ctx, Project{
		ID:             uuid.New(),
		OrganizationID: orgA.ID,
		Name:           "Concurrency Repo",
		Slug:           "conc-" + uuid.NewString()[:8],
		SourceType:     "archive_upload",
		DefaultBranch:  "main",
	})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}

	const totalAttempts = 10
	var succeeded, rateLimited int32
	var wg sync.WaitGroup
	startGate := make(chan struct{})
	for i := 0; i < totalAttempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			_, cerr := apiStore.CreateScan(ctx, Scan{
				OrganizationID: orgA.ID,
				ProjectID:      proj.ID,
				TriggeredBy:    &u1.ID,
				TriggerType:    "archive_upload",
			}, 3)
			if cerr == nil {
				atomic.AddInt32(&succeeded, 1)
			} else if errors.Is(cerr, ErrConcurrencyLimit) {
				atomic.AddInt32(&rateLimited, 1)
			} else {
				t.Errorf("unexpected CreateScan error: %v", cerr)
			}
		}()
	}
	close(startGate)
	wg.Wait()
	if succeeded != 3 || rateLimited != 7 {
		t.Fatalf("expected strictly 3 succeeded and 7 ErrConcurrencyLimit, got succeeded=%d rateLimited=%d", succeeded, rateLimited)
	}

	// 3. GAP-M08: audit_logs immutability + SECURITY DEFINER retention purge under FORCE RLS
	if err := apiStore.RecordAudit(ctx, AuditEntry{
		OrganizationID: &orgB.ID,
		ActorUserID:    &u2.ID,
		Action:         "phase0.test_event",
		ResourceType:   "organization",
		ResourceID:     &orgB.ID,
	}); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}

	// Direct UPDATE/DELETE on audit_logs must fail for api, worker, and owner
	for name, p := range map[string]*pgxpool.Pool{"api": apiPool, "worker": workerPool, "owner": ownerPool} {
		if _, derr := p.Exec(ctx, `DELETE FROM audit_logs WHERE action = 'phase0.test_event'`); derr == nil {
			t.Fatalf("expected DELETE on audit_logs to fail for %s", name)
		}
		if _, uerr := p.Exec(ctx, `UPDATE audit_logs SET action = 'tampered' WHERE action = 'phase0.test_event'`); uerr == nil {
			t.Fatalf("expected UPDATE on audit_logs to fail for %s", name)
		}
	}

	// Backdate a soft-deleted org and an old audit log row via owner (created_at is only backdated for test fixture)
	expiredOrg, err := apiStore.CreateOrganization(ctx, u1.ID, "Expired Org", "exp-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatalf("CreateOrganization expiredOrg: %v", err)
	}
	if err := apiStore.RecordAudit(ctx, AuditEntry{
		OrganizationID: &expiredOrg.ID,
		ActorUserID:    &u1.ID,
		Action:         "phase0.expired_audit",
		ResourceType:   "organization",
		ResourceID:     &expiredOrg.ID,
	}); err != nil {
		t.Fatalf("RecordAudit expired: %v", err)
	}
	if err := apiStore.SoftDeleteOrganization(ctx, expiredOrg.ID); err != nil {
		t.Fatalf("SoftDeleteOrganization: %v", err)
	}
	if _, err := ownerPool.Exec(ctx, `UPDATE organizations SET deleted_at = NOW() - INTERVAL '45 days' WHERE id = $1`, expiredOrg.ID); err != nil {
		t.Fatalf("backdate expiredOrg: %v", err)
	}
	// Create a second audit row tied to expiredOrg that is recent (tests ON DELETE SET NULL trigger path) and backdate the first
	if err := apiStore.RecordAudit(ctx, AuditEntry{
		OrganizationID: &expiredOrg.ID,
		ActorUserID:    &u1.ID,
		Action:         "phase0.recent_for_expired_org",
		ResourceType:   "organization",
		ResourceID:     &expiredOrg.ID,
	}); err != nil {
		t.Fatalf("RecordAudit recent_for_expired_org: %v", err)
	}
	if _, err := ownerPool.Exec(ctx, `UPDATE organizations SET deleted_at = NOW() - INTERVAL '45 days' WHERE id = $1`, expiredOrg.ID); err != nil {
		t.Fatalf("backdate expiredOrg 2: %v", err)
	}
	// Note: backdating audit_logs.created_at directly is blocked by trg_audit_logs_immutable;
	// verify unsafe cutoff rejection and verified org soft-delete purge via securestack_worker!
	if err := workerStore.PurgeRetention(ctx, 1*time.Hour, time.Hour, 24*time.Hour, 365*24*time.Hour); err == nil {
		t.Fatalf("expected PurgeRetention to reject < 1 day softDeleteGrace cutoff")
	}
	if err := workerStore.PurgeRetention(ctx, 30*24*time.Hour, 30*24*time.Hour, 180*24*time.Hour, 365*24*time.Hour); err != nil {
		t.Fatalf("PurgeRetention via securestack_worker failed: %v", err)
	}

	var expiredOrgCount int
	if err := ownerPool.QueryRow(ctx, `SELECT COUNT(*) FROM organizations WHERE id = $1`, expiredOrg.ID).Scan(&expiredOrgCount); err != nil {
		t.Fatalf("check expiredOrg purged: %v", err)
	}
	if expiredOrgCount != 0 {
		t.Fatalf("expected expired soft-deleted org to be purged by SECURITY DEFINER retention, got %d", expiredOrgCount)
	}
	var retainedRecentAudit int
	if err := ownerPool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'phase0.recent_for_expired_org' AND organization_id IS NULL`).Scan(&retainedRecentAudit); err != nil {
		t.Fatalf("check retained audit: %v", err)
	}
	if retainedRecentAudit != 1 {
		t.Fatalf("expected recent audit row to survive with organization_id=NULL after org purge, got %d", retainedRecentAudit)
	}

	// 4. GAP-M01: Live PGStore ReplaceDataset + >50% sanity gate + RecordSyncFailure
	advs := []dependency.Advisory{
		{AdvisoryID: "GO-P0-1", Ecosystem: "go", PackageName: "example.com/a", Severity: scanner.SeverityHigh, Summary: "A"},
		{AdvisoryID: "GO-P0-2", Ecosystem: "go", PackageName: "example.com/b", Severity: scanner.SeverityHigh, Summary: "B"},
		{AdvisoryID: "GO-P0-3", Ecosystem: "go", PackageName: "example.com/c", Severity: scanner.SeverityHigh, Summary: "C"},
		{AdvisoryID: "GO-P0-4", Ecosystem: "go", PackageName: "example.com/d", Severity: scanner.SeverityHigh, Summary: "D"},
	}
	ver, err := apiStore.ReplaceDataset(ctx, "online", "https://api.osv.dev/test", "sha-good", advs, true)
	if err != nil {
		t.Fatalf("PGStore.ReplaceDataset failed: %v", err)
	}
	if _, err := apiStore.ReplaceDataset(ctx, "online", "https://api.osv.dev/test", "sha-drop", advs[:1], false); err == nil {
		t.Fatalf("expected sanity gate rejection on >50%% drop")
	}
	if err := apiStore.RecordSyncFailure(ctx, "online", "https://api.osv.dev/test", "simulated drop"); err != nil {
		t.Fatalf("RecordSyncFailure: %v", err)
	}
	ds, err := apiStore.GetDatasetState(ctx)
	if err != nil || ds.ActiveVersion != ver || ds.AdvisoryCount != 4 || ds.LastStatus != "failed" {
		t.Fatalf("expected last-known-good dataset version=%d count=4 with LastStatus=failed, got %+v err=%v", ver, ds, err)
	}
}
