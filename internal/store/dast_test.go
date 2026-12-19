package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/scanner"
)

func TestDASTTargetLifecycleAndCategoryScopedReconciliation(t *testing.T) {
	ctx := context.Background()
	st := NewMemStore()

	user, err := st.CreateUser(ctx, "sec@example.com", "Sec Engineer", "hash")
	if err != nil {
		t.Fatal(err)
	}
	org, err := st.CreateOrganization(ctx, user.ID, "Acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	proj, err := st.CreateProject(ctx, Project{
		OrganizationID: org.ID,
		Name:           "Acme Web",
		Slug:           "acme-web",
		SourceType:     "website",
		DefaultBranch:  "main",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create, duplicate check, verify, list, delete
	target, err := st.CreateDASTTarget(ctx, DASTTarget{
		OrganizationID:     org.ID,
		ProjectID:          proj.ID,
		Origin:             "https://example.com",
		Hostname:           "example.com",
		VerificationMethod: "dns_txt",
		VerificationToken:  "ss-verify-abc",
		CreatedBy:          &user.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateDASTTarget(ctx, DASTTarget{
		OrganizationID:     org.ID,
		ProjectID:          proj.ID,
		Origin:             "https://example.com",
		Hostname:           "example.com",
		VerificationMethod: "dns_txt",
		VerificationToken:  "ss-verify-dup",
	}); err != ErrConflict {
		t.Fatalf("expected ErrConflict on duplicate origin, got %v", err)
	}

	now := time.Now().UTC()
	exp := now.Add(30 * 24 * time.Hour)
	verified, err := st.MarkDASTTargetVerified(ctx, org.ID, target.ID, now, exp)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Status != "verified" || verified.ExpiresAt == nil {
		t.Fatalf("expected verified target with expiry, got %+v", verified)
	}

	listed, err := st.ListDASTTargets(ctx, org.ID, proj.ID)
	if err != nil || len(listed) != 1 {
		t.Fatalf("expected 1 target, got %d err=%v", len(listed), err)
	}

	// Category-scoped reconciliation test:
	// 1. Source scan emits 1 dependency finding + 1 secret finding.
	scSource1, _ := st.CreateScan(ctx, Scan{
		ID: uuid.New(), OrganizationID: org.ID, ProjectID: proj.ID, TriggerType: "manual", ScanMode: "source",
	}, 5)
	_, _, _, err = st.ReconcileScanResults(ctx, org.ID, proj.ID, scSource1.ID, "abc", 1, []scanner.RawFinding{
		{Fingerprint: "dep-1", FindingType: scanner.FindingTypeDependency, Severity: scanner.SeverityHigh, RuleID: "OSV-1", Title: "Dep 1", FilePath: "go.mod"},
		{Fingerprint: "sec-1", FindingType: scanner.FindingTypeSecret, Severity: scanner.SeverityCritical, RuleID: "aws", Title: "Secret 1", FilePath: "cfg.go"},
	}, []scanner.FindingType{scanner.FindingTypeDependency, scanner.FindingTypeSecret})
	if err != nil {
		t.Fatal(err)
	}

	// 2. DAST scan emits 1 dast finding; MUST NOT auto-resolve dep-1 or sec-1.
	scDAST1, _ := st.CreateScan(ctx, Scan{
		ID: uuid.New(), OrganizationID: org.ID, ProjectID: proj.ID, TriggerType: "dast", ScanMode: "dast", DASTTargetID: &target.ID,
	}, 5)
	_, newCnt, resolvedCnt, err := st.ReconcileScanResults(ctx, org.ID, proj.ID, scDAST1.ID, "", 0, []scanner.RawFinding{
		{Fingerprint: "dast-1", FindingType: scanner.FindingTypeDAST, Severity: scanner.SeverityMedium, RuleID: "dast-missing-hsts", Title: "Missing HSTS", FilePath: "https://example.com/"},
	}, []scanner.FindingType{scanner.FindingTypeDAST})
	if err != nil {
		t.Fatal(err)
	}
	if newCnt != 1 || resolvedCnt != 0 {
		t.Fatalf("DAST scan expected new=1 resolved=0, got new=%d resolved=%d", newCnt, resolvedCnt)
	}

	// 3. Subsequent source scan emits empty; MUST resolve dep-1 & sec-1, MUST NOT resolve dast-1.
	scSource2, _ := st.CreateScan(ctx, Scan{
		ID: uuid.New(), OrganizationID: org.ID, ProjectID: proj.ID, TriggerType: "manual", ScanMode: "source",
	}, 5)
	_, _, resolvedCnt, err = st.ReconcileScanResults(ctx, org.ID, proj.ID, scSource2.ID, "def", 1, nil, []scanner.FindingType{scanner.FindingTypeDependency, scanner.FindingTypeSecret})
	if err != nil {
		t.Fatal(err)
	}
	if resolvedCnt != 2 {
		t.Fatalf("expected source scan to resolve 2 source findings only, got %d", resolvedCnt)
	}

	// Verify dashboard OpenByType counts only the 1 remaining DAST finding
	sum, err := st.GetDashboardSummary(ctx, org.ID, &proj.ID, 30)
	if err != nil {
		t.Fatal(err)
	}
	if sum.OpenFindingsTotal != 1 || sum.OpenByType.DAST != 1 || sum.OpenByType.Dependency != 0 || sum.OpenByType.Secret != 0 {
		t.Fatalf("unexpected dashboard summary counts: total=%d byType=%+v", sum.OpenFindingsTotal, sum.OpenByType)
	}

	if err := st.DeleteDASTTarget(ctx, org.ID, target.ID); err != nil {
		t.Fatal(err)
	}
}
