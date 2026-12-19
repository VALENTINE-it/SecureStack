package catalog

import "testing"

func TestCatalogCompleteness(t *testing.T) {
	all := All()
	if len(all) != 60 {
		t.Fatalf("expected 60 vulnerability classes, got %d", len(all))
	}

	validMethods := map[string]bool{
		MethodDASTPassive:         true,
		MethodSAST:                true,
		MethodSCA:                 true,
		MethodSecrets:             true,
		MethodIaCConfig:           true,
		MethodDefensiveResilience: true,
		MethodManualReview:        true,
	}
	validStatuses := map[string]bool{
		StatusImplementedDASTPassive: true,
		StatusImplementedSCA:         true,
		StatusImplementedSecrets:     true,
		StatusPlannedPhase2SAST:      true,
		StatusDefensivePostureCheck:  true,
	}

	seenSlugs := make(map[string]bool, len(all))
	for i, c := range all {
		wantID := i + 1
		if c.ID != wantID {
			t.Fatalf("index %d has ID %d, want %d", i, c.ID, wantID)
		}
		if c.Slug == "" || seenSlugs[c.Slug] {
			t.Fatalf("invalid or duplicate slug %q for ID %d", c.Slug, c.ID)
		}
		seenSlugs[c.Slug] = true
		if c.Name == "" || c.CWE == "" || c.OWASP == "" || c.DefensiveGuidance == "" {
			t.Fatalf("incomplete metadata for class ID %d (%s)", c.ID, c.Name)
		}
		if !validMethods[c.PrimaryMethod] {
			t.Fatalf("invalid primary_method %q for ID %d", c.PrimaryMethod, c.ID)
		}
		if len(c.SupportedMethods) == 0 {
			t.Fatalf("empty supported_methods for ID %d", c.ID)
		}
		if !validStatuses[c.Phase1Status] {
			t.Fatalf("invalid phase1_status %q for ID %d", c.Phase1Status, c.ID)
		}

		got, ok := ByID(wantID)
		if !ok || got.Slug != c.Slug {
			t.Fatalf("ByID(%d) mismatch", wantID)
		}
	}

	if _, ok := ByID(0); ok {
		t.Fatalf("expected ByID(0) to return false")
	}
	if _, ok := ByID(61); ok {
		t.Fatalf("expected ByID(61) to return false")
	}

	sum := GetSummary()
	if sum.Total != 60 {
		t.Fatalf("expected summary total 60, got %d", sum.Total)
	}
	methodTotal := 0
	for _, n := range sum.ByPrimaryMethod {
		methodTotal += n
	}
	if methodTotal != 60 {
		t.Fatalf("expected summary method sum 60, got %d", methodTotal)
	}
}
