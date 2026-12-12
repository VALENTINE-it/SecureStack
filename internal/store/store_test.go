package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/securestack/securestack/internal/auth"
	"github.com/securestack/securestack/internal/db"
)

func TestMemStoreCreateProjectPreservesIDAndPATAAD(t *testing.T) {
	ctx := context.Background()
	st := NewMemStore()
	cipher, err := auth.NewCredentialCipher([]byte("0123456789abcdef0123456789abcdef"), 1)
	if err != nil {
		t.Fatal(err)
	}

	u, err := st.CreateUser(ctx, "owner@acme.test", "Owner", "hash")
	if err != nil {
		t.Fatal(err)
	}
	org, err := st.CreateOrganization(ctx, u.ID, "Acme", "acme")
	if err != nil {
		t.Fatal(err)
	}

	callerProjID := uuid.New()
	rawPAT := []byte("pat_preserve_uuid_aad_test_secret")
	ct, nonce, ver, err := cipher.Encrypt(org.ID, callerProjID, rawPAT)
	if err != nil {
		t.Fatal(err)
	}

	repoURL := "https://github.com/acme/private-repo.git"
	created, err := st.CreateProject(ctx, Project{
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
		t.Fatalf("CreateProject failed: %v", err)
	}
	if created.ID != callerProjID {
		t.Fatalf("expected persisted project ID %s to equal caller ID %s", created.ID, callerProjID)
	}

	fetched, err := st.GetProject(ctx, org.ID, created.ID)
	if err != nil {
		t.Fatalf("GetProject failed: %v", err)
	}
	if fetched.ID != callerProjID {
		t.Fatalf("expected fetched project ID %s, got %s", callerProjID, fetched.ID)
	}

	// Decrypting with persisted project ID succeeds
	pt, err := cipher.Decrypt(org.ID, fetched.ID, fetched.EncryptedCredential, fetched.CredentialNonce)
	if err != nil {
		t.Fatalf("expected PAT decryption with persisted project ID to succeed, got %v", err)
	}
	defer clear(pt)
	if string(pt) != string(rawPAT) {
		t.Fatalf("decrypted PAT mismatch: got %q, want %q", string(pt), string(rawPAT))
	}

	// Decrypting with a different project ID must fail GCM authentication
	if _, err := cipher.Decrypt(org.ID, uuid.New(), fetched.EncryptedCredential, fetched.CredentialNonce); err == nil {
		t.Fatalf("expected decryption with mismatched project ID to fail AAD check")
	}

	// Duplicate caller project ID must return ErrConflict
	if _, err := st.CreateProject(ctx, Project{
		ID:             callerProjID,
		OrganizationID: org.ID,
		Name:           "Duplicate ID",
		Slug:           "dup-id",
		SourceType:     "archive_upload",
		DefaultBranch:  "main",
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate project ID, got %v", err)
	}
}

func TestPGStoreCreateProjectSQLPreservesID(t *testing.T) {
	orgID := uuid.New()
	callerID := uuid.New()
	repoURL := "https://github.com/acme/pg-repo.git"
	ver := 1

	query, args := buildCreateProjectInsert(Project{
		ID:                   callerID,
		OrganizationID:       orgID,
		Name:                 "PG Repo",
		Slug:                 "PG-Repo",
		SourceType:           "git_url",
		RepositoryURL:        &repoURL,
		DefaultBranch:        "main",
		EncryptedCredential:  []byte("ciphertext"),
		CredentialNonce:      []byte("12bytesnonce"),
		CredentialKeyVersion: &ver,
	})

	if !strings.Contains(query, "INSERT INTO projects (id, organization_id,") {
		t.Fatalf("expected INSERT to specify id column, got query:\n%s", query)
	}
	if len(args) != 10 {
		t.Fatalf("expected 10 SQL bind args, got %d", len(args))
	}
	gotID, ok := args[0].(uuid.UUID)
	if !ok || gotID != callerID {
		t.Fatalf("expected arg[0] to be caller project ID %s, got %v", callerID, args[0])
	}
}

func TestPGStoreCreateProjectIntegration(t *testing.T) {
	dsn := os.Getenv("SECURESTACK_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SECURESTACK_TEST_DATABASE_URL not set; skipping live PostgreSQL integration test")
	}

	ctx := context.Background()
	pool, err := db.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect test postgres: %v", err)
	}
	defer pool.Close()

	st := NewPGStore(pool, nil)
	cipher, err := auth.NewCredentialCipher([]byte("0123456789abcdef0123456789abcdef"), 1)
	if err != nil {
		t.Fatal(err)
	}

	u, err := st.CreateUser(ctx, "pg-ss005-"+uuid.NewString()+"@acme.test", "PG Owner", "$argon2id$v=19$m=65536,t=3,p=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatal(err)
	}
	org, err := st.CreateOrganization(ctx, u.ID, "PG Org", "pg-org-"+uuid.NewString()[:8])
	if err != nil {
		t.Fatal(err)
	}

	callerProjID := uuid.New()
	rawPAT := []byte("pg_pat_aad_roundtrip_secret_987654")
	ct, nonce, ver, err := cipher.Encrypt(org.ID, callerProjID, rawPAT)
	if err != nil {
		t.Fatal(err)
	}
	repoURL := "https://github.com/acme/pg-private.git"
	created, err := st.CreateProject(ctx, Project{
		ID:                   callerProjID,
		OrganizationID:       org.ID,
		Name:                 "PG Private",
		Slug:                 "pg-private",
		SourceType:           "git_url",
		RepositoryURL:        &repoURL,
		DefaultBranch:        "main",
		EncryptedCredential:  ct,
		CredentialNonce:      nonce,
		CredentialKeyVersion: &ver,
	})
	if err != nil {
		t.Fatalf("PGStore.CreateProject failed: %v", err)
	}
	if created.ID != callerProjID {
		t.Fatalf("PGStore changed project ID: got %s, want %s", created.ID, callerProjID)
	}

	fetched, err := st.GetProject(ctx, org.ID, callerProjID)
	if err != nil {
		t.Fatalf("PGStore.GetProject failed: %v", err)
	}
	pt, err := cipher.Decrypt(org.ID, fetched.ID, fetched.EncryptedCredential, fetched.CredentialNonce)
	if err != nil {
		t.Fatalf("PAT decrypt using PG-persisted ID failed: %v", err)
	}
	defer clear(pt)
	if string(pt) != string(rawPAT) {
		t.Fatalf("PAT mismatch after PG roundtrip")
	}
	if _, err := cipher.Decrypt(org.ID, uuid.New(), fetched.EncryptedCredential, fetched.CredentialNonce); err == nil {
		t.Fatalf("expected mismatched project ID to fail GCM authentication")
	}
}
