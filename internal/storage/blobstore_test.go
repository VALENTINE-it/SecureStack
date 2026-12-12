package storage

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestLocalBlobStoreSecurityAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	store, err := NewLocalBlobStore(dir)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	orgID := uuid.New()
	scanID := uuid.New()
	payload := []byte("hello-secure-archive")

	obj, err := store.Put(ctx, orgID, scanID, bytes.NewReader(payload), 1024)
	if err != nil {
		t.Fatalf("put failed: %v", err)
	}

	// Open with matching SHA-256
	rc, err := store.Open(ctx, obj.Key, obj.SHA256Hex)
	if err != nil {
		t.Fatalf("open failed: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}

	// SHA-256 mismatch fails closed
	if _, err := store.Open(ctx, obj.Key, "0000000000000000000000000000000000000000000000000000000000000000"); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch, got %v", err)
	}

	// Oversized stream rejected
	if _, err := store.Put(ctx, orgID, scanID, bytes.NewReader(bytes.Repeat([]byte("A"), 200)), 100); !errors.Is(err, ErrBlobTooLarge) {
		t.Fatalf("expected ErrBlobTooLarge, got %v", err)
	}

	// Traversal key rejected
	if _, err := store.Open(ctx, "../../etc/passwd", ""); !errors.Is(err, ErrInvalidBlobKey) {
		t.Fatalf("expected ErrInvalidBlobKey on traversal, got %v", err)
	}

	// Symlink rejected
	symPath := filepath.Join(dir, "orgs", "sym.blob")
	_ = os.Symlink("/etc/passwd", symPath)
	if _, err := store.Open(ctx, "orgs/sym.blob", ""); !errors.Is(err, ErrInvalidBlobKey) {
		t.Fatalf("expected ErrInvalidBlobKey on symlink, got %v", err)
	}

	// Orphan expiry check
	expired, err := store.ListExpiredKeys(ctx, -1*time.Second)
	if err != nil || len(expired) == 0 {
		t.Fatalf("expected expired keys, got len=%d err=%v", len(expired), err)
	}

	if err := store.Delete(ctx, obj.Key); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
}
