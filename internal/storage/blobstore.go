package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrBlobTooLarge     = errors.New("uploaded blob exceeds maximum allowed size")
	ErrInvalidBlobKey   = errors.New("invalid blob storage key")
	ErrChecksumMismatch = errors.New("blob sha256 checksum mismatch")
)

// BlobObject describes a stored archive blob.
type BlobObject struct {
	Key       string
	SHA256Hex string
	SizeBytes int64
}

// BlobStore abstracts uploaded archive persistence between API and worker.
type BlobStore interface {
	Put(ctx context.Context, orgID, scanID uuid.UUID, r io.Reader, maxBytes int64) (BlobObject, error)
	Open(ctx context.Context, key string, expectedSHA256 string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
	ListExpiredKeys(ctx context.Context, olderThan time.Duration) ([]string, error)
}

// LocalBlobStore stores uploaded blobs inside a dedicated persistent local directory.
type LocalBlobStore struct {
	baseDir string
}

// NewLocalBlobStore initializes LocalBlobStore with 0700 directory permissions.
func NewLocalBlobStore(baseDir string) (*LocalBlobStore, error) {
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("resolve blob dir: %w", err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("create blob dir: %w", err)
	}
	return &LocalBlobStore{baseDir: abs}, nil
}

func (s *LocalBlobStore) resolveSafePath(key string) (string, error) {
	if key == "" || strings.ContainsRune(key, '\x00') || strings.HasPrefix(key, "/") || strings.HasPrefix(key, `\`) {
		return "", ErrInvalidBlobKey
	}
	cleaned := filepath.Clean(filepath.FromSlash(key))
	if cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return "", ErrInvalidBlobKey
	}
	full := filepath.Join(s.baseDir, cleaned)
	rel, err := filepath.Rel(s.baseDir, full)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", ErrInvalidBlobKey
	}
	// Reject any symlink along existing components
	cur := s.baseDir
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		info, lerr := os.Lstat(cur)
		if lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", ErrInvalidBlobKey
		}
	}
	return full, nil
}

// Put streams an archive through a maxBytes+1 cap and SHA-256 hasher, then atomically renames it.
func (s *LocalBlobStore) Put(ctx context.Context, orgID, scanID uuid.UUID, r io.Reader, maxBytes int64) (BlobObject, error) {
	if err := ctx.Err(); err != nil {
		return BlobObject{}, err
	}
	if orgID == uuid.Nil || scanID == uuid.Nil || maxBytes <= 0 {
		return BlobObject{}, ErrInvalidBlobKey
	}

	key := fmt.Sprintf("orgs/%s/scans/%s/%s.blob", orgID.String(), scanID.String(), uuid.NewString())
	destPath, err := s.resolveSafePath(key)
	if err != nil {
		return BlobObject{}, err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return BlobObject{}, err
	}

	tmpDir := filepath.Join(s.baseDir, ".tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return BlobObject{}, err
	}
	tmpFile, err := os.CreateTemp(tmpDir, "upload-*")
	if err != nil {
		return BlobObject{}, err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		_ = tmpFile.Close()
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	_ = os.Chmod(tmpPath, 0o600)

	hasher := sha256.New()
	limited := io.LimitReader(r, maxBytes+1)
	written, err := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	if err != nil {
		return BlobObject{}, fmt.Errorf("write blob: %w", err)
	}
	if written > maxBytes {
		return BlobObject{}, ErrBlobTooLarge
	}
	if err := tmpFile.Sync(); err != nil {
		return BlobObject{}, fmt.Errorf("sync blob: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return BlobObject{}, err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return BlobObject{}, fmt.Errorf("commit blob: %w", err)
	}
	cleanupTmp = false

	return BlobObject{
		Key:       key,
		SHA256Hex: hex.EncodeToString(hasher.Sum(nil)),
		SizeBytes: written,
	}, nil
}

// Open validates key containment and SHA-256 checksum before returning a reader.
func (s *LocalBlobStore) Open(ctx context.Context, key string, expectedSHA256 string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	full, err := s.resolveSafePath(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, err
	}
	if expectedSHA256 != "" {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			_ = f.Close()
			return nil, err
		}
		if hex.EncodeToString(h.Sum(nil)) != strings.ToLower(expectedSHA256) {
			_ = f.Close()
			return nil, ErrChecksumMismatch
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

// Delete removes a blob safely by validated key.
func (s *LocalBlobStore) Delete(_ context.Context, key string) error {
	full, err := s.resolveSafePath(key)
	if err != nil {
		return err
	}
	err = os.Remove(full)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ListExpiredKeys enumerates stored blob keys whose mtime exceeds olderThan.
func (s *LocalBlobStore) ListExpiredKeys(_ context.Context, olderThan time.Duration) ([]string, error) {
	cutoff := time.Now().Add(-olderThan)
	var expired []string
	orgsDir := filepath.Join(s.baseDir, "orgs")
	if _, err := os.Stat(orgsDir); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	err := filepath.WalkDir(orgsDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.ModTime().Before(cutoff) {
			rel, err := filepath.Rel(s.baseDir, path)
			if err == nil {
				expired = append(expired, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	return expired, err
}
