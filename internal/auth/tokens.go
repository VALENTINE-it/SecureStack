package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// GenerateOpaqueToken creates a 32-byte CSPRNG token and its SHA-256 hash.
func GenerateOpaqueToken(prefix string) (raw string, hash []byte, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, fmt.Errorf("read random bytes: %w", err)
	}
	raw = prefix + base64.RawURLEncoding.EncodeToString(buf)
	clear(buf)
	return raw, HashToken(raw), nil
}

// HashToken computes the deterministic SHA-256 digest stored in PostgreSQL.
func HashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	return sum[:]
}
