package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// CredentialCipher encrypts and decrypts Git PATs with AES-256-GCM bound to tenant/project AAD.
type CredentialCipher struct {
	key     []byte
	version int
}

// NewCredentialCipher constructs a cipher from a 32-byte AES-256 key.
func NewCredentialCipher(key []byte, version int) (*CredentialCipher, error) {
	if len(key) != 32 {
		return nil, errors.New("credential key must be 32 bytes")
	}
	buf := make([]byte, 32)
	copy(buf, key)
	return &CredentialCipher{key: buf, version: version}, nil
}

func buildAAD(orgID, projectID uuid.UUID) []byte {
	return []byte(orgID.String() + ":" + projectID.String())
}

// Encrypt encrypts plaintext PAT bytes with a fresh 12-byte nonce and tenant-bound AAD.
func (c *CredentialCipher) Encrypt(orgID, projectID uuid.UUID, plaintext []byte) (ciphertext, nonce []byte, version int, err error) {
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, nil, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, 0, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, 0, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, buildAAD(orgID, projectID))
	return ciphertext, nonce, c.version, nil
}

// Decrypt verifies AAD and decrypts PAT bytes. Callers should defer clear(plaintext).
func (c *CredentialCipher) Decrypt(orgID, projectID uuid.UUID, ciphertext, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid nonce length")
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, buildAAD(orgID, projectID))
	if err != nil {
		return nil, fmt.Errorf("decrypt credential: %w", err)
	}
	return plaintext, nil
}
