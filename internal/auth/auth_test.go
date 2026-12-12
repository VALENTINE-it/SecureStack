package auth

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("hash failed: %v", err)
	}
	ok, err := VerifyPassword("correct-horse-battery-staple", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password match, ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong-password-attempt", hash)
	if err != nil || ok {
		t.Fatalf("expected mismatch, ok=%v err=%v", ok, err)
	}
}

func TestJWTKeyringRotationAndValidation(t *testing.T) {
	k1 := []byte("secret-key-one-minimum-32-bytes!")
	k2 := []byte("secret-key-two-minimum-32-bytes!")
	userID := uuid.New()

	ring1, err := NewKeyring("k1", map[string][]byte{"k1": k1})
	if err != nil {
		t.Fatal(err)
	}
	tok1, err := ring1.Sign(userID)
	if err != nil {
		t.Fatal(err)
	}

	// Stage 2: overlap {k1, k2} with active k2
	ring2, err := NewKeyring("k2", map[string][]byte{"k1": k1, "k2": k2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring2.Verify(tok1); err != nil {
		t.Fatalf("expected tok1 to verify during overlap: %v", err)
	}
	tok2, err := ring2.Sign(userID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring2.Verify(tok2); err != nil {
		t.Fatalf("expected tok2 to verify: %v", err)
	}

	// Stage 3: retire k1 -> tok1 rejected, tok2 accepted
	ring3, err := NewKeyring("k2", map[string][]byte{"k2": k2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring3.Verify(tok1); err == nil {
		t.Fatalf("expected retired k1 token to be rejected")
	}
	if _, err := ring3.Verify(tok2); err != nil {
		t.Fatalf("expected tok2 to remain valid: %v", err)
	}

	// alg:none rejection
	parts := strings.Split(tok2, ".")
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT","kid":"k2"}`))
	if _, err := ring3.Verify(noneHdr + "." + parts[1] + "."); err == nil {
		t.Fatalf("expected alg:none to be rejected")
	}

	// Expiry check
	ring3.SetNowFunc(func() time.Time { return time.Now().Add(20 * time.Minute) })
	if _, err := ring3.Verify(tok2); !errors.Is(err, ErrExpiredToken) {
		t.Fatalf("expected ErrExpiredToken, got %v", err)
	}
}

func TestCredentialCipherAADIsolation(t *testing.T) {
	cipher, err := NewCredentialCipher([]byte("0123456789abcdef0123456789abcdef"), 1)
	if err != nil {
		t.Fatal(err)
	}
	orgA := uuid.New()
	orgB := uuid.New()
	proj := uuid.New()

	secret := []byte("ghp_super_secret_pat_token")
	ct, nonce, ver, err := cipher.Encrypt(orgA, proj, secret)
	if err != nil {
		t.Fatal(err)
	}
	if ver != 1 {
		t.Fatalf("expected version 1, got %d", ver)
	}

	pt, err := cipher.Decrypt(orgA, proj, ct, nonce)
	if err != nil || string(pt) != string(secret) {
		t.Fatalf("decrypt failed: %v", err)
	}
	clear(pt)

	// Cross-tenant AAD mismatch must fail
	if _, err := cipher.Decrypt(orgB, proj, ct, nonce); err == nil {
		t.Fatalf("expected AAD mismatch to fail decryption")
	}
}
