package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
	argonSaltLen        = 16
)

var dummyPasswordHash = func() string {
	h, _ := HashPassword("dummy-timing-equalization-password")
	return h
}()

// ValidatePasswordPolicy enforces 12–128 character passwords to prevent Argon2 DoS.
func ValidatePasswordPolicy(password string) error {
	n := len(password)
	if n < 12 || n > 128 {
		return errors.New("password must be between 12 and 128 characters")
	}
	return nil
}

// HashPassword hashes password with Argon2id and encodes a PHC string.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer clear(hash)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyPassword compares password against an Argon2id PHC string in constant time.
func VerifyPassword(password, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}

	var mem uint32
	var t uint32
	var p uint8
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false, errors.New("invalid argon2id params")
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false, err
		}
		switch pair[0] {
		case "m":
			mem = uint32(v)
		case "t":
			t = uint32(v)
		case "p":
			p = uint8(v)
		}
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, err
	}

	computed := argon2.IDKey([]byte(password), salt, t, mem, p, uint32(len(expected)))
	defer clear(computed)

	return subtle.ConstantTimeCompare(computed, expected) == 1, nil
}

// VerifyDummyPassword equalizes login latency for unknown email addresses.
func VerifyDummyPassword(password string) {
	_, _ = VerifyPassword(password, dummyPasswordHash)
}
