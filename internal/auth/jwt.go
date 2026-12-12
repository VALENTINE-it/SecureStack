package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	JWTIssuer   = "securestack"
	JWTAudience = "securestack-api"
	JWTLifetime = 15 * time.Minute
)

var (
	ErrInvalidToken = errors.New("invalid token")
	ErrExpiredToken = errors.New("token expired")
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Claims represents validated JWT access token claims.
type Claims struct {
	Sub string `json:"sub"`
	Iss string `json:"iss"`
	Aud string `json:"aud"`
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Jti string `json:"jti"`
}

// Keyring signs and verifies HS256 JWTs supporting zero-downtime kid rotation.
type Keyring struct {
	activeKID string
	keys      map[string][]byte
	nowFn     func() time.Time
}

// NewKeyring constructs a validated JWT keyring.
func NewKeyring(activeKID string, keys map[string][]byte) (*Keyring, error) {
	if len(keys) == 0 {
		return nil, errors.New("keyring must contain at least one key")
	}
	copied := make(map[string][]byte, len(keys))
	for kid, sec := range keys {
		if len(sec) < 32 {
			return nil, fmt.Errorf("key %q shorter than 32 bytes", kid)
		}
		buf := make([]byte, len(sec))
		copy(buf, sec)
		copied[kid] = buf
	}
	if _, ok := copied[activeKID]; !ok {
		return nil, fmt.Errorf("active kid %q not found in keyring", activeKID)
	}
	return &Keyring{
		activeKID: activeKID,
		keys:      copied,
		nowFn:     time.Now,
	}, nil
}

// SetNowFunc overrides clock for deterministic expiry/rotation tests.
func (k *Keyring) SetNowFunc(fn func() time.Time) {
	k.nowFn = fn
}

// Sign mints a 15-minute HS256 JWT stamped with the active kid header.
func (k *Keyring) Sign(userID uuid.UUID) (string, error) {
	now := k.nowFn().UTC()
	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: "HS256",
		Typ: "JWT",
		Kid: k.activeKID,
	})
	if err != nil {
		return "", err
	}
	claimsBytes, err := json.Marshal(Claims{
		Sub: userID.String(),
		Iss: JWTIssuer,
		Aud: JWTAudience,
		Iat: now.Unix(),
		Exp: now.Add(JWTLifetime).Unix(),
		Jti: uuid.NewString(),
	})
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)

	mac := hmac.New(sha256.New, k.keys[k.activeKID])
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// Verify parses and validates HS256 signature, kid membership, issuer, audience, and expiry.
func (k *Keyring) Verify(token string) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, ErrInvalidToken
	}

	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if hdr.Alg != "HS256" || hdr.Kid == "" {
		return Claims{}, ErrInvalidToken
	}
	secret, ok := k.keys[hdr.Kid]
	if !ok {
		return Claims{}, ErrInvalidToken
	}

	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)

	actualSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(actualSig, expectedSig) {
		return Claims{}, ErrInvalidToken
	}

	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if claims.Iss != JWTIssuer || claims.Aud != JWTAudience {
		return Claims{}, ErrInvalidToken
	}
	if _, err := uuid.Parse(claims.Sub); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if k.nowFn().UTC().Unix() >= claims.Exp {
		return Claims{}, ErrExpiredToken
	}
	return claims, nil
}
