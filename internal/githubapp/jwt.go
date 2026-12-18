package githubapp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// GitHub App JWTs must expire within 10 minutes; mint with 9 minutes max
	// and a 60-second clock-skew backdate on iat per GitHub documentation.
	appJWTBackdate = 60 * time.Second
	appJWTLifetime = 9 * time.Minute
	minRSABits     = 2048
)

var (
	ErrInvalidPrivateKey = errors.New("invalid github app private key")
	ErrInvalidAppJWT     = errors.New("invalid github app jwt")
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// AppJWTClaims represents validated RS256 GitHub App JWT claims.
type AppJWTClaims struct {
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Iss string `json:"iss"`
}

// ParseRSAPrivateKey parses a PKCS#1 or PKCS#8 PEM-encoded RSA private key (>= 2048 bits).
func ParseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("%w: no PEM block found", ErrInvalidPrivateKey)
	}
	var rsaKey *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		rsaKey = k
	} else if pkcs8, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		k, ok := pkcs8.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: key is not RSA", ErrInvalidPrivateKey)
		}
		rsaKey = k
	} else {
		return nil, fmt.Errorf("%w: unsupported RSA key encoding", ErrInvalidPrivateKey)
	}
	if err := rsaKey.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPrivateKey, err)
	}
	if rsaKey.N.BitLen() < minRSABits {
		return nil, fmt.Errorf("%w: %d bits below minimum %d", ErrInvalidPrivateKey, rsaKey.N.BitLen(), minRSABits)
	}
	return rsaKey, nil
}

// AppTokenSigner mints short-lived RS256 JWTs for authenticating as the GitHub App.
type AppTokenSigner struct {
	appID int64
	key   *rsa.PrivateKey
	nowFn func() time.Time
}

// NewAppTokenSigner constructs an AppTokenSigner after validating appID and key.
func NewAppTokenSigner(appID int64, pemBytes []byte) (*AppTokenSigner, error) {
	if appID <= 0 {
		return nil, errors.New("app_id must be positive")
	}
	key, err := ParseRSAPrivateKey(pemBytes)
	if err != nil {
		return nil, err
	}
	return &AppTokenSigner{
		appID: appID,
		key:   key,
		nowFn: time.Now,
	}, nil
}

// SetNowFunc overrides clock for deterministic unit tests.
func (s *AppTokenSigner) SetNowFunc(fn func() time.Time) {
	s.nowFn = fn
}

// PublicKey returns the RSA public key corresponding to this signer.
func (s *AppTokenSigner) PublicKey() *rsa.PublicKey {
	return &s.key.PublicKey
}

// MintAppJWT signs an RS256 GitHub App authentication JWT valid for 9 minutes.
func (s *AppTokenSigner) MintAppJWT() (string, error) {
	now := s.nowFn().UTC()
	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: "RS256",
		Typ: "JWT",
	})
	if err != nil {
		return "", err
	}
	claimsBytes, err := json.Marshal(AppJWTClaims{
		Iat: now.Add(-appJWTBackdate).Unix(),
		Exp: now.Add(appJWTLifetime).Unix(),
		Iss: strconv.FormatInt(s.appID, 10),
	})
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(claimsBytes)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign app jwt: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyAppJWT verifies an RS256 GitHub App JWT signature, issuer, and expiry window.
func VerifyAppJWT(token string, pub *rsa.PublicKey, expectedAppID int64, now time.Time) (AppJWTClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return AppJWTClaims{}, ErrInvalidAppJWT
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return AppJWTClaims{}, ErrInvalidAppJWT
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil || hdr.Alg != "RS256" {
		return AppJWTClaims{}, ErrInvalidAppJWT
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return AppJWTClaims{}, ErrInvalidAppJWT
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return AppJWTClaims{}, ErrInvalidAppJWT
	}

	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return AppJWTClaims{}, ErrInvalidAppJWT
	}
	var claims AppJWTClaims
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return AppJWTClaims{}, ErrInvalidAppJWT
	}
	if expectedAppID > 0 && claims.Iss != strconv.FormatInt(expectedAppID, 10) {
		return AppJWTClaims{}, ErrInvalidAppJWT
	}
	ts := now.UTC().Unix()
	if ts >= claims.Exp || claims.Exp-claims.Iat > 600 {
		return AppJWTClaims{}, ErrInvalidAppJWT
	}
	return claims, nil
}
