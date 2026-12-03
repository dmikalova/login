package client

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// JWK is one public key of a JWKS document.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// JWKSDocument is the body of the JWKS endpoint.
type JWKSDocument struct {
	Keys []JWK `json:"keys"`
}

// PublicJWK returns the JWK of an Ed25519 public key.
func PublicJWK(kid string, pub ed25519.PublicKey) JWK {
	return JWK{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   enc.EncodeToString(pub),
		Kid: kid,
		Alg: Algorithm,
		Use: "sig",
	}
}

// The cache times of JWKS.
const (
	// JWKSTTL is how long the keys are used before a new fetch.
	JWKSTTL = time.Hour
	// JWKSMinRefetch is the shortest time between two fetches for an
	// unknown key ID, so a stream of forged key IDs cannot flood the login
	// service.
	JWKSMinRefetch = time.Minute
	maxJWKS        = 64 << 10
)

// JWKS is a KeySource that fetches the keys from a URL and caches them. On a
// fetch error it keeps the keys that it has.
type JWKS struct {
	URL    string
	Client *http.Client
	Now    func() time.Time

	mu      sync.Mutex
	keys    map[string]ed25519.PublicKey
	fetched time.Time
	tried   time.Time
}

// NewJWKS returns a JWKS cache of a URL.
func NewJWKS(url string, c *http.Client) *JWKS {
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}

	return &JWKS{URL: url, Client: c}
}

func (j *JWKS) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}

	return time.Now()
}

// Key returns the public key of kid. It fetches the keys when the cache is
// older than JWKSTTL, or when kid is unknown and the last fetch was more
// than JWKSMinRefetch ago.
func (j *JWKS) Key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	now := j.now()
	key, ok := j.keys[kid]
	stale := now.Sub(j.fetched) > JWKSTTL

	if ok && !stale {
		return key, nil
	}

	if now.Sub(j.tried) >= JWKSMinRefetch {
		j.tried = now

		keys, err := j.fetch(ctx)
		if err == nil {
			j.keys, j.fetched = keys, now
		} else if j.keys == nil {
			return nil, err
		}
	}

	if key, ok := j.keys[kid]; ok {
		return key, nil
	}

	return nil, fmt.Errorf("key ID %q", kid)
}

func (j *JWKS) fetch(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.URL, nil)
	if err != nil {
		return nil, err
	}

	resp, err := j.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch the keys: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch the keys: status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKS))
	if err != nil {
		return nil, err
	}

	return ParseJWKS(body)
}

// ParseJWKS reads the Ed25519 signing keys of a JWKS document. It skips a
// key of another type.
func ParseJWKS(body []byte) (map[string]ed25519.PublicKey, error) {
	var doc JWKSDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse the keys: %w", err)
	}

	keys := map[string]ed25519.PublicKey{}

	for _, k := range doc.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" ||
			(k.Alg != "" && k.Alg != Algorithm) {
			continue
		}

		x, err := enc.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}

		keys[k.Kid] = ed25519.PublicKey(x)
	}

	if len(keys) == 0 {
		return nil, errors.New("the JWKS has no Ed25519 key")
	}

	return keys, nil
}

// StaticKeys is a KeySource with fixed keys, for tests and for the login
// service itself.
type StaticKeys map[string]ed25519.PublicKey

// Key returns the key of kid.
func (s StaticKeys) Key(_ context.Context, kid string) (ed25519.PublicKey, error) {
	if k, ok := s[kid]; ok {
		return k, nil
	}

	return nil, fmt.Errorf("key ID %q", kid)
}
