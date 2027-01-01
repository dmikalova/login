package client

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Algorithm is the only JWS algorithm that the tokens use: EdDSA with
// Ed25519 keys. Verify refuses every other algorithm, also "none".
const Algorithm = "EdDSA"

// Token type values of the JWS header. TypeScoped is the other one.
const (
	TypeAccess = "JWT"
)

// Production values. The names and the URLs are those of KeyforgeCards. See
// Domain for the others.
const (
	// DefaultLoginURL is the origin of the login service.
	DefaultLoginURL = "https://login.keyforge.cards"
	// DefaultAudience is the audience of the access tokens: every site on
	// keyforge.cards.
	DefaultAudience = "keyforge.cards"
	// CookieName is the name of the access token cookie.
	CookieName = "kf_session"
	// RefreshedCookie marks a browser that came back from the refresh
	// endpoint less than RefreshedFor ago. Middleware does not send it
	// back, so a lost cookie cannot make a redirect loop.
	RefreshedCookie = "kf_refreshed"
	// JWKSPath is the path of the public keys on the login service.
	JWKSPath = "/.well-known/jwks.json"
	// StepUp is how recent a sign-in must be for an admin page.
	StepUp = 15 * time.Minute
	// RefreshedFor is how long RefreshedCookie lives.
	RefreshedFor = 30 * time.Second
	// Leeway is the clock skew that Verify accepts.
	Leeway = 30 * time.Second
	// maxToken bounds the size of a token that Verify reads.
	maxToken = 8 << 10
)

// The errors of Verify. A token that is expired but otherwise valid gives
// ErrExpired together with its claims, so a site can send the browser
// through the refresh endpoint.
var (
	ErrInvalid = errors.New("invalid token")
	ErrExpired = errors.New("expired token")
	ErrNoKey   = errors.New("unknown signing key")
)

// Header is the JWS header of a token.
type Header struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ,omitempty"`
}

// Claims is the payload of an access token.
type Claims struct {
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	// Subject is the user ID.
	Subject string `json:"sub"`
	// Session is the session ID on the login service.
	Session  string `json:"sid"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	// AuthTime is the time of the last interactive sign-in of the session.
	// The admin step-up check reads it.
	AuthTime int64 `json:"auth_time"`
	// Name is the user name. It is the only name of an account (ADR 0006).
	Name string `json:"name,omitempty"`
	// Username is the unique user name, or "" for none. The public pages of
	// the sites use it, such as decks.keyforge.cards/u/<name>.
	Username string  `json:"usr,omitempty"`
	Avatar   *Avatar `json:"av,omitempty"`
	// Admin is true for a user in the admin allowlist of the login service.
	Admin bool `json:"adm,omitempty"`
	// Roles are the site roles of the user, such as codex-judge. An admin
	// sets them on the admin hub.
	Roles []string `json:"rol,omitempty"`
}

// KeySource gives the public key of a key ID.
type KeySource interface {
	Key(ctx context.Context, kid string) (ed25519.PublicKey, error)
}

// Verifier checks access tokens.
type Verifier struct {
	Keys     KeySource
	Issuer   string
	Audience string
	Now      func() time.Time
}

var enc = base64.RawURLEncoding

// Verify checks the signature, the issuer, the audience and the times of an
// access token of a session. It returns the claims and ErrExpired for a token
// that is valid but expired. Every other failure is ErrInvalid or ErrNoKey.
// It refuses an access token with a scope: see VerifyScoped.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	payload, err := v.open(ctx, raw, TypeAccess, "")
	if err != nil {
		return nil, err
	}

	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, ErrInvalid
	}

	if c.Issuer != v.Issuer || c.Audience != v.Audience || c.Subject == "" || c.Session == "" {
		return &c, ErrInvalid
	}

	return &c, v.checkTimes(c.IssuedAt, c.Expires)
}

// open checks the type and the signature of a token and returns its payload.
func (v *Verifier) open(ctx context.Context, raw string, types ...string) ([]byte, error) {
	if raw == "" || len(raw) > maxToken {
		return nil, ErrInvalid
	}

	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, ErrInvalid
	}

	var h Header
	if err := decodePart(parts[0], &h); err != nil {
		return nil, ErrInvalid
	}

	if h.Alg != Algorithm || h.Kid == "" || !slices.Contains(types, h.Typ) {
		return nil, ErrInvalid
	}

	sig, err := enc.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrInvalid
	}

	key, err := v.Keys.Key(ctx, h.Kid)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoKey, err)
	}

	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrInvalid
	}

	payload, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalid
	}

	return payload, nil
}

func (v *Verifier) checkTimes(issued, expires int64) error {
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}

	t := now()
	if issued == 0 || time.Unix(issued, 0).After(t.Add(Leeway)) {
		return ErrInvalid
	}

	if expires == 0 || t.After(time.Unix(expires, 0).Add(Leeway)) {
		return ErrExpired
	}

	return nil
}

func decodePart(part string, v any) error {
	b, err := enc.DecodeString(part)
	if err != nil {
		return err
	}

	return json.Unmarshal(b, v)
}

// Sign makes a token. The login service uses it; a site never signs.
func Sign(key ed25519.PrivateKey, kid string, c *Claims) (string, error) {
	return signAs(key, kid, TypeAccess, c)
}

func signAs(key ed25519.PrivateKey, kid, typ string, claims any) (string, error) {
	h, err := json.Marshal(Header{Alg: Algorithm, Kid: kid, Typ: typ})
	if err != nil {
		return "", err
	}

	p, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	input := enc.EncodeToString(h) + "." + enc.EncodeToString(p)
	sig := ed25519.Sign(key, []byte(input))

	return input + "." + enc.EncodeToString(sig), nil
}
