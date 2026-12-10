package idtoken

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

const (
	audience = "https://admin.keyforge.cards"
	gallery  = "keyforge-gallery-run@example.iam.gserviceaccount.com"
)

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func sign(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()

	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(claims)

	obj, err := s.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}

	raw, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}

	return raw
}

func claims(over map[string]any) map[string]any {
	c := map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            audience,
		"sub":            "1234",
		"email":          gallery,
		"email_verified": true,
		"iat":            t0.Add(-time.Minute).Unix(),
		"exp":            t0.Add(time.Hour).Unix(),
	}

	for k, v := range over {
		if v == nil {
			delete(c, k)

			continue
		}

		c[k] = v
	}

	return c
}

// TestCheck checks that only a good token of an allowed account passes.
func TestCheck(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	v := &Verifier{
		Audience: audience,
		Allowed:  []string{gallery},
		Keys:     &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key.Public()}},
		Now:      func() time.Time { return t0 },
	}

	cases := []struct {
		name  string
		token string
		want  error
	}{
		{"good", sign(t, key, claims(nil)), nil},
		{"short issuer", sign(t, key, claims(map[string]any{"iss": "accounts.google.com"})), nil},
		{"no token", "", ErrNoToken},
		{"other key", sign(t, other, claims(nil)), ErrBadToken},
		{
			"other audience",
			sign(t, key, claims(map[string]any{"aud": "https://evil.example"})),
			ErrBadToken,
		},
		{
			"other issuer",
			sign(t, key, claims(map[string]any{"iss": "https://evil.example"})),
			ErrBadToken,
		},
		{
			"expired",
			sign(t, key, claims(map[string]any{"exp": t0.Add(-time.Minute).Unix()})),
			ErrBadToken,
		},
		{"no email", sign(t, key, claims(map[string]any{"email": nil})), ErrBadToken},
		{
			"not verified",
			sign(t, key, claims(map[string]any{"email_verified": false})),
			ErrBadToken,
		},
		{
			"not allowed",
			sign(t, key, claims(map[string]any{"email": "x@example.com"})),
			ErrNotAllowed,
		},
		{"junk", "not.a.token", ErrBadToken},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/hooks/feedback", nil)
			if c.token != "" {
				r.Header.Set("Authorization", "Bearer "+c.token)
			}

			email, err := v.Check(context.Background(), r)
			if !errors.Is(err, c.want) {
				t.Fatalf("err %v, want %v", err, c.want)
			}

			if c.want == nil && email != gallery {
				t.Fatalf("email %q", email)
			}
		})
	}
}
