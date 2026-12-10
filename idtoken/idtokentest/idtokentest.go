// Package idtokentest makes Google-style ID tokens for the tests of a
// service that checks them with an idtoken.Verifier. The tokens have their
// own key, so they pass only a Verifier with the Keys of the same Issuer.
package idtokentest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

// Issuer signs test ID tokens with its own key.
type Issuer struct {
	key *rsa.PrivateKey
}

// New returns an Issuer with a new key.
func New() (*Issuer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("make the test key: %w", err)
	}

	return &Issuer{key: key}, nil
}

// Keys returns the key set that checks the tokens of the Issuer. Give it to
// idtoken.Verifier.Keys.
func (i *Issuer) Keys() oidc.KeySet {
	return &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{i.key.Public()}}
}

// Token returns a good token of a verified service account email for an
// audience, valid for an hour after now.
func (i *Issuer) Token(audience, email string, now time.Time) (string, error) {
	return i.Sign(map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            audience,
		"sub":            "1234",
		"email":          email,
		"email_verified": true,
		"iat":            now.Add(-time.Minute).Unix(),
		"exp":            now.Add(time.Hour).Unix(),
	})
}

// Sign returns a token with any claims, for the tests of a bad token.
func (i *Issuer) Sign(claims map[string]any) (string, error) {
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: i.key}, nil)
	if err != nil {
		return "", fmt.Errorf("make the signer: %w", err)
	}

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("encode the claims: %w", err)
	}

	obj, err := s.Sign(payload)
	if err != nil {
		return "", fmt.Errorf("sign the token: %w", err)
	}

	return obj.CompactSerialize()
}
