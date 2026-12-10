// Package idtoken checks the Google ID token of a Cloud Run service. The
// metadata server of Cloud Run makes the token for the service account of
// the caller, so the services need no shared secret. A keyforge.cards site
// sends one with each post to a login hook. The login service sends one
// with each call to the account data endpoints of a site. The sites import
// this package for that check.
//
// A token is good when Google signed it, it is for the audience, it is not
// expired, and it names a verified service account email of the allowlist.
package idtoken

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// GoogleCerts is the key set of the Google ID tokens.
const GoogleCerts = "https://www.googleapis.com/oauth2/v3/certs"

// googleIssuers are the two issuer forms of a Google ID token.
var googleIssuers = []string{"https://accounts.google.com", "accounts.google.com"}

// The errors of Check.
var (
	// ErrNoToken: the request has no bearer token.
	ErrNoToken = errors.New("no bearer token")
	// ErrBadToken: the token failed a check.
	ErrBadToken = errors.New("the token is not valid")
	// ErrNotAllowed: the token is good, but its account is not allowed.
	ErrNotAllowed = errors.New("the account is not allowed")
)

// Verifier checks the ID tokens of one audience.
type Verifier struct {
	// Audience is the aud claim, such as "https://admin.keyforge.cards".
	Audience string
	// Allowed are the service account emails that may post.
	Allowed []string
	// Keys checks the signatures. Nil means the Google key set.
	Keys oidc.KeySet
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	once     sync.Once
	verifier *oidc.IDTokenVerifier
}

// Check returns the service account email of the bearer token of r.
func (v *Verifier) Check(ctx context.Context, r *http.Request) (string, error) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || strings.TrimSpace(raw) == "" {
		return "", ErrNoToken
	}

	tok, err := v.oidc().Verify(ctx, strings.TrimSpace(raw))
	if err != nil || !slices.Contains(googleIssuers, tok.Issuer) {
		return "", ErrBadToken
	}

	var c struct {
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
	}
	if err := tok.Claims(&c); err != nil || c.Email == "" || !c.Verified {
		return "", ErrBadToken
	}

	email := strings.ToLower(c.Email)
	if !slices.Contains(v.Allowed, email) {
		return email, ErrNotAllowed
	}

	return email, nil
}

func (v *Verifier) oidc() *oidc.IDTokenVerifier {
	v.once.Do(func() {
		keys := v.Keys
		if keys == nil {
			// The key set fetches with this context, so it must outlive
			// each request.
			keys = oidc.NewRemoteKeySet(context.Background(), GoogleCerts)
		}

		now := v.Now
		if now == nil {
			now = time.Now
		}

		// The issuer has two forms, so Check compares it after Verify.
		v.verifier = oidc.NewVerifier(googleIssuers[0], keys, &oidc.Config{
			ClientID:        v.Audience,
			SkipIssuerCheck: true,
			Now:             now,
		})
	})

	return v.verifier
}
