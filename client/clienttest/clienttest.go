// Package clienttest signs a test person in on a site, for local runs and
// the browser checks of the agents. It is not part of client, so the
// production code of a site does not contain it: a site wires it in a file
// with the build tag devsignin (see Tag), and only `mage dev` and the
// browser checks build with that tag.
//
// A Signer makes a key at its start. Its client trusts only that key, so a
// token of it is not valid on the live site, and a live token is not valid
// on the local site.
package clienttest

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dmikalova/login/client"
)

// Tag is the build tag of the files that use this package in a site.
const Tag = "devsignin"

// Path is the route of the handler.
const Path = "/dev/sign-in"

// The IDs of the test people.
const (
	DevUserID   = "00000000-0000-4000-8000-0000000000d1"
	DevOtherID  = "00000000-0000-4000-8000-0000000000d2"
	DevAdminID  = "00000000-0000-4000-8000-0000000000d3"
	DevRolesID  = "00000000-0000-4000-8000-0000000000d4"
	devKeyID    = "dev"
	devTokenAge = time.Hour
)

// Person is a test person.
type Person struct {
	ID       string
	Name     string
	Username string
	Admin    bool
	Roles    []string
}

// The test people, by the name of the query parameter as=. The default is
// "user".
var people = map[string]Person{
	"user":  {ID: DevUserID, Name: "Dev Tester", Username: "dev-tester"},
	"other": {ID: DevOtherID, Name: "Other Tester", Username: "other-tester"},
	"admin": {ID: DevAdminID, Name: "Admin Tester", Username: "admin-tester", Admin: true},
	"roles": {
		ID: DevRolesID, Name: "Roles Tester", Username: "roles-tester",
		Roles: client.Roles,
	},
}

// Names lists the values of as=.
func Names() []string { return []string{"user", "other", "admin", "roles"} }

// Config is the setup of a Signer.
type Config struct {
	// Domain is the domain of the site. Default: client.KeyforgeCards.
	Domain client.Domain
}

// Signer signs the test people in.
type Signer struct {
	domain client.Domain
	priv   ed25519.PrivateKey
	client *client.Client
}

// New makes a Signer with a new key.
func New(cfg Config) (*Signer, error) {
	if cfg.Domain == "" {
		cfg.Domain = client.KeyforgeCards
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("make the dev sign-in key: %w", err)
	}

	return &Signer{
		domain: cfg.Domain,
		priv:   priv,
		client: client.New(client.Config{
			Domain: cfg.Domain,
			Keys:   client.StaticKeys{devKeyID: pub},
		}),
	}, nil
}

// Client returns the login client of the site. It trusts only the key of the
// Signer.
func (s *Signer) Client() *client.Client { return s.client }

// Handler returns the handler of Path:
//
//	/dev/sign-in?as=user|other|admin|roles&next=/path
//
// It sets the session cookie and the signed-in hint, and redirects to next,
// a path of the site.
func (s *Signer) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := people[r.URL.Query().Get("as")]
		if !ok {
			if r.URL.Query().Get("as") != "" {
				http.Error(
					w,
					"as must be one of: "+strings.Join(Names(), ", "),
					http.StatusBadRequest,
				)

				return
			}

			p = people["user"]
		}

		token, err := s.Token(p)
		if err != nil {
			http.Error(w, "sign the token", http.StatusInternalServerError)

			return
		}

		http.SetCookie(w, &http.Cookie{
			Name: s.domain.SessionCookie(), Value: token, Path: "/",
			HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		// The header asks login about the reader only with the sign-in hint.
		http.SetCookie(w, &http.Cookie{
			Name: s.domain.SignedInCookie(), Value: "1", Path: "/",
			SameSite: http.SameSiteLaxMode,
		})

		next := r.URL.Query().Get("next")
		if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") ||
			strings.HasPrefix(next, `/\`) {
			next = "/"
		}

		http.Redirect(w, r, next, http.StatusSeeOther)
	})
}

// Token signs an access token of a person.
func (s *Signer) Token(p Person) (string, error) {
	now := time.Now()

	return client.Sign(s.priv, devKeyID, &client.Claims{
		Issuer:   s.domain.LoginURL(),
		Audience: s.domain.Audience(),
		Subject:  p.ID,
		Session:  "dev",
		IssuedAt: now.Unix(),
		Expires:  now.Add(devTokenAge).Unix(),
		AuthTime: now.Unix(),
		Name:     p.Name,
		Username: p.Username,
		Admin:    p.Admin,
		Roles:    p.Roles,
		// A card image of the public bucket, so the check sees an avatar
		// in the header.
		Avatar: &client.Avatar{
			CardID: "dev", Image: "callofthearchons/002.webp", Crop: [3]int{60, 40, 180},
		},
	})
}
