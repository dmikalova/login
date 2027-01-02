//go:build devsignin

// Package clienttest signs a test person in on a site, for local runs and
// the browser checks of the agents. It is not part of client, and the build
// tag devsignin (see Tag) guards it: an import from a build without the tag
// does not compile. A site wires it in a file with the same tag, and only
// `mage dev` and the browser checks build with that tag.
//
// A Signer makes a key at its start. Its client trusts only that key, so a
// token of it is not valid on the live site, and a live token is not valid
// on the local site. The handler answers only GET on a loopback host.
package clienttest

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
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
	DevUserID  = "00000000-0000-4000-8000-0000000000d1"
	DevOtherID = "00000000-0000-4000-8000-0000000000d2"
	DevAdminID = "00000000-0000-4000-8000-0000000000d3"
	DevRolesID = "00000000-0000-4000-8000-0000000000d4"

	devKeyID    = "dev"
	devTokenAge = 8 * time.Hour
	maxAge      = int(devTokenAge / time.Second)
)

// Person is a test person.
type Person struct {
	ID       string
	Name     string
	Username string
	Admin    bool
	Roles    []string
}

// The test people, by the value of the query parameter as=. The default is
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
	keys   client.StaticKeys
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
		keys:   client.StaticKeys{devKeyID: pub},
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
//	GET /dev/sign-in?as=user|other|admin|roles&next=/path
//
// It sets the session cookie and the signed-in hint, and redirects to next,
// a path of the site. It answers 404 to a Host that is not loopback.
func (s *Signer) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "use GET", http.StatusMethodNotAllowed)

			return
		}

		if !isLoopback(r.Host) || !isLoopback(r.RemoteAddr) {
			http.NotFound(w, r)

			return
		}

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

		// MaxAge ends the cookies with the token, so a long run signs the
		// person out and does not call the live login service to refresh.
		http.SetCookie(w, &http.Cookie{
			Name: s.domain.SessionCookie(), Value: token, Path: "/",
			MaxAge: maxAge, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		// The header asks login about the reader only with the sign-in hint.
		http.SetCookie(w, &http.Cookie{
			Name: s.domain.SignedInCookie(), Value: "1", Path: "/",
			MaxAge: maxAge, SameSite: http.SameSiteLaxMode,
		})

		http.Redirect(w, r, localPath(r.URL.Query().Get("next")), http.StatusSeeOther)
	})
}

// Token signs an access token of a person.
func (s *Signer) Token(p Person) (string, error) {
	now := time.Now()

	return client.Sign(s.priv, devKeyID, &client.Claims{
		Issuer:   s.domain.LoginURL(),
		Audience: s.domain.Audience(),
		Subject:  p.ID,
		Session:  sessionID(p),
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

// sessionID is the session of a person. The admin has "dev"; each other person
// has "dev-<username>", so a site with a store of sessions can hold one each.
func sessionID(p Person) string {
	if p.Admin {
		return "dev"
	}

	return "dev-" + p.Username
}

// isLoopback reports whether a Host header or a remote address names this
// machine. The handler checks both: the Host header is chosen by the client,
// so the remote address is the one that a client cannot set. The handler
// answers only then, so a build with the tag on a public address is no open
// door.
func isLoopback(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.Trim(hostport, "[]")
	}

	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// localPath returns next if it is a path of the site, and "/" if it is not.
// It refuses a backslash and a control character: a browser drops a tab or a
// line break from a URL, so a tab after the first slash would make
// "//evil.example".
func localPath(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") ||
		strings.Contains(next, `\`) {
		return "/"
	}

	for _, r := range next {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}

	return next
}

// Keys returns the public key of the Signer as a key source, for a service
// that verifies the tokens itself, such as the login service.
func (s *Signer) Keys() client.KeySource { return s.keys }
