package client

import (
	"net/http"
	"strings"
)

// Domain is a parent domain that the login service serves. Each domain has
// its own login host, its own cookie names and its own token audience, so a
// session or a token of one domain is not valid on the other. The accounts
// are the same on each domain.
type Domain string

// The domains of the login service.
const (
	// KeyforgeCards is the default domain of a Config.
	KeyforgeCards Domain = "keyforge.cards"
	// MklvTech is the domain of the mklv.tech tools.
	MklvTech Domain = "mklv.tech"
)

// domains are the domains whose session cookie CrossOrigin looks for.
var domains = []Domain{KeyforgeCards, MklvTech}

// LoginURL returns the origin of the login host of the domain.
func (d Domain) LoginURL() string { return "https://login." + string(d) }

// Audience returns the audience of the access tokens of the domain.
func (d Domain) Audience() string { return string(d) }

// CookiePrefix returns the start of each cookie name of the domain: "kf_",
// or the first label of another domain, such as "mklv_".
func (d Domain) CookiePrefix() string {
	if d == KeyforgeCards {
		return "kf_"
	}

	label, _, _ := strings.Cut(string(d), ".")

	return label + "_"
}

// SessionCookie returns the name of the access token cookie.
func (d Domain) SessionCookie() string { return d.CookiePrefix() + "session" }

// RefreshedCookie returns the name of the cookie that marks a browser that
// came back from the refresh endpoint less than RefreshedFor ago.
func (d Domain) RefreshedCookie() string { return d.CookiePrefix() + "refreshed" }

// SignedInCookie returns the name of the cookie that tells the scripts of a
// site that a sign-in lives. It is "1" and holds no ID.
func (d Domain) SignedInCookie() string { return d.CookiePrefix() + "signed_in" }

// hasSessionCookie reports whether a request has the session cookie of a
// domain of the login service.
func hasSessionCookie(r *http.Request) bool {
	for _, d := range domains {
		if _, err := r.Cookie(d.SessionCookie()); err == nil {
			return true
		}
	}

	return false
}
