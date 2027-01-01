package server

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/oauth"
	"github.com/dmikalova/login/internal/web"
)

// Domain is one more parent domain with its own login host (ADR 0008). It
// shares the accounts, the signing keys and the rate limits with the first
// domain. It has its own sessions, cookies, token audience, return hosts,
// provider redirect URLs and texts.
type Domain struct {
	Name client.Domain
	// Service is the service of the first domain, made with
	// auth.Service.ForDomain.
	Service   *auth.Service
	Providers []oauth.Provider
	// EmailOn turns the email form on.
	EmailOn bool
	BaseURL string
	// AdminHost is the host of the admin hub of the domain. Empty turns the
	// hub off.
	AdminHost string
	// Sites are the sites of the status panel of the hub.
	Sites []Site
	// CookieDomain is empty in dev.
	CookieDomain string
	Returns      Returns
	Brand        *web.Brand
}

// cookieNames are the names of the cookies of one domain.
type cookieNames struct {
	session, refreshed, hint string
	refresh, flow, bind      string
}

func cookieNamesOf(d client.Domain) cookieNames {
	p := d.CookiePrefix()

	return cookieNames{
		session:   d.SessionCookie(),
		refreshed: d.RefreshedCookie(),
		hint:      d.SignedInCookie(),
		refresh:   p + "refresh",
		flow:      p + "oauth",
		bind:      p + "email",
	}
}

// bind sets the parts of the server that follow from its domain.
func (s *Server) bind(d client.Domain, ks client.KeySource) {
	s.domain, s.names = d, cookieNamesOf(d)
	s.provs, s.order = map[string]oauth.Provider{}, nil

	for _, p := range s.o.Providers {
		s.provs[p.Name()] = p
		s.order = append(s.order, p.Name())
	}

	s.verifier = &client.Verifier{
		Keys:     ks,
		Issuer:   s.o.BaseURL,
		Audience: d.Audience(),
		Now:      s.o.Now,
	}
	s.client = client.New(
		client.Config{Domain: d, LoginURL: s.o.BaseURL, Keys: ks, Now: s.o.Now},
	)
}

// forDomain returns a server of the login host of d. Each route then reads
// the URLs, the cookies and the checks of d from the server value, so no
// route chooses a domain from a request.
func (s *Server) forDomain(d Domain, ks client.KeySource) *Server {
	t := *s
	t.svc = d.Service
	t.brand = d.Brand
	t.o.Service, t.o.Providers, t.o.EmailOn = d.Service, d.Providers, d.EmailOn
	t.o.BaseURL, t.o.CookieDomain, t.o.Returns = d.BaseURL, d.CookieDomain, d.Returns
	t.o.AdminHost, t.o.Sites, t.o.Domains = d.AdminHost, d.Sites, nil
	t.status = newStatusChecker(d.Sites, t.o.HTTP, t.o.Now)
	t.bind(d.Name, ks)

	return &t
}

// first reports whether the server has the first domain, keyforge.cards. It
// alone has the inbox and its hooks, the Discord role sync, the page view counter, the Amasser extension, the
// saved settings and the installed app.
func (s *Server) first() bool { return s.domain == client.KeyforgeCards }

// hubOn reports whether the domain has an admin hub.
func (s *Server) hubOn() bool { return s.o.AdminHost != "" }

// byHost serves each host of hosts, and every other host with rest. A
// Host header only picks one of these fixed handlers. It never goes into a
// URL.
func byHost(hosts map[string]http.Handler, rest http.Handler) http.Handler {
	if len(hosts) == 0 {
		return rest
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h, ok := hosts[hostName(r.Host)]; ok {
			h.ServeHTTP(w, r)

			return
		}

		rest.ServeHTTP(w, r)
	})
}

// hostName returns the lowercase name of a Host header, without the port.
func hostName(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = h
	}

	return strings.ToLower(hostport)
}

// hostOf returns the host name of a base URL of the config.
func hostOf(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}

	return strings.ToLower(u.Hostname())
}
