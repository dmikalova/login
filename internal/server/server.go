// Package server holds the HTTP routes of the login service:
// login.keyforge.cards (sign-in, account, API, JWKS, refresh),
// admin.keyforge.cards (the admin hub), and the login host and the admin hub
// of each other domain, such as login.mklv.tech and admin.mklv.tech (Domain).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/a-h/templ"
	kfui "github.com/dmikalova/keyforge-ui"
	"github.com/dmikalova/mklv-ui/layout"
	"github.com/dmikalova/mklv-ui/ratelimit"
	"github.com/dmikalova/mklv-ui/robots"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/discordroles"
	"github.com/dmikalova/login/internal/keys"
	"github.com/dmikalova/login/internal/oauth"
	"github.com/dmikalova/login/internal/pow"
	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/sitedata"
	"github.com/dmikalova/login/internal/sns"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/visits"
	"github.com/dmikalova/login/internal/web"
)

// Options configure a Server.
type Options struct {
	Service *auth.Service
	// Keys is nil when sign-in is off (no KEK).
	Keys *keys.Manager
	// Ring is nil when sign-in is off.
	Ring *seal.Keyring
	// KeySource verifies the access tokens in place of Keys. Nil uses Keys.
	KeySource client.KeySource
	Providers []oauth.Provider
	// EmailOn turns the email form on.
	EmailOn bool
	BaseURL string
	// AdminHost is the host of the admin hub.
	AdminHost    string
	CookieDomain string
	Returns      Returns
	Sites        []Site
	Version      string
	Dev          bool
	Log          *slog.Logger
	Now          func() time.Time
	// HTTP fetches the site status. Nil gets a client with a timeout.
	HTTP *http.Client
	// Hook serves the signed SNS deliveries of the support inbox on the
	// admin host. Nil turns the route off.
	Hook http.Handler
	// FeedbackHook serves the feedback posts of the sites on the admin
	// host (package inbox). Nil turns the route off.
	FeedbackHook http.Handler
	// QueryErrorsHook serves the search error counts of the sites on the
	// admin host (package queryerrors). Nil turns the route off.
	QueryErrorsHook http.Handler
	// SiteData exports and deletes the account data on the sites (ADR
	// 0004). Nil turns it off.
	SiteData *sitedata.Deletes
	// ServiceSecret is the bearer secret of the service API. Empty turns
	// the API off.
	ServiceSecret string
	// DiscordBot lists the servers and the roles of the bot for the
	// Discord role sync on the admin hub (ADR 0007). Nil or a bot without
	// a token turns the admin forms off.
	DiscordBot *discordroles.API
	// Domains are the other parent domains. The options above are those of
	// keyforge.cards.
	Domains []Domain
}

// Server serves the routes.
type Server struct {
	o        Options
	domain   client.Domain
	names    cookieNames
	brand    *web.Brand
	others   []*Server
	svc      *auth.Service
	verifier *client.Verifier
	client   *client.Client
	pow      *pow.Checker
	provs    map[string]oauth.Provider
	order    []string
	log      *slog.Logger
	now      func() time.Time
	status   *statusChecker
	previews *previewChecker
	visits   *visits.Keys

	startBucket   *ratelimit.Bucket
	emailBucket   *ratelimit.Bucket
	powBucket     *ratelimit.Bucket
	refreshBucket *ratelimit.Bucket
	verifyBucket  *ratelimit.Bucket
	hookBucket    *ratelimit.Bucket
	viewBucket    *ratelimit.Bucket
	// tradeBucket is apart from refreshBucket, so a program in a loop does
	// not stop the browser of the same IP address.
	tradeBucket *ratelimit.Bucket
}

// New returns a Server.
func New(o Options) *Server {
	if o.Log == nil {
		o.Log = slog.Default()
	}

	if o.Now == nil {
		o.Now = time.Now
	}

	s := &Server{
		o:             o,
		brand:         web.KeyforgeCards,
		svc:           o.Service,
		log:           o.Log,
		now:           o.Now,
		startBucket:   ratelimit.NewBucket(6*time.Second, 10),
		emailBucket:   ratelimit.NewBucket(3*time.Minute, 5),
		powBucket:     ratelimit.NewBucket(2*time.Second, 20),
		refreshBucket: ratelimit.NewBucket(time.Second, 30),
		verifyBucket:  ratelimit.NewBucket(10*time.Second, 10),
		hookBucket:    ratelimit.NewBucket(time.Second, 30),
		viewBucket:    ratelimit.NewBucket(time.Second, 120),
		tradeBucket:   ratelimit.NewBucket(2*time.Second, 30),
	}

	var ks client.KeySource = client.StaticKeys{}
	if o.Keys != nil {
		ks = o.Keys
	}

	if o.KeySource != nil {
		ks = o.KeySource
	}

	s.bind(client.KeyforgeCards, ks)

	if o.Ring != nil {
		s.pow = &pow.Checker{Ring: o.Ring, Spent: o.Service.Store, Now: o.Now}
	}

	s.status = newStatusChecker(o.Sites, o.HTTP, o.Now)
	s.previews = newPreviewChecker(o.HTTP)
	s.visits = &visits.Keys{Store: o.Service.Store, Now: o.Now}

	for _, d := range o.Domains {
		s.others = append(s.others, s.forDomain(d, ks))
	}

	return s
}

// signInOn reports whether sign-in can work at all.
func (s *Server) signInOn() bool { return s.o.Keys != nil && s.o.Ring != nil }

// Handler returns every route, split by host.
func (s *Server) Handler() http.Handler {
	login := s.loginRoutes()
	admin := s.adminRoutes()

	root := http.NewServeMux()
	root.Handle(s.o.AdminHost+"/", admin)
	root.Handle("/", login)

	if s.o.Dev {
		// In dev the hub is also at /admin on the login host.
		root.Handle("/admin/", http.StripPrefix("/admin", admin))
	}

	others := map[string]http.Handler{}
	for _, d := range s.others {
		routes := http.NewServeMux()
		routes.Handle("/", d.loginRoutes())

		if d.hubOn() {
			hub := d.adminRoutes()
			others[d.o.AdminHost] = d.securityHeaders(hub)

			if d.o.Dev {
				routes.Handle("/admin/", http.StripPrefix("/admin", hub))
			}
		}

		others[hostOf(d.o.BaseURL)] = d.securityHeaders(routes)
	}

	return ratelimit.Wrap(byHost(others, s.securityHeaders(root)))
}

func (s *Server) loginRoutes() http.Handler {
	mux := http.NewServeMux()
	s.common(mux)

	if s.first() {
		// The site joins the installed app of keyforge.cards, so the sign-in
		// redirect stays in the app window. The route is public: no cookie.
		if err := kfui.MountPWA(mux, kfui.Login); err != nil {
			panic(err) // The registry holds the app.
		}
	} else {
		mux.HandleFunc("GET "+client.NoAccessPath, s.noAccessPage)
	}

	mux.HandleFunc("GET /{$}", s.signInPage)
	mux.HandleFunc("POST /start/{provider}", s.start)
	mux.HandleFunc("GET /callback/{provider}", s.callback)
	mux.HandleFunc("GET /pow/challenge", s.powChallenge)
	mux.HandleFunc("POST /email", s.emailRequest)
	mux.HandleFunc("GET /email/verify", s.emailLanding)
	mux.HandleFunc("POST /email/verify", s.emailVerify)
	mux.HandleFunc("POST /email/confirm", s.emailConfirm)
	mux.HandleFunc("GET /refresh", s.refreshRedirect)
	mux.HandleFunc("POST /refresh", s.cors(s.refreshFetch))
	mux.HandleFunc("OPTIONS /refresh", s.cors(nil))
	mux.HandleFunc("GET /logout", s.logoutPage)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /logout-all", s.logoutAll)
	mux.HandleFunc("GET /account", s.accountPage)
	mux.HandleFunc("POST /account/username", s.accountUsername)
	mux.HandleFunc("POST /account/avatar", s.accountAvatar)
	mux.HandleFunc("POST /account/unlink", s.accountUnlink)
	mux.HandleFunc("POST /account/delete", s.accountDelete)
	mux.HandleFunc("GET /account/export", s.accountExport)
	mux.HandleFunc("GET /link/email", s.linkEmailPage)
	mux.HandleFunc("GET "+client.JWKSPath, s.jwks)
	s.tokenRoutes(mux)
	s.apiRoutes(mux)
	s.serviceRoutes(mux)
	// Every other path gets the 404 page: the main view with a notice.
	mux.Handle("GET /", layout.NotFoundView(http.HandlerFunc(s.notFoundPage)))

	guard := client.CrossOrigin(client.OriginPolicy{Origins: s.origins(), Dev: s.o.Dev})

	return s.withTrade(guard(mux))
}

// common adds the routes that both hosts serve.
func (s *Server) common(mux *http.ServeMux) {
	mux.Handle("GET /static/", s.brand.Site.Files.Handler())
	mux.Handle("GET /favicon.svg", s.brand.Site.Files.File(s.brand.Site.Theme.DefaultFavicon()))
	mux.Handle("GET /robots.txt", robots.Handler(robots.Policy(robots.App)))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "ok")
	})
	mux.Handle("GET /version", client.VersionHandler(s.o.Version))
}

// origins are the origins that may call the API and POST forms: the
// return hosts, the login host, and the admin host of the same domain.
func (s *Server) origins() []string {
	out := append(s.o.Returns.Origins(), s.o.BaseURL)
	if s.hubOn() {
		out = append(out, "https://"+s.o.AdminHost)
	}

	return out
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	formTargets := []string{"'self'", "https://accounts.google.com", "https://discord.com"}
	formTargets = append(formTargets, s.o.Returns.Origins()...)

	if s.o.Dev {
		formTargets = append(formTargets, "http://localhost:*", "http://127.0.0.1:*")
	}

	images := "img-src 'self' https://storage.googleapis.com"
	if s.first() {
		// The Previews page shows the live images of the sites.
		images += " https://keyforge.cards https://*.keyforge.cards"
	} else {
		// The toast of the Copy button has an icon as a data URL.
		images += " data:"
	}

	// The shell puts the theme script and the first-paint style
	// sheets in each page. Their hashes allow them, with no unsafe-inline.
	scripts, styles, err := s.brand.Site.InlineHashes()
	if err != nil {
		panic(err) // The head renders from fixed values.
	}

	csp := strings.Join([]string{
		"default-src 'self'",
		images,
		strings.Join(append([]string{"style-src 'self'"}, styles...), " "),
		"style-src-attr 'unsafe-inline'",
		strings.Join(append([]string{"script-src 'self'"}, scripts...), " "),
		// The header of the admin hub asks the login host for the account.
		"connect-src 'self' " + s.o.BaseURL,
		"font-src 'self' https://storage.googleapis.com",
		"form-action " + strings.Join(formTargets, " "),
		"frame-ancestors 'none'",
		"base-uri 'none'",
		"object-src 'none'",
	}, "; ")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Robots-Tag", robots.TagNoIndex)

		if !s.o.Dev {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}

		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}

		// An SNS message holds the whole email, up to 256 KiB. Each other
		// request is small.
		limit := int64(32 << 10)
		if r.URL.Path == "/hooks/sns" {
			limit = sns.MaxBody
		}

		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, c templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)

	if err := c.Render(web.WithBrand(r.Context(), s.brand), w); err != nil {
		s.log.Error("render a page", "error", err)
	}
}

func (s *Server) message(w http.ResponseWriter, r *http.Request, status int, title, msg string) {
	s.render(w, r, status, web.MessagePage(web.MessageView{
		Title: title, Message: msg, Link: s.o.BaseURL + "/", LinkText: "Back to sign-in",
	}, s.meOf(r)))
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	s.log.Error(what, "error", err)
	s.message(
		w,
		r,
		http.StatusInternalServerError,
		"Something went wrong",
		"Try again in a minute.",
	)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	doc := client.JWKSDocument{Keys: []client.JWK{}}
	if s.o.Keys != nil {
		doc = s.o.Keys.JWKS()
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	_ = json.NewEncoder(w).Encode(doc)
}

// Cleanup deletes the expired rows every hour until ctx ends.
func (s *Server) Cleanup(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.svc.Store.Cleanup(
				ctx,
				s.now(),
			); err != nil &&
				!errors.Is(err, context.Canceled) {
				s.log.Warn("clean up the expired rows", "error", err)
			}
		}
	}
}

func (s *Server) providerLabel(id string) string {
	switch id {
	case store.ProviderGoogle:
		return "Google"
	case store.ProviderDiscord:
		return "Discord"
	case store.ProviderEmail:
		return "Email"
	case auth.ExtensionProvider:
		return "Amasser extension"
	}

	return id
}

func (s *Server) buttons() []web.ProviderButton {
	out := make([]web.ProviderButton, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, web.ProviderButton{ID: id, Label: s.providerLabel(id)})
	}

	return out
}
