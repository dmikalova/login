package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Config configures a Client. The zero value is the production setup.
type Config struct {
	// Domain is the parent domain of the site. It gives the login host, the
	// audience and the cookie names. Default: KeyforgeCards.
	Domain Domain
	// LoginURL is the origin of the login service. Default: the login host
	// of Domain.
	LoginURL string
	// Audience is the token audience. Default: the audience of Domain.
	Audience string
	// Keys gives the public keys. Default: a JWKS cache of
	// LoginURL + JWKSPath.
	Keys KeySource
	// HTTPClient fetches the keys and calls the service API. Default: a
	// client with a 10 second timeout.
	HTTPClient *http.Client
	// Now is the clock. Default: time.Now.
	Now func() time.Time
}

// Client checks the access token cookie of a request.
type Client struct {
	domain   Domain
	loginURL string
	verifier *Verifier
	now      func() time.Time
	http     *http.Client
}

// New returns a Client.
func New(cfg Config) *Client {
	if cfg.Domain == "" {
		cfg.Domain = KeyforgeCards
	}

	if cfg.LoginURL == "" {
		cfg.LoginURL = cfg.Domain.LoginURL()
	}

	cfg.LoginURL = strings.TrimRight(cfg.LoginURL, "/")

	if cfg.Audience == "" {
		cfg.Audience = cfg.Domain.Audience()
	}

	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	if cfg.Keys == nil {
		j := NewJWKS(cfg.LoginURL+JWKSPath, cfg.HTTPClient)
		j.Now = cfg.Now
		cfg.Keys = j
	}

	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}

	return &Client{
		domain:   cfg.Domain,
		loginURL: cfg.LoginURL,
		now:      cfg.Now,
		http:     hc,
		verifier: &Verifier{
			Keys:     cfg.Keys,
			Issuer:   cfg.LoginURL,
			Audience: cfg.Audience,
			Now:      cfg.Now,
		},
	}
}

// User is the signed-in user of a request.
type User struct {
	ID        string
	SessionID string
	Name      string
	// Username is the unique user name, or "" for none.
	Username string
	Avatar   *Avatar
	Admin    bool
	// Roles are the site roles of the user. Use HasRole or RequireRole.
	Roles []string
	// Scope is the scope of a personal token, or "" for a browser session,
	// which has all the rights of the user. Only RequireScope lets a user
	// with a scope through.
	Scope string
	// AuthTime is the time of the last interactive sign-in.
	AuthTime time.Time
	// Expires is when the access token expires.
	Expires time.Time
}

// AvatarCardID returns the card ID of the avatar, or "".
func (u *User) AvatarCardID() string {
	if u == nil || u.Avatar == nil {
		return ""
	}

	return u.Avatar.CardID
}

// State is the sign-in state of a request.
type State int

// The states of a request.
const (
	// Anonymous: no cookie, or a cookie that is not valid.
	Anonymous State = iota
	// SignedIn: a valid access token.
	SignedIn
	// Expired: a valid access token that expired. The browser can get a
	// new one from the refresh endpoint.
	Expired
)

type ctxKey struct{}

type ctxValue struct {
	user  *User
	state State
}

// UserFrom returns the signed-in user of the request context, or nil.
func UserFrom(ctx context.Context) *User {
	v, _ := ctx.Value(ctxKey{}).(ctxValue)

	return v.user
}

// StateFrom returns the sign-in state of the request context.
func StateFrom(ctx context.Context) State {
	v, _ := ctx.Value(ctxKey{}).(ctxValue)

	return v.state
}

// WithUser returns a context with a user, for tests of a site.
func WithUser(ctx context.Context, u *User) context.Context {
	s := Anonymous
	if u != nil {
		s = SignedIn
	}

	return context.WithValue(ctx, ctxKey{}, ctxValue{user: u, state: s})
}

// Authenticate reads the access token of a request: the session
// cookie of the domain, or without the cookie an Authorization: Bearer
// header. The
// Amasser extension sends the header. An access token with a scope gives
// Anonymous: only RequireScope accepts it.
func (c *Client) Authenticate(r *http.Request) (*User, State) {
	token, name := "", c.domain.SessionCookie()
	if ck, err := r.Cookie(name); err == nil && ck.Name == name {
		token = ck.Value
	} else {
		token = BearerToken(r)
	}

	if token == "" {
		return nil, Anonymous
	}

	claims, err := c.verifier.Verify(r.Context(), token)

	switch {
	case err == nil:
		return userOf(claims), SignedIn
	case errors.Is(err, ErrExpired), errors.Is(err, ErrNoKey):
		// An expired token, or a token of a key that left the JWKS, gets a
		// new token from the refresh endpoint.
		return nil, Expired
	default:
		return nil, Anonymous
	}
}

func userOf(c *Claims) *User {
	return &User{
		ID:        c.Subject,
		SessionID: c.Session,
		Name:      c.Name,
		Username:  c.Username,
		Avatar:    c.Avatar,
		Roles:     currentRoles(c.Roles),
		Admin:     c.Admin,
		AuthTime:  time.Unix(c.AuthTime, 0),
		Expires:   time.Unix(c.Expires, 0),
	}
}

// Middleware adds the user of the access token cookie to the request
// context. A page navigation with an expired token goes to the refresh
// endpoint and comes back. Other requests with an expired token continue
// as anonymous, with StateFrom giving Expired.
func (c *Client) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, s := c.Authenticate(r)
		if s == Expired && IsNavigation(r) && !c.justRefreshed(r) {
			c.RedirectToRefresh(w, r)

			return
		}

		ctx := context.WithValue(r.Context(), ctxKey{}, ctxValue{user: u, state: s})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// justRefreshed reports whether the browser came back from the refresh
// endpoint a moment ago.
func (c *Client) justRefreshed(r *http.Request) bool {
	ck, err := r.Cookie(c.domain.RefreshedCookie())

	return err == nil && ck.Value != ""
}

// IsNavigation reports whether a request is a top-level page load: a GET or
// HEAD that the browser marks as a navigation, or, from an old browser,
// one that accepts HTML. A Datastar request and a link preview bot are
// never a navigation.
func IsNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}

	if IsPreviewBot(r.UserAgent()) {
		return false
	}

	if r.Header.Get("Datastar-Request") != "" {
		return false
	}

	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" {
		return m == "navigate"
	}

	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// previewBots are user agent parts of the link preview fetchers of chat
// apps and social sites.
var previewBots = []string{
	"discordbot", "slackbot", "twitterbot", "facebookexternalhit", "telegrambot",
	"whatsapp", "linkedinbot", "skypeuripreview", "mastodon", "bluesky", "embedly",
}

// IsPreviewBot reports whether a user agent is a link preview fetcher. A
// signed-in page then answers 401 instead of the sign-in redirect, so that
// a shared link shows no preview of the sign-in page.
func IsPreviewBot(ua string) bool {
	ua = strings.ToLower(ua)

	for _, b := range previewBots {
		if strings.Contains(ua, b) {
			return true
		}
	}

	return false
}

// RequestURL returns the absolute URL of a request: https, or http for a
// localhost host.
func RequestURL(r *http.Request) string {
	u := url.URL{Scheme: "https", Host: r.Host, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	if isLocalHost(r.Host) {
		u.Scheme = "http"
	}

	return u.String()
}

func isLocalHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}

	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func (c *Client) withReturn(path, ret string, extra ...string) string {
	q := url.Values{}
	if ret != "" {
		q.Set("return", ret)
	}

	for i := 0; i+1 < len(extra); i += 2 {
		q.Set(extra[i], extra[i+1])
	}

	if len(q) == 0 {
		return c.loginURL + path
	}

	return c.loginURL + path + "?" + q.Encode()
}

// SignInURL returns the sign-in page that comes back to ret.
func (c *Client) SignInURL(ret string) string { return c.withReturn("/", ret) }

// StepUpURL returns the sign-in page that asks for a new sign-in, also
// when the user is signed in, and comes back to ret.
func (c *Client) StepUpURL(ret string) string { return c.withReturn("/", ret, "reauth", "1") }

// SignOutURL returns the sign-out page that comes back to ret. Sign-out is
// a POST on that page, so a link cannot sign a user out.
func (c *Client) SignOutURL(ret string) string { return c.withReturn("/logout", ret) }

// AccountURL returns the account page.
func (c *Client) AccountURL() string { return c.loginURL + "/account" }

// RefreshURL returns the refresh endpoint that comes back to ret.
func (c *Client) RefreshURL(ret string) string { return c.withReturn("/refresh", ret) }

// RefreshFetchURL is the endpoint that a script POSTs to, with
// credentials, to get a new access token without a navigation. It answers
// 204 with the new cookie, or 401.
func (c *Client) RefreshFetchURL() string { return c.loginURL + "/refresh" }

// RedirectToRefresh sends the browser through the refresh endpoint and back
// to the current URL.
func (c *Client) RedirectToRefresh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, c.RefreshURL(RequestURL(r)), http.StatusSeeOther)
}

// RequireUser lets only a signed-in user through. A navigation goes to the
// sign-in page; another request gets 401.
func (c *Client) RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if UserFrom(r.Context()) != nil {
			next.ServeHTTP(w, r)

			return
		}

		if IsNavigation(r) {
			http.Redirect(w, r, c.SignInURL(RequestURL(r)), http.StatusSeeOther)

			return
		}

		http.Error(w, "sign in first", http.StatusUnauthorized)
	})
}

// Fresh reports whether the user signed in within StepUp at now.
func (u *User) Fresh(now time.Time) bool {
	return u != nil && !u.AuthTime.IsZero() && now.Sub(u.AuthTime) <= StepUp
}

// RequireAdmin lets only an admin with a sign-in in the last 15 minutes
// through (step-up). Put it inside Middleware.
//
//   - No user: a navigation goes to the sign-in page; another request gets
//     401.
//   - A user who is not an admin gets 403. So does a token with a scope.
//   - An admin whose sign-in is older than StepUp: a navigation goes to sign
//     in again; another request gets 401.
//
// It also sets X-Robots-Tag: noindex on every response.
func (c *Client) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Cache-Control", "no-store")

		u := UserFrom(r.Context())

		switch {
		case u == nil:
			c.RequireUser(next).ServeHTTP(w, r)
		case !u.Admin || u.Scope != "":
			http.Error(w, "not an admin", http.StatusForbidden)
		case !u.Fresh(c.now()):
			if IsNavigation(r) {
				http.Redirect(w, r, c.StepUpURL(RequestURL(r)), http.StatusSeeOther)

				return
			}

			http.Error(w, "sign in again", http.StatusUnauthorized)
		default:
			next.ServeHTTP(w, r)
		}
	})
}
