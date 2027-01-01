package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

// The cookie names of keyforge.cards. The access token cookie is
// client.CookieName. Another domain has the same names with its own prefix
// (cookieNamesOf).
const (
	refreshCookie = "kf_refresh"
	flowCookie    = "kf_oauth"
	bindCookie    = "kf_email"
	refreshPath   = "/refresh"
	// hintCookie tells the scripts of the sites that a sign-in lives. It is
	// "1" and holds no ID. The cached account state of a site shows only
	// with it, so a sign-out on one site clears the avatar on the others.
	hintCookie = "kf_signed_in"
)

// setCookie sets a cookie with the shared rules: HttpOnly, Secure and
// SameSite=Lax.
func setCookie(w http.ResponseWriter, c *http.Cookie) {
	c.HttpOnly, c.Secure, c.SameSite = true, true, http.SameSiteLaxMode
	http.SetCookie(w, c)
}

func clearCookie(w http.ResponseWriter, name, path, domain string) {
	setCookie(w, &http.Cookie{Name: name, Value: "", Path: path, Domain: domain, MaxAge: -1})
}

// setSession sets the access token cookie and the hint cookie on the cookie
// domain, and the refresh cookie on the login host only. All live as long as
// the rolling session lifetime; the access token inside expires in 15
// minutes.
func (s *Server) setSession(w http.ResponseWriter, t auth.Tokens) {
	age := int(auth.SessionLifetime / time.Second)
	setCookie(
		w,
		&http.Cookie{
			Name:   s.names.session,
			Value:  t.Access,
			Path:   "/",
			Domain: s.o.CookieDomain,
			MaxAge: age,
		},
	)

	if t.Refresh != "" {
		setCookie(
			w,
			&http.Cookie{Name: s.names.refresh, Value: t.Refresh, Path: refreshPath, MaxAge: age},
		)
	}

	s.setHint(w)
}

// setRefreshed marks a browser that came back from GET /refresh, so that a
// site does not send it back at once (client.RefreshedCookie). A site that
// still cannot read the access token shows the page signed out, not a
// redirect loop.
func (s *Server) setRefreshed(w http.ResponseWriter) {
	setCookie(w, &http.Cookie{
		Name:   s.names.refreshed,
		Value:  "1",
		Path:   "/",
		Domain: s.o.CookieDomain,
		MaxAge: int(client.RefreshedFor / time.Second),
	})
}

func (s *Server) setHint(w http.ResponseWriter) {
	// A script reads the hint, so it is not HttpOnly.
	http.SetCookie(w, &http.Cookie{
		Name:   s.names.hint,
		Value:  "1",
		Path:   "/",
		Domain: s.o.CookieDomain,
		MaxAge: int(
			auth.SessionLifetime / time.Second,
		),
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// keepHint sets the hint for a valid session that came without it. A
// session from before the hint has none, and the sites show it as signed
// out until the browser comes back here.
func (s *Server) keepHint(w http.ResponseWriter, r *http.Request) {
	if cookie(r, s.names.hint) == "" {
		s.setHint(w)
	}
}

// dropHint clears the hint of a browser without a valid session, so the
// sites stop asking for the account.
func (s *Server) dropHint(w http.ResponseWriter, r *http.Request) {
	if cookie(r, s.names.hint) != "" {
		clearCookie(w, s.names.hint, "/", s.o.CookieDomain)
	}
}

func (s *Server) clearSession(w http.ResponseWriter) {
	clearCookie(w, s.names.session, "/", s.o.CookieDomain)
	clearCookie(w, s.names.refresh, refreshPath, "")
	clearCookie(w, s.names.hint, "/", s.o.CookieDomain)
}

// cookie returns the value of the cookie with exactly this name.
func cookie(r *http.Request, name string) string {
	for _, c := range r.CookiesNamed(name) {
		if c.Name == name {
			return c.Value
		}
	}

	return ""
}

// claims verifies the access token cookie. It returns the claims of an
// expired token too, with client.ErrExpired.
func (s *Server) claims(r *http.Request) (*client.Claims, error) {
	raw := cookie(r, s.names.session)
	if raw == "" {
		return nil, client.ErrInvalid
	}

	return s.verifier.Verify(r.Context(), raw)
}

// current returns the claims and the session of a valid, unexpired access
// token whose session is still active in the store. The store check makes
// a sign-out take effect on this host at once.
func (s *Server) current(r *http.Request) (*client.Claims, store.Session, error) {
	c, err := s.claims(r)
	if err != nil {
		return nil, store.Session{}, err
	}

	sess, err := s.svc.Session(r.Context(), c.Session)
	if err != nil || sess.UserID != c.Subject {
		return nil, store.Session{}, auth.ErrNoSession
	}

	return c, sess, nil
}

// meOf returns the header user of a request, or nil. It trusts the
// signature and the expiry only; it is for display.
func (s *Server) meOf(r *http.Request) *web.Me {
	c, err := s.claims(r)
	if err != nil {
		return nil
	}

	return &web.Me{ID: c.Subject, Name: c.Name, Avatar: c.Avatar, Admin: c.Admin}
}

// requireSession runs next with the current session. A navigation with an
// expired token goes through refresh and back; a form POST goes through
// refresh to the account page; without a session it goes to sign-in.
func (s *Server) requireSession(
	w http.ResponseWriter,
	r *http.Request,
	next func(c *client.Claims, sess store.Session),
) {
	c, sess, err := s.current(r)
	if err == nil {
		s.keepHint(w, r)
		next(c, sess)

		return
	}

	back := s.o.BaseURL + "/account"
	if r.Method == http.MethodGet {
		back = s.o.BaseURL + r.URL.RequestURI()
	}

	if errors.Is(err, client.ErrExpired) {
		http.Redirect(w, r, s.client.RefreshURL(back), http.StatusSeeOther)

		return
	}

	s.dropHint(w, r)
	http.Redirect(w, r, s.client.SignInURL(back), http.StatusSeeOther)
}

// completeSignIn ends a sign-in: it revokes the old session of this
// browser, makes a new session and sends the browser back.
func (s *Server) completeSignIn(
	w http.ResponseWriter,
	r *http.Request,
	u store.User,
	provider, ret string,
) {
	if old, err := s.claims(r); old != nil && (err == nil || errors.Is(err, client.ErrExpired)) {
		if err := s.svc.Logout(r.Context(), old.Session); err != nil {
			s.log.Warn("revoke the old session", "error", err)
		}
	}

	t, err := s.svc.NewSession(r.Context(), u.ID, provider)
	if err != nil {
		s.fail(w, r, "start a session", err)

		return
	}

	s.setSession(w, t)
	http.Redirect(w, r, s.o.Returns.Pick(ret), http.StatusSeeOther)
}

// refresh uses the refresh cookie. It returns the tokens, or an error.
func (s *Server) refresh(r *http.Request) (auth.Tokens, error) {
	if !s.signInOn() {
		return auth.Tokens{}, auth.ErrNoSession
	}

	return s.svc.Refresh(r.Context(), cookie(r, s.names.refresh))
}

// refreshRedirect is GET /refresh?return=: a site sends a browser with an
// expired access token here, and gets it back with a new one.
func (s *Server) refreshRedirect(w http.ResponseWriter, r *http.Request) {
	ret := s.o.Returns.Pick(r.URL.Query().Get("return"))

	if !s.refreshBucket.AllowRequest(r, s.now()) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	t, err := s.refresh(r)

	switch {
	case err == nil:
		s.setSession(w, t)
	case errors.Is(err, auth.ErrNoSession):
		s.clearSession(w)
	default:
		s.log.Error("refresh a session", "error", err)
	}

	s.setRefreshed(w)
	http.Redirect(w, r, ret, http.StatusSeeOther)
}

// refreshFetch is POST /refresh from a script on a keyforge.cards site:
// 204 with new cookies, or 401.
func (s *Server) refreshFetch(w http.ResponseWriter, r *http.Request) {
	if !s.refreshBucket.AllowRequest(r, s.now()) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	t, err := s.refresh(r)

	switch {
	case err == nil:
		s.setSession(w, t)
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, auth.ErrNoSession):
		s.clearSession(w)
		w.WriteHeader(http.StatusUnauthorized)
	default:
		s.log.Error("refresh a session", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

func (s *Server) logoutPage(w http.ResponseWriter, r *http.Request) {
	s.render(
		w,
		r,
		http.StatusOK,
		web.LogoutPage(
			web.LogoutView{Return: s.o.Returns.Pick(r.URL.Query().Get("return"))},
			s.meOf(r),
		),
	)
}

// noAccessPage is where a closed site sends a signed-in user without its
// role.
func (s *Server) noAccessPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusForbidden, web.NoAccessPage(s.meOf(r)))
}

// logout revokes the session of this browser and clears its cookies. An
// expired token still names its session.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := s.claims(r); c != nil && (err == nil || errors.Is(err, client.ErrExpired)) {
		if err := s.svc.Logout(r.Context(), c.Session); err != nil {
			s.log.Error("revoke a session", "error", err)
		}
	}

	s.clearSession(w)
	http.Redirect(w, r, s.o.Returns.Pick(r.FormValue("return")), http.StatusSeeOther)
}

// logoutAll revokes every session of the user.
func (s *Server) logoutAll(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, _ store.Session) {
		if err := s.svc.LogoutAll(r.Context(), c.Subject); err != nil {
			s.fail(w, r, "revoke the sessions", err)

			return
		}

		s.clearSession(w)
		http.Redirect(w, r, s.o.BaseURL+"/", http.StatusSeeOther)
	})
}
