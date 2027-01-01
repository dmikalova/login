package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

// The choices of the expiry of a new personal token that are not a number of
// days.
const (
	expiresOnDate = "date"
	expiresNever  = "never"
)

// tokenDefaultDays is the first choice of tokenDays on the form.
const tokenDefaultDays = 90

var tokenDays = []int{30, tokenDefaultDays, 365}

// scopeDescriptions tell the user what each scope allows. Every scope of
// client.Scopes needs one: a test checks it.
var scopeDescriptions = map[string]string{
	client.ScopeTasksAgents: "Only the projects that agents can see",
	client.ScopeTasks:       "All your tasks and projects",
}

// tokenRoutes adds the forms of the personal tokens (ADR 0009). A domain
// without scopes has none of these routes.
func (s *Server) tokenRoutes(mux *http.ServeMux) {
	if !s.svc.TokensOn() {
		return
	}

	mux.HandleFunc("POST /account/tokens", s.tokenCreate)
	mux.HandleFunc("POST /account/tokens/revoke", s.tokenRevoke)
}

// withTrade puts the trade of a personal token in front of the routes behind
// the cross-origin check. A program sends no Origin header. The trade reads
// no cookie, so a forged request has nothing to use.
func (s *Server) withTrade(next http.Handler) http.Handler {
	if !s.svc.TokensOn() {
		return next
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST "+client.TokenPath, s.tokenTrade)
	mux.Handle("/", next)

	return mux
}

// tokenTrade is the refresh token grant of OAuth 2 (RFC 6749, section 6): a
// form with grant_type=refresh_token and the personal token gives an access
// token of 15 minutes. It reads the form body only, because a log keeps the
// URL.
func (s *Server) tokenTrade(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	if !s.tradeBucket.AllowRequest(r, s.now()) {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too_many_requests"})

		return
	}

	if err := r.ParseForm(); err != nil || r.PostForm.Get("refresh_token") == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})

		return
	}

	if r.PostForm.Get("grant_type") != "refresh_token" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})

		return
	}

	a, err := s.svc.TradePersonalToken(r.Context(), r.PostForm.Get("refresh_token"))

	switch {
	case errors.Is(err, auth.ErrNoToken):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_grant",
			"error_description": "The token is unknown, revoked or expired.",
		})
	case errors.Is(err, auth.ErrTokenScope):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":             "invalid_grant",
			"error_description": "The user does not have the site role of the scope.",
		})
	case err != nil:
		s.log.Error("trade a personal token", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unavailable"})
	default:
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": a.Token,
			"token_type":   "Bearer",
			"expires_in":   int(a.ExpiresIn.Seconds()),
			"scope":        a.Scope,
		})
	}
}

// tokenCreate makes a personal token and shows it. It needs a sign-in in the
// last 15 minutes. The answer is the page itself, not a redirect, because the
// service cannot read the token again.
func (s *Server) tokenCreate(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, _ store.Session) {
		if !authFresh(c, s.now) {
			http.Redirect(w, r, "/account?e=tfresh", http.StatusSeeOther)

			return
		}

		token, t, err := s.svc.NewPersonalToken(r.Context(), c.Subject, auth.TokenRequest{
			ID:           r.PostFormValue("form"),
			Name:         r.PostFormValue("name"),
			Scope:        r.PostFormValue("scope"),
			Expires:      s.tokenEnd(r),
			NeverExpires: r.PostFormValue("expires") == expiresNever,
		})

		code := ""

		switch {
		case errors.Is(err, auth.ErrTokenName):
			code = "tname"
		case errors.Is(err, auth.ErrTokenExpiry):
			code = "tend"
		case errors.Is(err, auth.ErrTokenScope):
			code = "tscope"
		case errors.Is(err, auth.ErrTooManyTokens):
			code = "tmany"
		case errors.Is(err, auth.ErrTokenMade):
			code = "tagain"
		case err != nil:
			s.fail(w, r, "make a personal token", err)

			return
		}

		if code != "" {
			http.Redirect(w, r, "/account?e="+code, http.StatusSeeOther)

			return
		}

		s.render(w, r, http.StatusOK, web.NewTokenPage(web.NewTokenView{
			Row:        s.tokenRow(t),
			Token:      token,
			AccountURL: "/account",
		}, s.meOf(r)))
	})
}

// tokenEnd returns the end that the form asks for, or the zero time if the
// form names no end.
func (s *Server) tokenEnd(r *http.Request) time.Time {
	choice := r.PostFormValue("expires")
	if choice == expiresOnDate {
		return endOfDay(r.PostFormValue("last_day"))
	}

	for _, days := range tokenDays {
		if choice == strconv.Itoa(days) {
			return endOfDay(s.dayIn(days))
		}
	}

	return time.Time{}
}

// dayIn returns the UTC day after a number of days, such as 2027-03-31.
func (s *Server) dayIn(days int) string {
	return s.now().UTC().AddDate(0, 0, days).Format(time.DateOnly)
}

// endOfDay returns the end of a UTC day such as 2027-03-31, or the zero time
// for another text.
func endOfDay(day string) time.Time {
	t, err := time.Parse(time.DateOnly, strings.TrimSpace(day))
	if err != nil {
		return time.Time{}
	}

	return t.AddDate(0, 0, 1)
}

// tokenRevoke revokes one token of the user. It needs no recent sign-in, so a
// user can stop a leaked token at once.
func (s *Server) tokenRevoke(w http.ResponseWriter, r *http.Request) {
	s.requireSession(w, r, func(c *client.Claims, _ store.Session) {
		err := s.svc.RevokePersonalToken(r.Context(), c.Subject, r.PostFormValue("id"))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, "revoke a personal token", err)

			return
		}

		http.Redirect(w, r, "/account?n=token", http.StatusSeeOther)
	})
}

// tokensView returns the section of the personal tokens of the account page,
// or nil for a domain without scopes.
func (s *Server) tokensView(r *http.Request, u store.User) (*web.TokensView, error) {
	if !s.svc.TokensOn() {
		return nil, nil
	}

	tokens, err := s.svc.PersonalTokens(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}

	v := &web.TokensView{
		FormID:     store.NewID(),
		DefaultDay: s.dayIn(tokenDefaultDays),
		MaxName:    auth.MaxTokenName,
	}

	for _, days := range tokenDays {
		v.Expiries = append(v.Expiries, web.ExpiryChoice{
			Days: days, LastDay: s.dayIn(days), Default: days == tokenDefaultDays,
		})
	}

	for _, t := range tokens {
		v.Rows = append(v.Rows, s.tokenRow(t))
	}

	for _, sc := range s.svc.ScopesFor(r.Context(), u) {
		v.Scopes = append(v.Scopes, web.ScopeChoice{
			Name: sc.Name, Description: scopeDescriptions[sc.Name],
		})
	}

	return v, nil
}

func (s *Server) tokenRow(t store.PersonalToken) web.TokenRow {
	row := web.TokenRow{
		ID:       t.ID,
		Name:     t.Name,
		Scope:    t.Scope,
		LastUsed: t.LastUsedAt,
		Ended:    t.Ended(s.now()),
	}

	if !t.ExpiresAt.IsZero() {
		// The token ends with this day, so the day before the end is the last.
		row.LastDay = t.ExpiresAt.Add(-time.Second).UTC()
	}

	return row
}
