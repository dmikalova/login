package server

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

// The lifetimes of the sign-in flow cookies.
const (
	flowTTL   = 10 * time.Minute
	ticketTTL = 5 * time.Minute
)

// refreshedParam marks a sign-in page URL that already went through
// refresh, so a refresh that fails shows the page and does not loop.
const refreshedParam = "refreshed"

func (s *Server) signInPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	// The page is only for a sign-in. A reauth asks a signed-in user again.
	if q.Get("reauth") != "1" && s.sendBack(w, r, q) {
		return
	}

	s.render(
		w,
		r,
		http.StatusOK,
		web.SignInPage(s.signInView(r, q.Get("return"), q.Get("reauth") == "1", "")),
	)
}

// sendBack sends a browser with a live session to the return URL, and
// reports whether it did. A session from before the hint cookie gets the
// hint here, so one click on Sign in shows it on the sites again. An
// expired access token goes through refresh first, once.
func (s *Server) sendBack(w http.ResponseWriter, r *http.Request, q url.Values) bool {
	_, _, err := s.current(r)

	switch {
	case err == nil:
		s.keepHint(w, r)
		http.Redirect(w, r, s.o.Returns.Pick(q.Get("return")), http.StatusSeeOther)

		return true
	case errors.Is(err, client.ErrExpired) && q.Get(refreshedParam) == "":
		q.Set(refreshedParam, "1")
		http.Redirect(
			w,
			r,
			s.client.RefreshURL(s.o.BaseURL+r.URL.Path+"?"+q.Encode()),
			http.StatusSeeOther,
		)

		return true
	default:
		s.dropHint(w, r)

		return false
	}
}

func (s *Server) signInView(
	r *http.Request,
	ret string,
	reauth bool,
	errMsg string,
) web.SignInView {
	v := web.SignInView{
		Me:     s.meOf(r),
		Return: s.o.Returns.Pick(ret),
		ReAuth: reauth,
		Error:  errMsg,
	}

	if s.signInOn() {
		v.Providers = s.buttons()
		v.Email = s.o.EmailOn
	}

	v.Off = len(v.Providers) == 0 && !v.Email

	return v
}

// flow is the state of one provider sign-in. It travels in the flow cookie
// (kf_oauth), sealed with a key of the domain, so the browser can neither
// read nor change it, and another domain cannot open it.
type flow struct {
	Provider string `json:"p"`
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Intent   string `json:"i"`
	LinkUser string `json:"u,omitempty"`
	Return   string `json:"r"`
	Expires  int64  `json:"e"`
}

func (s *Server) sealJSON(purpose string, v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(s.o.Ring.Seal(purpose, b, []byte(purpose))), nil
}

func (s *Server) openJSON(purpose, raw string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return seal.ErrOpen
	}

	plain, err := s.o.Ring.Open(purpose, b, []byte(purpose))
	if err != nil {
		return err
	}

	return json.Unmarshal(plain, v)
}

// start is POST /start/{provider}: it begins a sign-in or a link with a
// provider. The state, the nonce and the PKCE verifier go in the sealed
// flow cookie.
func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	p, ok := s.provs[r.PathValue("provider")]
	if !ok || !s.signInOn() {
		http.NotFound(w, r)

		return
	}

	if !s.startBucket.AllowRequest(r, s.now()) {
		s.message(
			w,
			r,
			http.StatusTooManyRequests,
			"Slow down",
			"Too many sign-in attempts. Wait a minute and try again.",
		)

		return
	}

	f := flow{
		Provider: p.Name(),
		State:    seal.Token(),
		Nonce:    seal.Token(),
		Verifier: oauth2.GenerateVerifier(),
		Intent:   store.IntentLogin,
		Return:   s.o.Returns.Pick(r.FormValue("return")),
		Expires:  s.now().Add(flowTTL).Unix(),
	}

	if r.FormValue("intent") == store.IntentLink {
		c, _, err := s.current(r)
		if err != nil {
			s.requireSession(w, r, nil)

			return
		}

		f.Intent, f.LinkUser, f.Return = store.IntentLink, c.Subject, s.accountHome()
	}

	// Linking a second account must let the person pick another account.
	target, err := p.AuthURL(
		r.Context(),
		f.State,
		f.Nonce,
		f.Verifier,
		f.Intent == store.IntentLink,
	)
	if err != nil {
		s.fail(w, r, "start a provider sign-in", err)

		return
	}

	sealed, err := s.sealJSON(s.names.flow, f)
	if err != nil {
		s.fail(w, r, "seal the sign-in flow", err)

		return
	}

	setCookie(
		w,
		&http.Cookie{
			Name:   s.names.flow,
			Value:  sealed,
			Path:   "/callback/",
			MaxAge: int(flowTTL / time.Second),
		},
	)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// callback is GET /callback/{provider}: the provider sends the browser
// back with a code and the state.
func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	raw := cookie(r, s.names.flow)
	clearCookie(w, s.names.flow, "/callback/", "")

	p, ok := s.provs[r.PathValue("provider")]
	if !ok || !s.signInOn() {
		http.NotFound(w, r)

		return
	}

	q := r.URL.Query()

	var f flow
	if raw == "" || s.openJSON(s.names.flow, raw, &f) != nil || f.Provider != p.Name() ||
		s.now().Unix() > f.Expires || f.State == "" ||
		subtle.ConstantTimeCompare([]byte(f.State), []byte(q.Get("state"))) != 1 {
		s.message(
			w,
			r,
			http.StatusBadRequest,
			"Sign-in failed",
			"The sign-in expired or did not start here. Try again.",
		)

		return
	}

	if q.Get("error") != "" || q.Get("code") == "" {
		s.message(
			w,
			r,
			http.StatusBadRequest,
			"Sign-in cancelled",
			"The sign-in did not finish. Try again.",
		)

		return
	}

	ext, err := p.Exchange(r.Context(), q.Get("code"), f.Verifier, f.Nonce)
	if err != nil {
		s.log.Warn("provider exchange", "provider", p.Name(), "error", err)
		s.message(
			w,
			r,
			http.StatusBadRequest,
			"Sign-in failed",
			"The provider did not confirm the sign-in. Try again.",
		)

		return
	}

	s.finish(w, r, ext, f.Intent, f.LinkUser, f.Return)
}

// finish signs in or links an identity that a provider or an email link
// vouched for.
func (s *Server) finish(
	w http.ResponseWriter,
	r *http.Request,
	ext auth.External,
	intent, linkUser, ret string,
) {
	if intent == store.IntentLink {
		c, _, err := s.current(r)
		if err != nil || c.Subject != linkUser {
			s.message(
				w,
				r,
				http.StatusForbidden,
				"Sign in first",
				"Sign in to the account that asked for the link, then try again.",
			)

			return
		}

		err = s.svc.Link(r.Context(), linkUser, ext)

		switch {
		case errors.Is(err, auth.ErrIdentityTaken), errors.Is(err, auth.ErrEmailTaken):
			http.Redirect(w, r, s.accountHome()+"?e=taken", http.StatusSeeOther)
		case err != nil:
			s.fail(w, r, "link an identity", err)
		default:
			http.Redirect(w, r, s.accountHome()+"?n=linked", http.StatusSeeOther)
		}

		return
	}

	u, err := s.svc.SignIn(r.Context(), ext)
	if err != nil {
		s.fail(w, r, "sign in", err)

		return
	}

	s.completeSignIn(w, r, u, ext.Provider, ret)
}

// powChallenge is GET /pow/challenge for the email form.
func (s *Server) powChallenge(w http.ResponseWriter, r *http.Request) {
	if s.pow == nil || !s.o.EmailOn {
		http.NotFound(w, r)

		return
	}

	if !s.powBucket.AllowRequest(r, s.now()) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)

		return
	}

	ch, err := s.pow.New()
	if err != nil {
		s.fail(w, r, "make a challenge", err)

		return
	}

	writeJSON(w, http.StatusOK, ch)
}

// emailRequest is POST /email: it checks the proof of work and the rate
// limits, then sends a link. The answer is the same whether or not the
// address has an account.
func (s *Server) emailRequest(w http.ResponseWriter, r *http.Request) {
	if !s.o.EmailOn || s.pow == nil {
		http.NotFound(w, r)

		return
	}

	ret := r.FormValue("return")
	intent := r.FormValue("intent")

	if !s.emailBucket.AllowRequest(r, s.now()) {
		s.message(
			w,
			r,
			http.StatusTooManyRequests,
			"Slow down",
			"Too many email requests from this network. Wait a few minutes.",
		)

		return
	}

	if err := s.pow.Verify(r.Context(), r.FormValue("pow")); err != nil {
		s.render(
			w,
			r,
			http.StatusBadRequest,
			web.SignInPage(s.signInView(r, ret, false, "The spam check failed. Try again.")),
		)

		return
	}

	req := auth.EmailRequest{
		Email:     r.FormValue("email"),
		Intent:    store.IntentLogin,
		Return:    s.o.Returns.Pick(ret),
		Bind:      seal.Token(),
		VerifyURL: func(t string) string { return s.o.BaseURL + "/email/verify?t=" + t },
	}

	if intent == store.IntentLink {
		c, _, err := s.current(r)
		if err != nil {
			s.requireSession(w, r, nil)

			return
		}

		req.Intent, req.LinkUserID, req.Return = store.IntentLink, c.Subject, s.accountHome()
	}

	setCookie(
		w,
		&http.Cookie{
			Name:   s.names.bind,
			Value:  req.Bind,
			Path:   "/email/",
			MaxAge: int(auth.EmailTTL / time.Second),
		},
	)

	err := s.svc.RequestEmail(r.Context(), req)

	switch {
	case errors.Is(err, auth.ErrBadEmail):
		s.render(
			w,
			r,
			http.StatusBadRequest,
			web.SignInPage(s.signInView(r, ret, false, "Enter a valid email address.")),
		)

		return
	case err != nil:
		// The page does not change on an error, so it tells nothing.
		s.log.Error("send an email link", "error", err)
	}

	s.render(w, r, http.StatusOK, web.CheckEmailPage(s.meOf(r)))
}

// emailLanding is GET /email/verify?t=: the page of the link. It does not
// use the token, so a mail scanner that opens the link uses nothing.
func (s *Server) emailLanding(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("t")
	if t == "" || len(t) > 128 {
		s.message(
			w,
			r,
			http.StatusBadRequest,
			"Link not valid",
			"This link is not complete. Ask for a new one.",
		)

		return
	}

	s.render(w, r, http.StatusOK, web.EmailLandingPage(web.EmailLandingView{Token: t}))
}

// ticket is a used email token that waits for a confirmation, because the
// link opened in another browser.
type ticket struct {
	ID       string `json:"id"`
	Email    string `json:"m"`
	Intent   string `json:"i"`
	LinkUser string `json:"u,omitempty"`
	Return   string `json:"r"`
	Expires  int64  `json:"e"`
}

// ticketPurpose is the seal purpose of the tickets of the domain.
func (s *Server) ticketPurpose() string { return s.domain.CookiePrefix() + "ticket" }

// emailVerify is POST /email/verify: it uses the token once. In the browser
// that asked for the link, it signs in. In another browser it asks to
// confirm first, which stops a link sent by someone else from signing a
// visitor into the wrong account without notice.
func (s *Server) emailVerify(w http.ResponseWriter, r *http.Request) {
	if !s.signInOn() {
		http.NotFound(w, r)

		return
	}

	if !s.verifyBucket.AllowRequest(r, s.now()) {
		s.message(
			w,
			r,
			http.StatusTooManyRequests,
			"Slow down",
			"Too many attempts. Wait a minute.",
		)

		return
	}

	res, err := s.svc.ConsumeEmail(r.Context(), r.FormValue("t"), cookie(r, s.names.bind))
	if errors.Is(err, store.ErrNotFound) {
		s.message(
			w,
			r,
			http.StatusBadRequest,
			"Link not valid",
			"This link is used or expired. Ask for a new one.",
		)

		return
	}

	if err != nil {
		s.fail(w, r, "use an email link", err)

		return
	}

	clearCookie(w, s.names.bind, "/email/", "")
	t := res.Token

	if res.Bound {
		s.finish(w, r, emailIdentity(t.Email), t.Intent, t.LinkUserID, t.ReturnURL)

		return
	}

	sealed, err := s.sealJSON(s.ticketPurpose(), ticket{
		ID: seal.Token(), Email: t.Email, Intent: t.Intent, LinkUser: t.LinkUserID,
		Return: t.ReturnURL, Expires: s.now().Add(ticketTTL).Unix(),
	})
	if err != nil {
		s.fail(w, r, "seal a ticket", err)

		return
	}

	s.render(
		w,
		r,
		http.StatusOK,
		web.EmailConfirmPage(web.EmailConfirmView{Masked: maskEmail(t.Email), Ticket: sealed}),
	)
}

// emailConfirm is POST /email/confirm. A ticket works once.
func (s *Server) emailConfirm(w http.ResponseWriter, r *http.Request) {
	if !s.signInOn() {
		http.NotFound(w, r)

		return
	}

	var t ticket
	if err := s.openJSON(
		s.ticketPurpose(),
		r.FormValue("ticket"),
		&t,
	); err != nil ||
		s.now().Unix() > t.Expires {
		s.message(
			w,
			r,
			http.StatusBadRequest,
			"Link not valid",
			"The confirmation expired. Ask for a new link.",
		)

		return
	}

	fresh, err := s.svc.Store.SpendChallenge(
		r.Context(),
		seal.Hash("ticket:"+t.ID),
		time.Unix(t.Expires, 0),
	)
	if err != nil {
		s.fail(w, r, "spend a ticket", err)

		return
	}

	if !fresh {
		s.message(
			w,
			r,
			http.StatusBadRequest,
			"Link not valid",
			"This confirmation is used. Ask for a new link.",
		)

		return
	}

	s.finish(w, r, emailIdentity(t.Email), t.Intent, t.LinkUser, t.Return)
}

func emailIdentity(email string) auth.External {
	return auth.External{
		Provider:      store.ProviderEmail,
		Subject:       email,
		Email:         email,
		EmailVerified: true,
	}
}

// maskEmail shows the first letter of the name and the domain:
// a***@example.com.
func maskEmail(e string) string {
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" {
		return "***"
	}

	return local[:1] + "***@" + domain
}

// notFoundPage is the main view of the login host for layout.NotFoundView:
// the account page of a signed-in reader, or else the sign-in page. It does
// not move a signed-in reader to a return host, as the sign-in page does,
// so the URL stays.
func (s *Server) notFoundPage(w http.ResponseWriter, r *http.Request) {
	if me := s.meOf(r); me != nil {
		if home := s.accountHome(); home != s.o.BaseURL+"/account" {
			s.render(w, r, http.StatusOK, web.MessagePage(web.MessageView{
				Title:    "Your account",
				Message:  "Your account settings are on one page for every site.",
				Link:     home,
				LinkText: "Go to your account",
			}, me))

			return
		}

		s.accountPage(w, r)

		return
	}

	s.render(w, r, http.StatusOK, web.SignInPage(s.signInView(r, "", false, "")))
}
