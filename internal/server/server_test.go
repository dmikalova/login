package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dmikalova/keyforge-data/card"
	kfui "github.com/dmikalova/keyforge-ui"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/avatar"
	"github.com/dmikalova/login/internal/keys"
	"github.com/dmikalova/login/internal/oauth"
	"github.com/dmikalova/login/internal/pow"
	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/store"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

const base = "https://login.keyforge.cards"

// fakeProvider stands in for Google: the code "good" gives its identity.
type fakeProvider struct {
	name string
	ext  auth.External
	// lastNonce is the nonce of the last AuthURL, which a real ID token
	// would carry.
	mu        sync.Mutex
	lastNonce string
}

func (p *fakeProvider) Name() string { return p.name }

func (p *fakeProvider) AuthURL(
	_ context.Context,
	state, nonce, _ string,
	choose bool,
) (string, error) {
	p.mu.Lock()
	p.lastNonce = nonce
	p.mu.Unlock()

	u := "https://idp.example/auth?state=" + url.QueryEscape(state)
	if choose {
		u += "&choose=1"
	}

	return u, nil
}

func (p *fakeProvider) Exchange(
	_ context.Context,
	code, verifier, nonce string,
) (auth.External, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if code != "good" || verifier == "" || nonce != p.lastNonce {
		return auth.External{}, io.ErrUnexpectedEOF
	}

	return p.ext, nil
}

type outbox struct {
	mu   sync.Mutex
	sent []auth.Message
}

func (o *outbox) Send(_ context.Context, m auth.Message) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.sent = append(o.sent, m)

	return nil
}

func (o *outbox) last() auth.Message {
	o.mu.Lock()
	defer o.mu.Unlock()

	return o.sent[len(o.sent)-1]
}

type harness struct {
	srv    *Server
	h      http.Handler
	store  *store.Memory
	keys   *keys.Manager
	mail   *outbox
	google *fakeProvider
	now    *time.Time
}

func newHarness(t *testing.T) *harness {
	t.Helper()

	return newHarnessWith(t, func(*Options) {})
}

// newHarnessWith makes a harness after edit changed its options.
func newHarnessWith(t *testing.T, edit func(*Options)) *harness {
	t.Helper()

	now := t0
	clock := func() time.Time { return now }
	st := store.NewMemory()

	ring, err := seal.New("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}

	km := keys.New(st, ring, clock)
	if err := km.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	mail := &outbox{}
	google := &fakeProvider{name: store.ProviderGoogle, ext: auth.External{
		Provider:      store.ProviderGoogle,
		Subject:       "g-1",
		Email:         "ada@example.com",
		EmailVerified: true,
		Name:          "Ada",
	}}
	ds := &card.Dataset{Cards: []card.Card{
		{
			ID:        "troll-brobnar",
			Title:     "Troll",
			Folded:    "troll",
			Printings: []card.Printing{{Image: "cota/100.webp"}},
		},
	}}

	svc := &auth.Service{
		Store: st, Signer: km, Avatars: avatar.NewStatic(ds), Mailer: mail, Now: clock,
		Config: auth.Config{Issuer: base, Audience: client.DefaultAudience},
	}

	o := Options{
		Service:      svc,
		Keys:         km,
		Ring:         ring,
		Providers:    []oauth.Provider{google},
		EmailOn:      true,
		BaseURL:      base,
		AdminHost:    "admin.keyforge.cards",
		CookieDomain: "keyforge.cards",
		Returns: Returns{
			Hosts: []string{
				"keyforge.cards",
				"chains.keyforge.cards",
				"login.keyforge.cards",
				"amasser.keyforge.cards",
			},
			Default: "https://keyforge.cards/",
		},
		Now: clock,
	}
	edit(&o)

	s := New(o)
	s.pow.MaxNumber = 500

	return &harness{
		srv:    s,
		h:      s.Handler(),
		store:  st,
		keys:   km,
		mail:   mail,
		google: google,
		now:    &now,
	}
}

// browser keeps cookies like a browser, by name.
type browser struct {
	t       *testing.T
	h       *harness
	cookies map[string]string
}

func (h *harness) browser(t *testing.T) *browser {
	t.Helper()

	return &browser{t: t, h: h, cookies: map[string]string{}}
}

func (b *browser) do(
	method, target string,
	form url.Values,
	headers map[string]string,
) *httptest.ResponseRecorder {
	b.t.Helper()

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}

	r := httptest.NewRequest(method, target, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	if method != http.MethodGet && headers == nil {
		// A form on the login host: the browser marks it same-origin.
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}

	for k, v := range headers {
		r.Header.Set(k, v)
	}

	for k, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	w := httptest.NewRecorder()
	b.h.h.ServeHTTP(w, r)

	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}

	return w
}

func (b *browser) get(target string) *httptest.ResponseRecorder {
	return b.do(http.MethodGet, target, nil, nil)
}

func (b *browser) post(target string, form url.Values) *httptest.ResponseRecorder {
	return b.do(http.MethodPost, target, form, nil)
}

// signIn runs a Google sign-in and returns the redirect target.
func (b *browser) signIn(ret string) string {
	b.t.Helper()

	w := b.post(base+"/start/google", url.Values{"return": {ret}})
	if w.Code != http.StatusSeeOther {
		b.t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}

	state := mustQuery(b.t, w.Header().Get("Location"), "state")
	w = b.get(base + "/callback/google?code=good&state=" + url.QueryEscape(state))

	if w.Code != http.StatusSeeOther {
		b.t.Fatalf("callback: %d %s", w.Code, w.Body.String())
	}

	return w.Header().Get("Location")
}

func mustQuery(t *testing.T, raw, key string) string {
	t.Helper()

	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}

	return u.Query().Get(key)
}

func TestSignInFlow(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	if loc := b.signIn(
		"https://chains.keyforge.cards/d/2026-12-01",
	); loc != "https://chains.keyforge.cards/d/2026-12-01" {
		t.Fatalf("return to %q", loc)
	}

	if b.cookies[client.CookieName] == "" || b.cookies[refreshCookie] == "" {
		t.Fatalf("cookies %v", b.cookies)
	}

	if _, ok := b.cookies[flowCookie]; ok {
		t.Fatal("the flow cookie must be gone after the callback")
	}

	// A site verifies the cookie offline.
	site := client.New(client.Config{Keys: h.keys, Now: func() time.Time { return *h.now }})
	r := httptest.NewRequest(http.MethodGet, "https://chains.keyforge.cards/", nil)
	r.AddCookie(&http.Cookie{Name: client.CookieName, Value: b.cookies[client.CookieName]})

	u, state := site.Authenticate(r)
	if state != client.SignedIn || u.Name != "Ada" || u.AvatarCardID() != "troll-brobnar" {
		t.Fatalf("site sees %+v %v", u, state)
	}

	// The account page of login sends the reader to the combined page.
	if w := b.get(base + "/account?n=linked"); w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "https://keyforge.cards/account?n=linked" {
		t.Fatalf("account: %d %s", w.Code, w.Header().Get("Location"))
	}

	if w := b.do(http.MethodGet, base+"/api/me", nil, siteFetch); w.Code != http.StatusOK ||
		!bytes.Contains(w.Body.Bytes(), []byte("Ada")) {
		t.Fatalf("api me: %d", w.Code)
	}
}

func TestForgedState(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	w := b.post(base+"/start/google", url.Values{"return": {"https://keyforge.cards/"}})
	if w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}

	cases := map[string]string{
		"forged state":    "forged",
		"empty state":     "",
		"other flow":      seal.Token(),
		"state of nobody": "AAAA",
	}

	for name, state := range cases {
		t.Run(name, func(t *testing.T) {
			saved := b.cookies[flowCookie]
			w := b.get(base + "/callback/google?code=good&state=" + url.QueryEscape(state))

			if w.Code != http.StatusBadRequest || b.cookies[client.CookieName] != "" {
				t.Fatalf("code %d, session %q", w.Code, b.cookies[client.CookieName])
			}

			b.cookies[flowCookie] = saved
		})
	}

	// No flow cookie at all (a login CSRF from another site).
	other := h.browser(t)
	if w := other.get(
		base + "/callback/google?code=good&state=x",
	); w.Code != http.StatusBadRequest {
		t.Fatalf("no flow cookie: %d", w.Code)
	}

	// A changed flow cookie does not open.
	b.cookies[flowCookie] = "x" + b.cookies[flowCookie]
	if w := b.get(base + "/callback/google?code=good&state=x"); w.Code != http.StatusBadRequest {
		t.Fatalf("changed cookie: %d", w.Code)
	}
}

func TestExpiredFlow(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	w := b.post(base+"/start/google", url.Values{})
	state := mustQuery(t, w.Header().Get("Location"), "state")

	*h.now = t0.Add(flowTTL + time.Second)

	if w := b.get(
		base + "/callback/google?code=good&state=" + url.QueryEscape(state),
	); w.Code != http.StatusBadRequest {
		t.Fatalf("expired flow: %d", w.Code)
	}
}

func TestOpenRedirects(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	for _, evil := range []string{"https://evil.example/", "//evil.example", "https://keyforge.cards@evil.example/", "javascript:alert(1)"} {
		if loc := b.signIn(evil); loc != "https://keyforge.cards/" {
			t.Fatalf("sign-in return %q went to %q", evil, loc)
		}

		if w := b.get(
			base + "/refresh?return=" + url.QueryEscape(evil),
		); w.Header().
			Get("Location") !=
			"https://keyforge.cards/" {
			t.Fatalf("refresh return %q went to %q", evil, w.Header().Get("Location"))
		}

		w := b.post(base+"/logout", url.Values{"return": {evil}})
		if w.Header().Get("Location") != "https://keyforge.cards/" {
			t.Fatalf("logout return %q went to %q", evil, w.Header().Get("Location"))
		}
	}
}

func TestRefreshCookies(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	first := b.cookies[refreshCookie]
	*h.now = t0.Add(20 * time.Minute)

	w := b.get(base + "/refresh?return=" + url.QueryEscape("https://chains.keyforge.cards/"))
	if w.Header().Get("Location") != "https://chains.keyforge.cards/" ||
		b.cookies[refreshCookie] == first {
		t.Fatalf(
			"refresh: %s, rotated %v",
			w.Header().Get("Location"),
			b.cookies[refreshCookie] != first,
		)
	}

	// An attacker replays the stolen first token later: the session dies.
	thief := h.browser(t)
	thief.cookies[refreshCookie] = first
	*h.now = t0.Add(time.Hour)

	thief.get(base + "/refresh?return=https%3A%2F%2Fkeyforge.cards%2F")

	if thief.cookies[client.CookieName] != "" {
		t.Fatal("the thief got an access token")
	}

	// The real browser is signed out too, because the session is revoked.
	b.get(base + "/refresh?return=https%3A%2F%2Fkeyforge.cards%2F")

	if b.cookies[client.CookieName] != "" || b.cookies[refreshCookie] != "" {
		t.Fatalf("cookies after reuse %v", b.cookies)
	}
}

// TestRefreshLostAnswer checks a browser that lost the cookies of a
// refresh: the old token again inside the grace time gets new cookies, and
// the browser gets the mark that stops a redirect loop.
func TestRefreshLostAnswer(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	first := b.cookies[refreshCookie]
	*h.now = t0.Add(20 * time.Minute)

	b.get(base + "/refresh?return=https%3A%2F%2Fkeyforge.cards%2F")

	b.cookies[refreshCookie] = first
	delete(b.cookies, client.CookieName)
	*h.now = t0.Add(20*time.Minute + 5*time.Second)

	b.get(base + "/refresh?return=https%3A%2F%2Fkeyforge.cards%2F")

	if b.cookies[client.CookieName] == "" || b.cookies[refreshCookie] == first ||
		b.cookies[client.RefreshedCookie] != "1" {
		t.Fatalf("cookies after a lost answer %v", b.cookies)
	}
}

func TestRefreshFetchCORS(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	w := b.do(
		http.MethodPost,
		base+"/refresh",
		nil,
		map[string]string{"Origin": "https://chains.keyforge.cards"},
	)
	if w.Code != http.StatusNoContent ||
		w.Header().Get("Access-Control-Allow-Origin") != "https://chains.keyforge.cards" ||
		w.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("fetch refresh: %d %v", w.Code, w.Header())
	}

	w = b.do(
		http.MethodPost,
		base+"/refresh",
		nil,
		map[string]string{"Origin": "https://evil.example"},
	)
	if w.Code != http.StatusForbidden || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("evil origin: %d %v", w.Code, w.Header())
	}

	w = b.do(
		http.MethodOptions,
		base+"/api/me",
		nil,
		map[string]string{"Origin": "https://evil.example"},
	)
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("preflight allowed an evil origin")
	}
}

func TestCrossOriginPostsRefused(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	evil := map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}

	for _, target := range []string{"/account/delete", "/account/name", "/logout-all", "/email", "/start/google"} {
		w := b.do(
			http.MethodPost,
			base+target,
			url.Values{"confirm": {"delete"}, "name": {"pwned"}},
			evil,
		)
		if w.Code != http.StatusForbidden {
			t.Fatalf("cross-origin POST %s: %d", target, w.Code)
		}
	}

	w := b.do(http.MethodDelete, base+"/api/me", nil, evil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin DELETE /api/me: %d", w.Code)
	}

	// The account is intact.
	if w := b.do(http.MethodGet, base+"/api/me", nil, siteFetch); !bytes.Contains(
		w.Body.Bytes(), []byte("Ada"),
	) {
		t.Fatal("the account changed")
	}
}

func TestExpiredTokenOnAccount(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	*h.now = t0.Add(20 * time.Minute)

	w := b.get(base + "/account")
	if w.Code != http.StatusSeeOther ||
		!strings.HasPrefix(w.Header().Get("Location"), base+"/refresh?return=") {
		t.Fatalf("expired: %d %s", w.Code, w.Header().Get("Location"))
	}

	w = b.do(
		http.MethodGet,
		base+"/api/me",
		nil,
		map[string]string{"Origin": "https://chains.keyforge.cards"},
	)
	if w.Code != http.StatusUnauthorized || !bytes.Contains(w.Body.Bytes(), []byte("expired")) {
		t.Fatalf("api expired: %d %s", w.Code, w.Body.String())
	}
}

func TestLogoutRevokesServerSide(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	stolen := b.cookies[client.CookieName]

	b.post(base+"/logout", url.Values{})

	// The token is still signed, but the session is revoked: the login
	// host refuses it.
	thief := h.browser(t)
	thief.cookies[client.CookieName] = stolen

	if w := thief.get(base + "/account"); w.Code != http.StatusSeeOther {
		t.Fatalf("revoked session reached the account: %d", w.Code)
	}
}

var tokenRe = regexp.MustCompile(`/email/verify\?t=([A-Za-z0-9_-]+)`)

func (b *browser) requestEmail(email string) {
	b.t.Helper()

	ch, err := b.h.srv.pow.New()
	if err != nil {
		b.t.Fatal(err)
	}

	sol, _ := pow.Solve(ch)

	w := b.post(
		base+"/email",
		url.Values{"email": {email}, "pow": {sol}, "return": {"https://chains.keyforge.cards/"}},
	)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("Check your email")) {
		b.t.Fatalf("email request: %d %s", w.Code, w.Body.String())
	}
}

func TestEmailFlow(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.requestEmail("ada@example.com")

	token := tokenRe.FindStringSubmatch(h.mail.last().Text)[1]

	// GET does not use the token.
	if w := b.get(base + "/email/verify?t=" + token); w.Code != http.StatusOK {
		t.Fatal(w.Code)
	}

	w := b.post(base+"/email/verify", url.Values{"t": {token}})
	if w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "https://chains.keyforge.cards/" {
		t.Fatalf("verify: %d %s", w.Code, w.Header().Get("Location"))
	}

	// A replayed email token fails.
	other := h.browser(t)
	if w := other.post(
		base+"/email/verify",
		url.Values{"t": {token}},
	); w.Code != http.StatusBadRequest {
		t.Fatalf("replay: %d", w.Code)
	}
}

func TestEmailOtherBrowserNeedsConfirm(t *testing.T) {
	h := newHarness(t)
	asker := h.browser(t)
	asker.requestEmail("ada@example.com")

	token := tokenRe.FindStringSubmatch(h.mail.last().Text)[1]

	victim := h.browser(t)

	w := victim.post(base+"/email/verify", url.Values{"t": {token}})
	if w.Code != http.StatusOK || victim.cookies[client.CookieName] != "" ||
		!bytes.Contains(w.Body.Bytes(), []byte("a***@example.com")) {
		t.Fatalf("unbound link signed in at once: %d", w.Code)
	}

	ticket := regexp.MustCompile(`name="ticket" value="([^"]+)"`).FindStringSubmatch(w.Body.String())[1]

	if w := victim.post(
		base+"/email/confirm",
		url.Values{"ticket": {ticket}},
	); w.Code != http.StatusSeeOther {
		t.Fatalf("confirm: %d", w.Code)
	}

	if w := victim.post(
		base+"/email/confirm",
		url.Values{"ticket": {ticket}},
	); w.Code != http.StatusBadRequest {
		t.Fatalf("a ticket worked twice: %d", w.Code)
	}
}

func TestEmailNeedsProofOfWork(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	w := b.post(base+"/email", url.Values{"email": {"ada@example.com"}, "pow": {"bogus"}})
	if w.Code != http.StatusBadRequest || len(h.mail.sent) != 0 {
		t.Fatalf("no pow: %d, sent %d", w.Code, len(h.mail.sent))
	}

	// The answer does not depend on the address.
	b.requestEmail("nobody@example.com")
	b.requestEmail("ada@example.com")
}

func TestUnverifiedEmailMergeAttempt(t *testing.T) {
	h := newHarness(t)
	ada := h.browser(t)
	ada.signIn("https://keyforge.cards/")

	// An attacker's provider account claims Ada's email, unverified.
	h.google.ext = auth.External{
		Provider:      store.ProviderGoogle,
		Subject:       "attacker",
		Email:         "ada@example.com",
		EmailVerified: false,
	}
	attacker := h.browser(t)
	attacker.signIn("https://keyforge.cards/")

	c1, _ := h.srv.verifier.Verify(context.Background(), ada.cookies[client.CookieName])
	c2, _ := h.srv.verifier.Verify(context.Background(), attacker.cookies[client.CookieName])

	if c1.Subject == c2.Subject {
		t.Fatal("an unverified email joined the account")
	}
}

func TestLinkNeedsSession(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	w := b.post(base+"/start/google", url.Values{"intent": {"link"}})
	if w.Code != http.StatusSeeOther ||
		!strings.HasPrefix(w.Header().Get("Location"), base+"/?return=") {
		t.Fatalf("link without session: %d %s", w.Code, w.Header().Get("Location"))
	}
}

func adminRequest(
	b *browser,
	path string,
	method string,
	form url.Values,
) *httptest.ResponseRecorder {
	headers := map[string]string{"Sec-Fetch-Mode": "navigate"}
	if method != http.MethodGet {
		headers["Origin"] = "https://admin.keyforge.cards"
	}

	return b.do(method, "https://admin.keyforge.cards"+path, form, headers)
}

func TestAdminHub(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	c, _ := h.srv.verifier.Verify(context.Background(), b.cookies[client.CookieName])

	// Not an admin yet.
	if w := adminRequest(b, "/", http.MethodGet, nil); w.Code != http.StatusForbidden {
		t.Fatalf("non-admin: %d", w.Code)
	}

	h.srv.svc.Config.Admins = []string{c.Subject}
	b.signIn("https://keyforge.cards/")

	h.srv.status.last, h.srv.status.checked = nil, *h.now
	h.srv.status.sites = nil

	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)

			return
		}

		_, _ = io.WriteString(
			w,
			`<head><meta property="og:image" content="https://decks.keyforge.cards/d/x/pile.webp?v=p1&amp;s=2">`+
				`<meta property="og:image:width" content="1200"><meta property="og:image:height" content="860"></head>`,
		)
	}))
	t.Cleanup(home.Close)

	cards, _ := kfui.AppByID(kfui.Gallery)
	decks, _ := kfui.AppByID(kfui.Decks)
	h.srv.previews.sites = []previewSite{
		{App: decks, Home: home.URL},
		{App: cards, Home: home.URL + "/missing"},
	}

	w := adminRequest(b, "/", http.MethodGet, nil)
	if w.Code != http.StatusOK || w.Header().Get("X-Robots-Tag") == "" {
		t.Fatalf("admin: %d %s", w.Code, w.Body.String())
	}

	// The previews and the themes of keyforge-ui.
	for path, want := range map[string]string{
		"/previews": `src="https://decks.keyforge.cards/d/x/pile.webp?v=p1&amp;s=2" width="1200" height="860"`,
		"/themes":   `class="panel theme-card"`,
	} {
		if w := adminRequest(b, path, http.MethodGet, nil); w.Code != http.StatusOK ||
			!bytes.Contains(w.Body.Bytes(), []byte(want)) {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}

	// A site that does not answer shows the static preview of keyforge-ui.
	if w := adminRequest(b, "/previews", http.MethodGet, nil); !bytes.Contains(
		w.Body.Bytes(), []byte("Static preview: the home page did not answer"),
	) {
		t.Error("no static preview for a site that does not answer")
	}

	// Lookup and export write the audit log.
	adminRequest(b, "/users?q=ada@example.com", http.MethodGet, nil)

	if w := adminRequest(
		b,
		"/users/"+c.Subject+"/export",
		http.MethodPost,
		url.Values{},
	); w.Code != http.StatusOK {
		t.Fatalf("export: %d", w.Code)
	}

	audit, _ := h.store.RecentAudit(context.Background(), 10)
	if len(audit) < 2 || audit[0].Action != "admin.user_export" ||
		audit[1].Action != "admin.user_lookup" {
		t.Fatalf("audit %+v", audit)
	}

	// A cross-origin POST to the hub fails.
	w = b.do(
		http.MethodPost,
		"https://admin.keyforge.cards/users/"+c.Subject+"/delete",
		url.Values{
			"confirm": {c.Subject},
		},
		map[string]string{"Origin": "https://chains.keyforge.cards"},
	)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin admin delete: %d", w.Code)
	}

	// After 15 minutes the hub asks for a new sign-in (step-up).
	*h.now = t0.Add(16 * time.Minute)

	b.get(base + "/refresh?return=https%3A%2F%2Fkeyforge.cards%2F")

	w = adminRequest(b, "/", http.MethodGet, nil)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "reauth=1") {
		t.Fatalf("step-up: %d %s", w.Code, w.Header().Get("Location"))
	}
}

func TestPagesAndHeaders(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	w := b.get(base + "/")
	body := w.Body.String()

	if !strings.Contains(body, "Continue with Google") || strings.Contains(body, "Discord") {
		t.Fatal("the page must show only the configured providers")
	}

	if !strings.Contains(body, "13 and over") {
		t.Fatal("the age text is missing")
	}

	// The privacy policy and the terms are on keyforge.cards. This host has
	// no privacy page.
	for _, link := range []string{
		`href="https://keyforge.cards/privacy"`,
		`href="https://keyforge.cards/terms"`,
	} {
		if !strings.Contains(body, link) {
			t.Fatalf("the page has no %s", link)
		}
	}

	if w := b.get(base + "/privacy"); w.Code != http.StatusNotFound {
		t.Fatalf("/privacy: %d, want 404", w.Code)
	}

	for _, banned := range []string{"accounts.google.com/gsi", "cdn.", "googleapis.com/css"} {
		if strings.Contains(body, banned) {
			t.Fatalf("third-party resource %q", banned)
		}
	}

	hd := w.Header()
	if !strings.Contains(hd.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		hd.Get(
			"X-Frame-Options",
		) != "DENY" || !strings.Contains(hd.Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("headers %v", hd)
	}

	w = b.get(base + client.JWKSPath)

	var doc client.JWKSDocument
	if err := json.Unmarshal(
		w.Body.Bytes(),
		&doc,
	); err != nil || len(doc.Keys) != 1 ||
		doc.Keys[0].Crv != "Ed25519" {
		t.Fatalf("jwks %s", w.Body.String())
	}

	if w := b.get(base + "/robots.txt"); !bytes.Contains(w.Body.Bytes(), []byte("Disallow: /")) {
		t.Fatal("robots")
	}

	// Every asset that the page links is served with its type.
	assets := regexp.MustCompile(`(?:href|src)="(/static/[^"]+)"`).FindAllStringSubmatch(body, -1)
	if len(assets) < 3 {
		t.Fatalf("assets %v", assets)
	}

	for _, m := range assets {
		w := b.get(base + strings.ReplaceAll(m[1], "&amp;", "&"))
		if w.Code != http.StatusOK ||
			strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
			t.Fatalf("%s: %d %s", m[1], w.Code, w.Header().Get("Content-Type"))
		}
	}
}

func TestDeleteAccount(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	// After 15 minutes the delete needs a new sign-in.
	*h.now = t0.Add(16 * time.Minute)
	b.get(base + "/refresh?return=https%3A%2F%2Fkeyforge.cards%2F")

	if w := b.post(
		base+"/account/delete",
		url.Values{"confirm": {"delete"}},
	); w.Header().
		Get("Location") !=
		"/account?e=fresh" {
		t.Fatalf("stale delete: %d %s", w.Code, w.Header().Get("Location"))
	}

	b.signIn("https://keyforge.cards/")

	if w := b.post(
		base+"/account/delete",
		url.Values{"confirm": {"delete"}},
	); w.Code != http.StatusOK {
		t.Fatalf("delete: %d", w.Code)
	}

	if n, _ := h.store.UserCount(context.Background()); n != 0 {
		t.Fatalf("users left: %d", n)
	}

	if b.cookies[client.CookieName] != "" {
		t.Fatal("cookies left")
	}
}

// The account page saves the name as the person types: a JSON request gets
// 204 and a new access token, and a form post still gets the page.
// The account page sets the user name. The token and /api/me carry it, and
// a bad name comes back to the form with the text that the person typed.
func TestAccountUsername(t *testing.T) {
	h := newHarness(t)
	// Without a cookie domain, login shows its own account page.
	h.srv.o.CookieDomain = ""
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	w := b.post(base+"/account/username", url.Values{"username": {"Ada_L"}})
	if w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "/account?n=username#username" {
		t.Fatalf("save: %d %s", w.Code, w.Header().Get("Location"))
	}

	c, err := h.srv.verifier.Verify(context.Background(), b.cookies[client.CookieName])
	if err != nil || c.Username != "Ada_L" || c.Name != "Ada_L" {
		t.Errorf("the token has the user name %q and the name %q, %v", c.Username, c.Name, err)
	}

	page := b.get(base + "/account").Body.String()
	if !strings.Contains(page, `value="Ada_L"`) {
		t.Error("the account page does not show the user name")
	}

	w = b.post(base+"/account/username", url.Values{"username": {"admin"}})
	if loc := w.Header().Get("Location"); loc != "/account?e=ureserved&u=admin#username" {
		t.Errorf("a reserved name: %d %s", w.Code, loc)
	}

	if page := b.get(
		base + "/account?e=ubad&u=a%20b",
	).Body.String(); !strings.Contains(
		page,
		`value="a b"`,
	) ||
		!strings.Contains(page, "3 to 20 letters") {
		t.Error("a bad name does not come back to the form")
	}

	if _, _, err := h.store.CreateUser(
		context.Background(),
		store.User{ID: store.NewID(), Name: "Bob", Username: "Bob_K"},
		store.Identity{
			ID:       store.NewID(),
			Provider: store.ProviderEmail,
			Subject:  "bob@example.com",
		},
	); err != nil {
		t.Fatal(err)
	}

	if w := b.post(base+"/account/username", url.Values{"username": {"bob_k"}}); w.Header().
		Get("Location") != "/account?e=utaken&u=bob_k#username" {
		t.Errorf("a taken name: %s", w.Header().Get("Location"))
	}
}

func TestChooserOnlyForLink(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	w := b.post(base+"/start/google", url.Values{"return": {"https://keyforge.cards/"}})
	if strings.Contains(w.Header().Get("Location"), "choose=1") {
		t.Fatalf("sign-in asked for the chooser: %s", w.Header().Get("Location"))
	}

	b.signIn("https://keyforge.cards/")

	w = b.post(base+"/start/google", url.Values{"intent": {"link"}})
	if !strings.Contains(w.Header().Get("Location"), "choose=1") {
		t.Fatalf("link did not ask for the chooser: %d %s", w.Code, w.Header().Get("Location"))
	}
}

func TestExtensionConnect(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	amasser := map[string]string{"Origin": "https://amasser.keyforge.cards"}

	w := b.do(http.MethodPost, base+"/api/extension/token", nil, amasser)
	if w.Code != http.StatusOK ||
		w.Header().Get("Access-Control-Allow-Origin") != "https://amasser.keyforge.cards" {
		t.Fatalf("token: %d %v %s", w.Code, w.Header(), w.Body)
	}

	var got struct{ Token string }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Token == "" {
		t.Fatalf("token body %s: %v", w.Body, err)
	}

	// The extension has no cookies and an extension origin.
	ext := h.browser(t)
	bearer := map[string]string{
		"Authorization": "Bearer " + got.Token,
		"Origin":        "chrome-extension://abc",
	}

	w = ext.do(http.MethodPost, base+"/api/extension/access", nil, bearer)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"expiresIn":900`)) {
		t.Fatalf("access: %d %s", w.Code, w.Body)
	}

	w = ext.do(http.MethodPost, base+"/api/extension/revoke", nil, bearer)
	if w.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}

	w = ext.do(http.MethodPost, base+"/api/extension/access", nil, bearer)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("access after revoke: %d %s", w.Code, w.Body)
	}

	// No token without a session.
	w = h.browser(t).do(http.MethodPost, base+"/api/extension/token", nil, amasser)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("token without a session: %d", w.Code)
	}
}
