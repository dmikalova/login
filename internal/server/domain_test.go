package server

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/pow"
	"github.com/dmikalova/login/internal/web"
)

const mklvBase = "https://login.mklv.tech"

// newDomainHarness is a harness with the second domain on.
func newDomainHarness(t *testing.T) *harness {
	t.Helper()

	return newHarnessWith(t, secondDomain)
}

// secondDomain turns on mklv.tech with its admin hub.
func secondDomain(o *Options) {
	o.Domains = []Domain{{
		Name: client.MklvTech,
		Service: o.Service.ForDomain(auth.Config{
			Issuer:   mklvBase,
			Audience: client.MklvTech.Audience(),
			Product:  auth.Product{Name: "mklv.tech", Signature: "mklv.tech"},
			HashTag:  "mklv.tech",
			Scopes:   client.ScopesOf(client.MklvTech),
		}, o.Service.Mailer),
		Providers:    o.Providers,
		EmailOn:      true,
		BaseURL:      mklvBase,
		AdminHost:    "admin.mklv.tech",
		CookieDomain: "mklv.tech",
		Returns: Returns{
			Hosts:   []string{"mklv.tech", "tasks.mklv.tech", "login.mklv.tech", "admin.mklv.tech"},
			Default: "https://mklv.tech/",
		},
		Brand: web.MklvTech,
	}}
}

// side is one domain of the isolation tests.
type side struct {
	domain client.Domain
	base   string
	site   string
}

var (
	kfSide   = side{client.KeyforgeCards, base, "https://chains.keyforge.cards"}
	mklvSide = side{client.MklvTech, mklvBase, "https://tasks.mklv.tech"}
)

// eachDirection runs a test from each domain to the other one.
func eachDirection(t *testing.T, test func(t *testing.T, h *harness, from, to side)) {
	t.Helper()

	t.Run("keyforge.cards to mklv.tech", func(t *testing.T) {
		test(t, newDomainHarness(t), kfSide, mklvSide)
	})
	t.Run("mklv.tech to keyforge.cards", func(t *testing.T) {
		test(t, newDomainHarness(t), mklvSide, kfSide)
	})
}

// startAt begins a Google sign-in on a side and returns the state.
func (b *browser) startAt(d side, ret string) string {
	b.t.Helper()

	w := b.post(d.base+"/start/google", url.Values{"return": {ret}})
	if w.Code != http.StatusSeeOther {
		b.t.Fatalf("start: %d", w.Code)
	}

	return mustQuery(b.t, w.Header().Get("Location"), "state")
}

// signInAt signs in on a side and returns the answer of the callback.
func (b *browser) signInAt(d side, ret string) *httptest.ResponseRecorder {
	b.t.Helper()

	state := b.startAt(d, ret)

	w := b.get(d.base + "/callback/google?code=good&state=" + url.QueryEscape(state))
	if w.Code != http.StatusSeeOther {
		b.t.Fatalf("callback: %d %s", w.Code, w.Body)
	}

	return w
}

// fetchAs is the headers of a fetch from the site of a side.
func fetchAs(d side) map[string]string {
	return map[string]string{"Origin": d.site, "Sec-Fetch-Site": "same-site"}
}

// renamed returns cookies of one domain under the names of another one, as
// a thief of the cookies would send them.
func renamed(cookies map[string]string, from, to client.Domain) map[string]string {
	out := map[string]string{}
	for name, v := range cookies {
		out[strings.Replace(name, from.CookiePrefix(), to.CookiePrefix(), 1)] = v
	}

	return out
}

func siteClient(h *harness, d client.Domain) *client.Client {
	return client.New(
		client.Config{Domain: d, Keys: h.keys, Now: func() time.Time { return *h.now }},
	)
}

// setCookies describes the cookies of an answer, without their values.
func setCookies(w *httptest.ResponseRecorder) []string {
	var out []string

	for _, c := range w.Result().Cookies() {
		c.Value = "v"
		c.Expires = time.Time{}
		out = append(out, c.String())
	}

	slices.Sort(out)

	return out
}

// TestSignInCookies pins the cookies of each domain. The keyforge.cards list
// must never change: a change signs every person out.
func TestSignInCookies(t *testing.T) {
	kf := []string{
		"kf_oauth=v; Path=/callback/; Max-Age=0; HttpOnly; Secure; SameSite=Lax",
		"kf_refresh=v; Path=/refresh; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax",
		"kf_session=v; Path=/; Domain=keyforge.cards; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax",
		"kf_signed_in=v; Path=/; Domain=keyforge.cards; Max-Age=31536000; Secure; SameSite=Lax",
	}

	mklv := make([]string, 0, len(kf))
	for _, c := range kf {
		mklv = append(mklv, strings.NewReplacer(
			"kf_", "mklv_", "Domain=keyforge.cards", "Domain=mklv.tech").Replace(c))
	}

	for name, test := range map[string]struct {
		h    *harness
		d    side
		want []string
	}{
		"keyforge.cards alone":             {newHarness(t), kfSide, kf},
		"keyforge.cards with a second one": {newDomainHarness(t), kfSide, kf},
		"mklv.tech":                        {newDomainHarness(t), mklvSide, mklv},
	} {
		t.Run(name, func(t *testing.T) {
			w := test.h.browser(t).signInAt(test.d, test.d.site+"/x")

			if loc := w.Header().Get("Location"); loc != test.d.site+"/x" {
				t.Errorf("return to %q", loc)
			}

			if got := setCookies(w); !slices.Equal(got, test.want) {
				t.Errorf("cookies\n%s\nwant\n%s",
					strings.Join(got, "\n"), strings.Join(test.want, "\n"))
			}
		})
	}
}

// TestOldSessionSurvives checks that a session from before the second domain
// stays valid: the same store, the same keys, the same cookies.
func TestOldSessionSurvives(t *testing.T) {
	old := newHarness(t)
	b := old.browser(t)
	b.signIn("https://keyforge.cards/")

	h := newHarnessWith(t, func(o *Options) {
		o.Service.Store, o.Service.Signer, o.Keys = old.store, old.keys, old.keys
		o.Domains = []Domain{{
			Name:    client.MklvTech,
			Service: o.Service.ForDomain(auth.Config{HashTag: "mklv.tech"}, nil),
			BaseURL: mklvBase, Brand: web.MklvTech,
		}}
	})
	b.h = h

	if w := b.do(http.MethodGet, base+"/api/me", nil, fetchAs(kfSide)); w.Code != http.StatusOK {
		t.Errorf("api me: %d", w.Code)
	}

	if w := b.do(
		http.MethodPost,
		base+"/refresh",
		nil,
		fetchAs(kfSide),
	); w.Code != http.StatusNoContent {
		t.Errorf("refresh: %d", w.Code)
	}
}

// TestOneAccountTwoSessions checks the one pool of accounts: the same person
// is the same user on both domains, with one session on each.
func TestOneAccountTwoSessions(t *testing.T) {
	eachDirection(t, func(t *testing.T, h *harness, from, to side) {
		b := h.browser(t)
		b.signInAt(from, from.site+"/")

		// The browser is not signed in on the other domain.
		if w := b.get(to.base + "/"); w.Code != http.StatusOK ||
			!bytes.Contains(w.Body.Bytes(), []byte("Continue with Google")) {
			t.Fatalf("the other domain shows %d", w.Code)
		}

		if w := b.do(
			http.MethodGet,
			to.base+"/api/me",
			nil,
			fetchAs(to),
		); w.Code != http.StatusUnauthorized {
			t.Fatalf("the other domain is signed in: %d", w.Code)
		}

		b.signInAt(to, to.site+"/")

		if n, _ := h.store.UserCount(context.Background()); n != 1 {
			t.Fatalf("%d users, want 1", n)
		}

		// A sign-out on one domain keeps the session on the other.
		b.post(to.base+"/logout", url.Values{})

		if w := b.do(
			http.MethodGet,
			from.base+"/api/me",
			nil,
			fetchAs(from),
		); w.Code != http.StatusOK {
			t.Errorf("the first session ended: %d", w.Code)
		}

		// Sign out everywhere ends both.
		b.signInAt(to, to.site+"/")
		b.post(to.base+"/logout-all", url.Values{})

		if w := b.do(
			http.MethodGet,
			from.base+"/api/me",
			nil,
			fetchAs(from),
		); w.Code != http.StatusUnauthorized {
			t.Errorf("sign out everywhere kept the other domain: %d", w.Code)
		}
	})
}

// TestTokensStayOnTheirDomain sends the access and refresh tokens of one
// domain to the other one, under the names that it reads.
func TestTokensStayOnTheirDomain(t *testing.T) {
	eachDirection(t, func(t *testing.T, h *harness, from, to side) {
		b := h.browser(t)
		b.signInAt(from, from.site+"/")

		access := b.cookies[from.domain.SessionCookie()]
		if access == "" {
			t.Fatal("no session cookie")
		}

		for name, header := range map[string]string{
			"cookie": "", "bearer": "Bearer " + access,
		} {
			r := httptest.NewRequest(http.MethodGet, to.site+"/", nil)
			if header != "" {
				r.Header.Set("Authorization", header)
			} else {
				r.AddCookie(&http.Cookie{Name: to.domain.SessionCookie(), Value: access})
			}

			if u, s := siteClient(h, to.domain).Authenticate(r); u != nil ||
				s != client.Anonymous {
				t.Errorf("%s: a site of the other domain reads %+v %v", name, u, s)
			}
		}

		thief := h.browser(t)
		steal := func() { thief.cookies = renamed(b.cookies, from.domain, to.domain) }

		steal()

		if w := thief.do(
			http.MethodGet,
			to.base+"/api/me",
			nil,
			fetchAs(to),
		); w.Code != http.StatusUnauthorized {
			t.Errorf("api me: %d", w.Code)
		}

		steal()

		if w := thief.do(
			http.MethodPost,
			to.base+"/refresh",
			nil,
			fetchAs(to),
		); w.Code != http.StatusUnauthorized {
			t.Errorf("refresh fetch: %d", w.Code)
		}

		steal()
		thief.get(to.base + "/refresh?return=" + url.QueryEscape(to.site+"/"))

		if thief.cookies[to.domain.SessionCookie()] != "" {
			t.Error("the refresh redirect gave a session")
		}

		// A sign-out with the stolen token does not end the session, and the
		// tries did not use the refresh token.
		steal()
		thief.post(to.base+"/logout", url.Values{})

		if w := b.do(
			http.MethodPost,
			from.base+"/refresh",
			nil,
			fetchAs(from),
		); w.Code != http.StatusNoContent {
			t.Errorf("the real session ended: %d", w.Code)
		}
	})
}

// TestAdminHubRefusesOtherDomain checks that an admin who is signed in on
// mklv.tech only has no access to the hub.
func TestAdminHubRefusesOtherDomain(t *testing.T) {
	h := newDomainHarness(t)
	b := h.browser(t)
	b.signInAt(mklvSide, "https://mklv.tech/")

	users, _ := h.store.UsersWithVerifiedEmail(context.Background(), "ada@example.com")
	h.srv.svc.Config.Admins = users
	h.srv.others[0].svc.Config.Admins = users

	b.signInAt(mklvSide, "https://mklv.tech/")
	b.cookies = renamed(b.cookies, client.MklvTech, client.KeyforgeCards)

	w := b.do(http.MethodGet, "https://admin.keyforge.cards/", nil,
		map[string]string{"Sec-Fetch-Mode": "navigate"})
	if w.Code != http.StatusSeeOther ||
		!strings.HasPrefix(w.Header().Get("Location"), base+"/?return=") {
		t.Fatalf("the hub: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// TestReturnHostsPerDomain checks that each login host sends a browser only
// to the hosts of its own domain.
func TestReturnHostsPerDomain(t *testing.T) {
	h := newDomainHarness(t)

	const kfDefault, mklvDefault = "https://keyforge.cards/", "https://mklv.tech/"

	for _, test := range []struct {
		d         side
		ret, want string
	}{
		{mklvSide, "https://tasks.mklv.tech/t/1?a=b", "https://tasks.mklv.tech/t/1?a=b"},
		{mklvSide, "https://mklv.tech", "https://mklv.tech/"},
		{mklvSide, "https://login.mklv.tech/account", "https://login.mklv.tech/account"},
		{mklvSide, "https://chains.keyforge.cards/", mklvDefault},
		{mklvSide, "https://keyforge.cards/", mklvDefault},
		{mklvSide, "https://other.mklv.tech/", mklvDefault},
		{mklvSide, "https://tasks.mklv.tech.evil.example/", mklvDefault},
		{mklvSide, "https://tasks.mklv.tech@evil.example/", mklvDefault},
		{mklvSide, "http://tasks.mklv.tech/", mklvDefault},
		{mklvSide, "//tasks.mklv.tech/", mklvDefault},
		{kfSide, "https://chains.keyforge.cards/d", "https://chains.keyforge.cards/d"},
		{kfSide, "https://tasks.mklv.tech/", kfDefault},
		{kfSide, "https://mklv.tech/", kfDefault},
		{kfSide, "https://login.mklv.tech/account", kfDefault},
	} {
		b := h.browser(t)
		if got := b.signInAt(test.d, test.ret).Header().Get("Location"); got != test.want {
			t.Errorf(
				"%s: sign-in with %q goes to %q, want %q",
				test.d.domain,
				test.ret,
				got,
				test.want,
			)
		}

		w := h.browser(t).get(test.d.base + "/refresh?return=" + url.QueryEscape(test.ret))
		if got := w.Header().Get("Location"); got != test.want {
			t.Errorf(
				"%s: refresh with %q goes to %q, want %q",
				test.d.domain,
				test.ret,
				got,
				test.want,
			)
		}

		w = h.browser(t).post(test.d.base+"/logout", url.Values{"return": {test.ret}})
		if got := w.Header().Get("Location"); got != test.want {
			t.Errorf(
				"%s: logout with %q goes to %q, want %q",
				test.d.domain,
				test.ret,
				got,
				test.want,
			)
		}

		*h.now = h.now.Add(time.Minute)
	}
}

// TestOriginsPerDomain checks CORS and the cross-origin check: a site of one
// domain cannot call the login host of the other.
func TestOriginsPerDomain(t *testing.T) {
	eachDirection(t, func(t *testing.T, h *harness, from, to side) {
		b := h.browser(t)
		b.signInAt(to, to.site+"/")

		for _, origin := range []string{from.site, from.base} {
			hostile := map[string]string{"Origin": origin, "Sec-Fetch-Site": "cross-site"}

			if w := b.do(
				http.MethodGet,
				to.base+"/api/me",
				nil,
				hostile,
			); w.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("%s may read %s", origin, to.base)
			}

			for _, path := range []string{"/refresh", "/logout", "/start/google", "/account/delete"} {
				if w := b.do(
					http.MethodPost,
					to.base+path,
					url.Values{},
					hostile,
				); w.Code != http.StatusForbidden {
					t.Errorf("POST %s from %s: %d", path, origin, w.Code)
				}
			}
		}

		w := b.do(http.MethodGet, to.base+"/api/me", nil, fetchAs(to))
		if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != to.site {
			t.Errorf("its own site: %d %q", w.Code, w.Header().Get("Access-Control-Allow-Origin"))
		}
	})
}

// TestAdminHostNotAnMklvOrigin checks that only the login host of
// keyforge.cards trusts the admin host.
func TestAdminHostNotAnMklvOrigin(t *testing.T) {
	h := newDomainHarness(t)
	admin := map[string]string{"Origin": "https://admin.keyforge.cards"}

	if w := h.browser(t).do(
		http.MethodPost, mklvBase+"/logout", url.Values{}, admin,
	); w.Code != http.StatusForbidden {
		t.Errorf("mklv.tech: %d", w.Code)
	}

	if w := h.browser(t).do(
		http.MethodPost, base+"/logout", url.Values{}, admin,
	); w.Code != http.StatusSeeOther {
		t.Errorf("keyforge.cards: %d", w.Code)
	}
}

// TestFlowStaysOnItsHost finishes a provider sign-in on the other host.
func TestFlowStaysOnItsHost(t *testing.T) {
	eachDirection(t, func(t *testing.T, h *harness, from, to side) {
		b := h.browser(t)
		state := b.startAt(from, from.site+"/")
		b.cookies = renamed(b.cookies, from.domain, to.domain)

		w := b.get(to.base + "/callback/google?code=good&state=" + url.QueryEscape(state))
		if w.Code != http.StatusBadRequest || b.cookies[to.domain.SessionCookie()] != "" {
			t.Fatalf("the flow crossed the domains: %d", w.Code)
		}
	})
}

var (
	linkRe   = regexp.MustCompile(`(https://\S+)/email/verify\?t=(\S+)`)
	ticketRe = regexp.MustCompile(`name="ticket" value="([^"]+)"`)
)

// emailAt asks for a link on a side, and returns the origin and the token
// of the link.
func (b *browser) emailAt(d side) (string, string) {
	b.t.Helper()

	ch, err := b.h.srv.pow.New()
	if err != nil {
		b.t.Fatal(err)
	}

	sol, _ := pow.Solve(ch)

	w := b.post(d.base+"/email", url.Values{
		"email": {"ada@example.com"}, "pow": {sol}, "return": {d.site + "/"},
	})
	if w.Code != http.StatusOK {
		b.t.Fatalf("email: %d %s", w.Code, w.Body)
	}

	m := linkRe.FindStringSubmatch(b.h.mail.last().Text)
	if m == nil {
		b.t.Fatalf("no link in %s", b.h.mail.last().Text)
	}

	return m[1], m[2]
}

// TestEmailStaysOnItsHost uses an email token and a ticket on the other
// host, and then on their own.
func TestEmailStaysOnItsHost(t *testing.T) {
	eachDirection(t, func(t *testing.T, h *harness, from, to side) {
		b := h.browser(t)

		origin, token := b.emailAt(from)
		if origin != from.base {
			t.Fatalf("the link goes to %s", origin)
		}

		other := h.browser(t)
		for _, tok := range []string{token, token + string(from.domain)} {
			if w := other.post(
				to.base+"/email/verify", url.Values{"t": {tok}},
			); w.Code != http.StatusBadRequest {
				t.Errorf("the other host takes the token: %d", w.Code)
			}
		}

		w := other.post(from.base+"/email/verify", url.Values{"t": {token}})

		m := ticketRe.FindStringSubmatch(w.Body.String())
		if m == nil {
			t.Fatalf("no ticket: %d", w.Code)
		}

		if w := other.post(
			to.base+"/email/confirm", url.Values{"ticket": {m[1]}},
		); w.Code != http.StatusBadRequest {
			t.Errorf("the other host takes the ticket: %d", w.Code)
		}

		w = other.post(from.base+"/email/confirm", url.Values{"ticket": {m[1]}})
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != from.site+"/" {
			t.Errorf("its own host: %d %s", w.Code, w.Header().Get("Location"))
		}
	})
}

// TestEmailNamesItsDomain checks the text of each email.
func TestEmailNamesItsDomain(t *testing.T) {
	h := newDomainHarness(t)
	b := h.browser(t)

	b.emailAt(mklvSide)

	m := h.mail.last()
	if all := m.Subject + m.Text + m.HTML; !strings.Contains(all, "sign in to mklv.tech") ||
		strings.Contains(all, "keyforge") || strings.Contains(all, "KF Cards") {
		t.Errorf("the mklv.tech email: %+v", m)
	}

	b.emailAt(kfSide)

	m = h.mail.last()
	if m.Subject != "Your KF Cards sign-in link" ||
		!strings.Contains(m.Text, "sign in to KF Cards:") ||
		!strings.Contains(m.Text, "\nKF Cards (keyforge.cards)\n") ||
		strings.Contains(m.Text+m.HTML, "mklv") {
		t.Errorf("the keyforge.cards email: %+v", m)
	}
}

// TestHostHeader checks that the Host header only picks a login host: the
// URLs come from the config.
func TestHostHeader(t *testing.T) {
	h := newDomainHarness(t)

	for host, want := range map[string]string{
		"login.mklv.tech":              mklvBase,
		"LOGIN.mklv.tech:443":          mklvBase,
		"login.keyforge.cards":         base,
		"login-abc.a.run.app":          base,
		"evil.example":                 base,
		"login.mklv.tech.evil.example": base,
		"mklv.tech":                    base,
	} {
		r := httptest.NewRequest(http.MethodGet, "/account", nil)
		r.Host = host
		r.Header.Set("X-Forwarded-Host", "evil.example")

		w := httptest.NewRecorder()
		h.h.ServeHTTP(w, r)

		if got := w.Header().Get("Location"); got !=
			want+"/?return="+url.QueryEscape(want+"/account") {
			t.Errorf("host %s goes to %s", host, got)
		}
	}
}

// TestSecondDomainOff checks that the second host is not served without its
// config: it gets the same answer as any unknown host.
func TestSecondDomainOff(t *testing.T) {
	w := newHarness(t).browser(t).get(mklvBase + "/")
	if !bytes.Contains(w.Body.Bytes(), []byte("Login to KF Cards")) {
		t.Fatalf("%d", w.Code)
	}
}

// inlineRe matches the inline style sheets and scripts of a page. A comment
// of a shared style sheet can name another site.
var inlineRe = regexp.MustCompile(`(?s)<(style|script)[^>]*>.*?</(style|script)>`)

// TestMklvPages checks the text and the policy of the pages of the second
// domain, and that its account page is on its own login host.
func TestMklvPages(t *testing.T) {
	h := newDomainHarness(t)
	b := h.browser(t)

	w := b.get(mklvBase + "/?return=https%3A%2F%2Ftasks.mklv.tech%2F")
	page := inlineRe.ReplaceAllString(w.Body.String(), "")

	for _, want := range []string{
		"<h1>Login to mklv.tech</h1>", "Continue with Google",
		`href="https://mklv.tech/privacy"`, `href="https://mklv.tech/terms"`,
		`name="return" value="https://tasks.mklv.tech/"`, `data-hint="mklv_signed_in"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the sign-in page has no %s", want)
		}
	}

	for _, bad := range []string{"KF Cards", "keyforge.cards", "kf_", "kf-theme"} {
		if strings.Contains(page, bad) {
			t.Errorf("the sign-in page has %s", bad)
		}
	}

	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "https://tasks.mklv.tech") || strings.Contains(csp, "keyforge") {
		t.Errorf("policy %s", csp)
	}

	if csp := b.get(base + "/").Header().Get("Content-Security-Policy"); strings.Contains(
		csp, "mklv.tech",
	) {
		t.Errorf("keyforge.cards policy %s", csp)
	}

	b.signInAt(mklvSide, "https://tasks.mklv.tech/")

	w = b.get(mklvBase + "/account")
	page = inlineRe.ReplaceAllString(w.Body.String(), "")

	if w.Code != http.StatusOK || !strings.Contains(page, "Your account") ||
		strings.Contains(page, "KF Cards") || strings.Contains(page, "keyforge.cards") {
		t.Errorf("account page: %d", w.Code)
	}

	w = b.do(http.MethodGet, mklvBase+"/api/me", nil, fetchAs(mklvSide))
	if body, _ := io.ReadAll(
		w.Body,
	); !bytes.Contains(body, []byte(`"account":"https://login.mklv.tech/account"`)) ||
		bytes.Contains(body, []byte("https://login.keyforge.cards")) {
		t.Errorf("api me: %s", body)
	}
}

// TestFirstDomainOnlyRoutes checks the routes that only keyforge.cards has.
func TestFirstDomainOnlyRoutes(t *testing.T) {
	h := newDomainHarness(t)
	b := h.browser(t)
	b.signInAt(mklvSide, "https://mklv.tech/")

	for _, route := range [][2]string{
		{http.MethodPut, "/api/me/settings"},
		{http.MethodPost, "/api/view"},
		{http.MethodPost, "/api/extension/token"},
		{http.MethodPost, "/api/extension/access"},
	} {
		w := b.do(route[0], mklvBase+route[1], nil, fetchAs(mklvSide))
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", route[0], route[1], w.Code)
		}
	}
}

// TestReauthOnItsDomain checks that an expired token on the account page
// goes through the refresh of the same host and comes back.
func TestReauthOnItsDomain(t *testing.T) {
	h := newDomainHarness(t)
	b := h.browser(t)
	b.signInAt(mklvSide, "https://mklv.tech/")

	before := maps.Clone(b.cookies)
	*h.now = h.now.Add(20 * time.Minute)

	w := b.get(mklvBase + "/account")

	loc := w.Header().Get("Location")
	if loc != mklvBase+"/refresh?return="+url.QueryEscape(mklvBase+"/account") {
		t.Fatalf("expired: %d %s", w.Code, loc)
	}

	if loc = b.get(loc).Header().Get("Location"); loc != mklvBase+"/account" {
		t.Fatalf("refresh goes to %s", loc)
	}

	if b.cookies["mklv_refresh"] == before["mklv_refresh"] || b.cookies["mklv_refreshed"] != "1" {
		t.Errorf("cookies %v", b.cookies)
	}

	if w := b.get(loc); w.Code != http.StatusOK {
		t.Errorf("account: %d", w.Code)
	}
}

// TestNoAccessPage checks that a user without a role can sign out there, and
// that keyforge.cards has no such page.
func TestNoAccessPage(t *testing.T) {
	b := newDomainHarness(t).browser(t)
	b.signInAt(mklvSide, "https://tasks.mklv.tech/")

	w := b.get(mklvBase + client.NoAccessPath)
	if w.Code != http.StatusForbidden ||
		!bytes.Contains(w.Body.Bytes(), []byte(`<form method="post" action="/logout">`)) {
		t.Errorf("no access: %d", w.Code)
	}

	if w := b.get(base + client.NoAccessPath); w.Code != http.StatusNotFound {
		t.Errorf("keyforge.cards: %d", w.Code)
	}
}
