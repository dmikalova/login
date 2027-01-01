package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

const mklvAccount = mklvBase + "/account"

// patRe is the rule of a secret scanner for a personal token.
var patRe = regexp.MustCompile(`mklv_pat_[A-Za-z0-9_-]{43}`)

// signInTasks signs in on mklv.tech as a user with the tasks role.
func signInTasks(t *testing.T, h *harness) (*browser, string) {
	t.Helper()

	b := h.browser(t)
	b.signInAt(mklvSide, "https://tasks.mklv.tech/")

	users, err := h.store.FindUsers(context.Background(), "ada@example.com")
	if err != nil || len(users) != 1 {
		t.Fatalf("users %v, %v", users, err)
	}

	setRoles(t, h, users[0].ID, client.RoleTasksUser)

	return b, users[0].ID
}

func setRoles(t *testing.T, h *harness, userID string, roles ...string) {
	t.Helper()

	if err := h.store.SetRoles(context.Background(), userID, roles); err != nil {
		t.Fatal(err)
	}
}

func tokenForm(name, scope, day string) url.Values {
	return url.Values{"name": {name}, "scope": {scope}, "expires": {"date"}, "last_day": {day}}
}

// expiryForm asks for a token with a choice of the list, such as "90".
func expiryForm(choice string) url.Values {
	return url.Values{"name": {"x"}, "scope": {client.ScopeTasks}, "expires": {choice}}
}

// tokenOf returns the text of the token on the page of a new token.
func tokenOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()

	token := patRe.FindString(w.Body.String())
	if w.Code != http.StatusOK || token == "" {
		t.Fatalf("make a token: %d %s", w.Code, w.Header().Get("Location"))
	}

	return token
}

// mklvService is the service of mklv.tech in the harness.
func mklvService(h *harness) *auth.Service { return h.srv.others[0].svc }

// makeToken makes a personal token on the account page and returns its text.
func (b *browser) makeToken(name, scope string) string {
	b.t.Helper()

	w := b.post(mklvAccount+"/tokens", tokenForm(name, scope, "2026-12-31"))

	token := tokenOf(b.t, w)

	if w.Header().Get("Cache-Control") != "no-store" {
		b.t.Errorf("a cache can keep the page of the token: %v", w.Header())
	}

	return token
}

func refreshGrant(token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
}

// trade sends the trade as a program does: no cookie and no Origin header.
func trade(t *testing.T, h *harness, login string, form url.Values) (int, map[string]any) {
	t.Helper()

	r := httptest.NewRequest(
		http.MethodPost,
		login+client.TokenPath,
		strings.NewReader(form.Encode()),
	)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, r)

	if c := w.Result().Cookies(); len(c) != 0 {
		t.Errorf("the trade sets cookies: %v", c)
	}

	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)

	return w.Code, out
}

func mustTrade(t *testing.T, h *harness, token string) string {
	t.Helper()

	code, got := trade(t, h, mklvBase, refreshGrant(token))
	access, _ := got["access_token"].(string)

	if code != http.StatusOK || access == "" {
		t.Fatalf("trade: %d %v", code, got)
	}

	return access
}

func wantNoTrade(t *testing.T, h *harness, what, token string) {
	t.Helper()

	if code, got := trade(t, h, mklvBase, refreshGrant(token)); code != http.StatusBadRequest ||
		got["error"] != "invalid_grant" || got["access_token"] != nil {
		t.Errorf("%s: %d %v", what, code, got)
	}
}

func TestPersonalTokenLife(t *testing.T) {
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)

	if page := b.get(mklvAccount).Body.String(); !strings.Contains(page, "Personal tokens") ||
		!strings.Contains(page, `value="tasks:agents"`) ||
		!strings.Contains(page, `value="90" required checked`) ||
		!strings.Contains(page, `value="never"`) {
		t.Fatal("the account page has no form for a token")
	}

	token := b.makeToken(" My  laptop ", client.ScopeTasksAgents)

	page := b.get(mklvAccount).Body.String()
	if strings.Contains(page, token) || patRe.MatchString(page) {
		t.Error("the account page shows the token again")
	}

	for _, want := range []string{"My laptop", "tasks:agents", "2026-12-31", "Never"} {
		if !strings.Contains(page, want) {
			t.Errorf("the account page has no %q", want)
		}
	}

	*h.now = t0.Add(3 * time.Minute)

	code, got := trade(t, h, mklvBase, refreshGrant(token))
	if code != http.StatusOK || got["token_type"] != "Bearer" || got["expires_in"] != 900.0 ||
		got["scope"] != client.ScopeTasksAgents {
		t.Fatalf("trade: %d %v", code, got)
	}

	if page := b.get(mklvAccount).Body.String(); !strings.Contains(page, "2026-12-03 12:03") {
		t.Error("the account page has no last use")
	}

	// A site reads the scope.
	site := siteClient(h, client.MklvTech)

	var u *client.User

	api := site.Middleware(site.RequireScope(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			u = client.UserFrom(r.Context())
		}), client.ScopeTasks, client.ScopeTasksAgents))

	r := httptest.NewRequest(http.MethodGet, "https://tasks.mklv.tech/api", nil)
	r.Header.Set("Authorization", "Bearer "+got["access_token"].(string))
	api.ServeHTTP(httptest.NewRecorder(), r)

	if u == nil || u.ID != userID || u.Scope != client.ScopeTasksAgents || u.Name != "Ada" {
		t.Fatalf("the site sees %+v", u)
	}

	// The revoke needs no recent sign-in.
	*h.now = t0.Add(20 * time.Minute)
	b.get(mklvBase + "/refresh?return=" + url.QueryEscape(mklvAccount))

	tokens, _ := h.store.PersonalTokens(context.Background(), userID)

	w := b.post(mklvAccount+"/tokens/revoke", url.Values{"id": {tokens[0].ID}})
	if w.Header().Get("Location") != "/account?n=token" {
		t.Fatalf("revoke: %d %v", w.Code, w.Header())
	}

	wantNoTrade(t, h, "a revoked token", token)

	// The audit log has both events, without the name.
	log, _ := h.store.AuditFor(context.Background(), userID)

	var actions []string
	for _, e := range log {
		actions = append(actions, e.Action)

		if strings.HasPrefix(e.Action, "token.") && e.Detail[store.AuditDomain] != "mklv.tech" {
			t.Errorf("%s has no domain: %v", e.Action, e.Detail)
		}

		if strings.Contains(fmt.Sprint(e.Detail), "laptop") {
			t.Errorf("the audit log has the name: %v", e.Detail)
		}
	}

	if all := strings.Join(actions, " "); !strings.Contains(all, "token.create") ||
		!strings.Contains(all, "token.revoke") {
		t.Errorf("audit %v", actions)
	}
}

func TestPersonalTokenRefusals(t *testing.T) {
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)

	for what, test := range map[string]struct {
		form url.Values
		code string
	}{
		"no name":               {tokenForm("  ", "tasks", "2026-12-31"), "tname"},
		"a long name":           {tokenForm(strings.Repeat("a", 61), "tasks", "2026-12-31"), "tname"},
		"an unknown scope":      {tokenForm("x", "admin", "2026-12-31"), "tscope"},
		"no scope":              {tokenForm("x", "", "2026-12-31"), "tscope"},
		"two scopes":            {tokenForm("x", "tasks tasks:agents", "2026-12-31"), "tscope"},
		"no end":                {tokenForm("x", "tasks", ""), "tend"},
		"an end in the past":    {tokenForm("x", "tasks", "2026-12-02"), "tend"},
		"no choice of the end":  {expiryForm(""), "tend"},
		"a choice off the list": {expiryForm("91"), "tend"},
		"a custom end, no date": {expiryForm("date"), "tend"},
		"an end in year 10000":  {tokenForm("x", "tasks", "9999-12-31"), "tend"},
	} {
		w := b.post(mklvAccount+"/tokens", test.form)
		if loc := w.Header().Get("Location"); loc != "/account?e="+test.code {
			t.Errorf("%s: %d %q", what, w.Code, loc)
		}
	}

	// A user without the role gets no form and no token.
	setRoles(t, h, userID)

	if page := b.get(mklvAccount).Body.String(); strings.Contains(page, `name="last_day"`) {
		t.Error("a user without the role sees the form")
	}

	w := b.post(mklvAccount+"/tokens", tokenForm("x", "tasks", "2026-12-31"))
	if w.Header().Get("Location") != "/account?e=tscope" {
		t.Errorf("without the role: %d %v", w.Code, w.Header())
	}

	setRoles(t, h, userID, client.RoleTasksUser)

	// Another site of the web cannot make a token.
	w = b.do(http.MethodPost, mklvAccount+"/tokens", tokenForm("x", "tasks", "2026-12-31"),
		map[string]string{"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"})
	if w.Code != http.StatusForbidden {
		t.Errorf("cross-origin: %d", w.Code)
	}

	// An old sign-in cannot make a token, also after a refresh.
	*h.now = t0.Add(16 * time.Minute)
	b.get(mklvBase + "/refresh?return=" + url.QueryEscape(mklvAccount))

	if page := b.get(mklvAccount).Body.String(); strings.Contains(page, `name="last_day"`) ||
		!strings.Contains(page, "To make a token, sign in again first.") {
		t.Error("an old sign-in sees the form")
	}

	w = b.post(mklvAccount+"/tokens", tokenForm("x", "tasks", "2026-12-31"))
	if w.Header().Get("Location") != "/account?e=tfresh" {
		t.Errorf("an old sign-in: %d %v", w.Code, w.Header())
	}

	if l, _ := h.store.PersonalTokens(context.Background(), userID); len(l) != 0 {
		t.Fatalf("%d tokens exist", len(l))
	}
}

// TestPersonalTokenExpiry checks each choice of the form.
func TestPersonalTokenExpiry(t *testing.T) {
	for choice, want := range map[string]time.Time{
		"30":    time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC),
		"90":    time.Date(2027, 3, 4, 0, 0, 0, 0, time.UTC),
		"365":   time.Date(2027, 12, 4, 0, 0, 0, 0, time.UTC),
		"never": {},
	} {
		h := newDomainHarness(t)
		b, userID := signInTasks(t, h)
		tokenOf(t, b.post(mklvAccount+"/tokens", expiryForm(choice)))

		l, err := h.store.PersonalTokens(context.Background(), userID)
		if err != nil || len(l) != 1 || !l[0].ExpiresAt.Equal(want) {
			t.Errorf("%s: %+v, %v, want the end %v", choice, l, err, want)
		}
	}

	// A custom date has no maximum.
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)
	tokenOf(t, b.post(mklvAccount+"/tokens", tokenForm("x", "tasks", "2036-12-31")))

	if l, _ := h.store.PersonalTokens(context.Background(), userID); len(l) != 1 ||
		l[0].ExpiresAt.Year() != 2037 {
		t.Errorf("a custom date in ten years: %+v", l)
	}
}

func TestPersonalTokenWithoutEnd(t *testing.T) {
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)

	w := b.post(mklvAccount+"/tokens", expiryForm("never"))
	token := tokenOf(t, w)

	if !bytes.Contains(w.Body.Bytes(), []byte("Never expires")) {
		t.Error("the page of the new token does not say that it never expires")
	}

	// The access token has its usual life, now and after many years.
	for _, at := range []time.Time{t0.Add(3 * time.Minute), t0.AddDate(20, 0, 0)} {
		*h.now = at

		code, got := trade(t, h, mklvBase, refreshGrant(token))
		if code != http.StatusOK || got["expires_in"] != 900.0 {
			t.Errorf("trade at %v: %d %v", at, code, got)
		}
	}

	*h.now = t0.Add(5 * time.Minute)

	page := b.get(mklvAccount).Body.String()
	for _, want := range []string{"Never expires.", "Last used: 2046-12-03 12:00"} {
		if !strings.Contains(page, want) {
			t.Errorf("the account page has no %q", want)
		}
	}

	if strings.Contains(page, "0001-01-01") || strings.Contains(page, "Ended after") {
		t.Error("the account page shows an end")
	}

	body := b.get(mklvAccount + "/export").Body.String()
	if !strings.Contains(body, `"expires_at": null`) {
		t.Errorf("the export has no empty end: %s", body)
	}

	tokens, _ := h.store.PersonalTokens(context.Background(), userID)
	b.post(mklvAccount+"/tokens/revoke", url.Values{"id": {tokens[0].ID}})
	wantNoTrade(t, h, "a revoked token without an end", token)
}

// TestReloadMakesNoSecondToken sends the form of one page two times, as a
// reload of the page of the new token does.
func TestReloadMakesNoSecondToken(t *testing.T) {
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)
	idRe := regexp.MustCompile(`name="form" value="([0-9a-f-]{36})"`)

	form := func() url.Values {
		m := idRe.FindStringSubmatch(b.get(mklvAccount).Body.String())
		if m == nil {
			t.Fatal("the form has no ID")
		}

		f := expiryForm("90")
		f.Set("form", m[1])

		return f
	}

	first := form()
	token := tokenOf(t, b.post(mklvAccount+"/tokens", first))

	w := b.post(mklvAccount+"/tokens", first)
	if w.Header().Get("Location") != "/account?e=tagain" || patRe.MatchString(w.Body.String()) {
		t.Errorf("the same form again: %d %v", w.Code, w.Header())
	}

	if l, _ := h.store.PersonalTokens(context.Background(), userID); len(l) != 1 {
		t.Errorf("%d tokens after the reload, want 1", len(l))
	}

	mustTrade(t, h, token)

	// The page has a new form, which makes a second token.
	tokenOf(t, b.post(mklvAccount+"/tokens", form()))
}

// TestAdminTokenWithoutStoredRole checks that the roles of an admin also give
// the scopes, and only while the user is an admin.
func TestAdminTokenWithoutStoredRole(t *testing.T) {
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)
	setRoles(t, h, userID)

	svc := mklvService(h)
	svc.Config.AdminRoles = client.MklvRoles

	w := b.post(mklvAccount+"/tokens", expiryForm("90"))
	if w.Header().Get("Location") != "/account?e=tscope" {
		t.Fatalf("before the admin right: %d %v", w.Code, w.Header())
	}

	svc.Config.Admins = []string{userID}

	if page := b.get(mklvAccount).Body.String(); !strings.Contains(page, `value="tasks"`) {
		t.Error("an admin sees no scope")
	}

	token := b.makeToken("x", client.ScopeTasks)
	mustTrade(t, h, token)

	svc.Config.Admins = nil

	wantNoTrade(t, h, "a former admin", token)

	w = b.post(mklvAccount+"/tokens", expiryForm("90"))
	if w.Header().Get("Location") != "/account?e=tscope" {
		t.Errorf("after the admin right: %d %v", w.Code, w.Header())
	}
}

func TestPersonalTokenLimit(t *testing.T) {
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)

	for i := range auth.MaxTokens + 3 {
		end := t0.Add(time.Hour)

		switch {
		case i < 3:
			end = t0.Add(-time.Hour) // An expired token does not count.
		case i < 6:
			end = time.Time{} // A token without an end counts.
		}

		_ = h.store.CreatePersonalToken(context.Background(), store.PersonalToken{
			ID: store.NewID(), UserID: userID, CreatedAt: t0, ExpiresAt: end,
		}, []byte{byte(i)})
	}

	w := b.post(mklvAccount+"/tokens", tokenForm("x", "tasks", "2026-12-31"))
	if w.Header().Get("Location") != "/account?e=tmany" {
		t.Errorf("one more: %d %v", w.Code, w.Header())
	}
}

func TestTradeRefusals(t *testing.T) {
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)
	token := b.makeToken("x", client.ScopeTasks)

	wantNoTrade(t, h, "an unknown token", token[:len(token)-1]+"!")
	wantNoTrade(
		t,
		h,
		"a token without its prefix",
		strings.TrimPrefix(token, client.PersonalTokenPrefix),
	)
	wantNoTrade(t, h, "the refresh token of a browser", b.cookies["mklv_refresh"])
	wantNoTrade(t, h, "the access token of a browser", b.cookies["mklv_session"])
	wantNoTrade(t, h, "an access token of the trade", mustTrade(t, h, token))

	for what, form := range map[string]url.Values{
		"invalid_request":        {"grant_type": {"refresh_token"}},
		"unsupported_grant_type": {"grant_type": {"password"}, "refresh_token": {token}},
	} {
		if code, got := trade(t, h, mklvBase, form); code != http.StatusBadRequest ||
			got["error"] != what {
			t.Errorf("%s: %d %v", what, code, got)
		}
	}

	// A token in the URL does not count: a log keeps the URL.
	r := httptest.NewRequest(http.MethodPost,
		mklvBase+client.TokenPath+"?"+refreshGrant(token).Encode(), nil)
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("a token in the URL: %d", w.Code)
	}

	// Without the role, the token stops. With the role, it works again.
	setRoles(t, h, userID)
	wantNoTrade(t, h, "a user without the role", token)
	setRoles(t, h, userID, client.RoleTasksUser)
	mustTrade(t, h, token)

	// Near the end, the access token ends with the personal token.
	end := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	*h.now = end.Add(-5 * time.Minute)

	if code, got := trade(t, h, mklvBase, refreshGrant(token)); code != http.StatusOK ||
		got["expires_in"] != 300.0 {
		t.Errorf("near the end: %d %v", code, got)
	}

	*h.now = end
	wantNoTrade(t, h, "an expired token", token)
}

func TestTradeRateLimit(t *testing.T) {
	h := newDomainHarness(t)
	limited := 0

	for range 40 {
		if code, got := trade(t, h, mklvBase, refreshGrant("mklv_pat_x")); code ==
			http.StatusTooManyRequests && got["error"] == "too_many_requests" {
			limited++
		}
	}

	if limited != 10 {
		t.Errorf("%d of 40 trades got 429, want 10", limited)
	}
}

// TestScopedTokenIsNoSession tries an access token with a scope, and the
// personal token itself, in each place that takes the credential of a browser
// or of the extension.
func TestScopedTokenIsNoSession(t *testing.T) {
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)
	for _, s := range append([]*Server{h.srv}, h.srv.others...) {
		s.svc.Config.Admins = []string{userID}
	}

	token := b.makeToken("x", client.ScopeTasks)
	access := mustTrade(t, h, token)

	routes := [][2]string{
		{http.MethodGet, "/account"},
		{http.MethodGet, "/account/export"},
		{http.MethodPost, "/account/username"},
		{http.MethodPost, "/account/avatar"},
		{http.MethodPost, "/account/unlink"},
		{http.MethodPost, "/account/delete"},
		{http.MethodPost, "/account/tokens"},
		{http.MethodPost, "/account/tokens/revoke"},
		{http.MethodPost, "/logout-all"},
		{http.MethodGet, "/link/email"},
		{http.MethodGet, "/api/me"},
		{http.MethodDelete, "/api/me"},
		{http.MethodPut, "/api/me/avatar"},
		{http.MethodPut, "/api/me/username"},
		{http.MethodPut, "/api/me/settings"},
		{http.MethodGet, "/api/avatars"},
		{http.MethodDelete, "/api/identities/x"},
		{http.MethodPost, "/api/logout-all"},
		{http.MethodGet, "/api/export"},
		{http.MethodPost, "/api/extension/token"},
		{http.MethodPost, "/api/extension/access"},
		{http.MethodPost, "/refresh"},
	}

	for what, raw := range map[string]string{"access": access, "personal": token} {
		for _, side := range []side{mklvSide, kfSide} {
			p := side.domain.CookiePrefix()
			thief := map[string]string{p + "session": raw, p + "refresh": raw}

			for _, route := range routes {
				for how, cookies := range map[string]map[string]string{"cookie": thief, "bearer": {}} {
					// Each case has its own address, for the rate limits.
					b := h.browser(t)
					b.cookies = maps.Clone(cookies)
					head := map[string]string{
						"Sec-Fetch-Site":  "same-origin",
						"X-Forwarded-For": what + how + route[1] + p,
					}

					if how == "bearer" {
						head["Authorization"] = "Bearer " + raw
					}

					form := tokenForm("y", "tasks", "2026-12-31")
					form.Set("confirm", "delete")

					w := b.do(route[0], side.base+route[1], form, head)
					signIn := w.Code == http.StatusSeeOther &&
						strings.HasPrefix(w.Header().Get("Location"), side.base+"/?return=")

					if !signIn && w.Code != http.StatusUnauthorized &&
						w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
						t.Errorf("%s %s as %s on %s%s: %d %s", what, route[0], how,
							side.base, route[1], w.Code, w.Header().Get("Location"))
					}

					if patRe.Match(w.Body.Bytes()) {
						t.Errorf("%s on %s%s makes a token", what, side.base, route[1])
					}
				}
			}
		}

		// The admin hub.
		a := h.browser(t)
		a.cookies = map[string]string{client.CookieName: raw}

		if w := a.do(http.MethodGet, "https://admin.keyforge.cards/", nil,
			map[string]string{"Authorization": "Bearer " + raw}); w.Code == http.StatusOK {
			t.Errorf("%s opens the admin hub", what)
		}
	}

	// The control: the browser of the same user is signed in.
	if w := b.do(
		http.MethodGet,
		mklvBase+"/api/me",
		nil,
		fetchAs(mklvSide),
	); w.Code != http.StatusOK {
		t.Errorf("the browser: %d", w.Code)
	}

	if l, _ := h.store.PersonalTokens(context.Background(), userID); len(l) != 1 {
		t.Errorf("%d tokens, want 1", len(l))
	}
}

// TestSignOutEverywhereRevokesTokens checks it from each domain.
func TestSignOutEverywhereRevokesTokens(t *testing.T) {
	for _, from := range []side{mklvSide, kfSide} {
		for _, path := range []string{"/logout-all", "/api/logout-all"} {
			h := newDomainHarness(t)
			b, _ := signInTasks(t, h)
			token := b.makeToken("x", client.ScopeTasks)

			if from.domain == client.KeyforgeCards {
				b.signInAt(kfSide, "https://keyforge.cards/")
			}

			// A plain sign-out keeps the token.
			other := h.browser(t)
			other.signInAt(from, from.site+"/")
			other.post(from.base+"/logout", url.Values{})
			mustTrade(t, h, token)

			b.do(http.MethodPost, from.base+path, url.Values{}, fetchAs(from))
			wantNoTrade(t, h, from.base+path, token)
		}
	}
}

func TestTokensInExportAndDelete(t *testing.T) {
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)
	token := b.makeToken("Laptop", client.ScopeTasks)
	mustTrade(t, h, token)

	b.signInAt(kfSide, "https://keyforge.cards/")

	// The export of each domain has the tokens, without the text.
	for _, d := range []side{mklvSide, kfSide} {
		body := b.get(d.base + "/account/export").Body.Bytes()

		var got struct {
			Tokens []auth.ExportToken `json:"personal_tokens"`
		}
		if err := json.Unmarshal(body, &got); err != nil || len(got.Tokens) != 1 {
			t.Fatalf("export of %s: %s, %v", d.base, body, err)
		}

		if e := got.Tokens[0]; e.Name != "Laptop" || e.Scope != "tasks" || e.LastUsedAt == nil {
			t.Errorf("token %+v", e)
		}

		if bytes.Contains(body, []byte(token)) {
			t.Error("the export has the token")
		}
	}

	w := b.post(mklvAccount+"/delete", url.Values{"confirm": {"delete"}})
	if w.Code != http.StatusOK {
		t.Fatalf("delete: %d", w.Code)
	}

	wantNoTrade(t, h, "a deleted account", token)

	if l, _ := h.store.PersonalTokens(context.Background(), userID); len(l) != 0 {
		t.Errorf("%d tokens after the delete", len(l))
	}
}

// TestNoTokensOnKeyforgeCards checks that the first domain has no section, no
// form route and no trade, and that a token of mklv.tech is unknown there.
func TestNoTokensOnKeyforgeCards(t *testing.T) {
	plain := newHarness(t)
	h := newDomainHarness(t)
	b, userID := signInTasks(t, h)
	token := b.makeToken("x", client.ScopeTasks)
	b.signInAt(kfSide, "https://keyforge.cards/")

	v, err := h.srv.accountView(
		httptest.NewRequest(http.MethodGet, base+"/account", nil),
		&client.Claims{Subject: userID},
	)
	if err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	err = web.AccountPage(v).Render(context.Background(), w)

	page := inlineRe.ReplaceAllString(w.Body.String(), "")
	if err != nil || !strings.Contains(page, "Sign out everywhere") ||
		strings.Contains(page, "ersonal token") {
		t.Errorf("the account page names the personal tokens: %v", err)
	}

	// The same answer as a service without the personal tokens.
	for _, form := range []url.Values{refreshGrant(token), refreshGrant("x")} {
		got, _ := trade(t, h, base, form)
		want, _ := trade(t, plain, base, form)

		if got != want || got == http.StatusOK {
			t.Errorf("trade on keyforge.cards: %d, want %d", got, want)
		}
	}

	w = b.post(base+"/account/tokens", tokenForm("y", "tasks", "2026-12-31"))
	if w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
		t.Errorf("make a token on keyforge.cards: %d", w.Code)
	}
}

// TestNoTokenInTheLog checks that no log line of a full life of a token has
// its text.
func TestNoTokenInTheLog(t *testing.T) {
	var log bytes.Buffer

	h := newDomainHarness(t)
	l := slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))

	for _, s := range append([]*Server{h.srv}, h.srv.others...) {
		s.log, s.svc.Log = l, l
	}

	b, _ := signInTasks(t, h)
	token := b.makeToken("x", client.ScopeTasks)
	access := mustTrade(t, h, token)
	wantNoTrade(t, h, "a changed token", token+"x")
	b.post(mklvBase+"/logout-all", url.Values{})
	wantNoTrade(t, h, "a revoked token", token)

	if out := log.String(); strings.Contains(out, "mklv_pat_") || strings.Contains(out, access) {
		t.Error("the log has a token")
	}
}

func TestScopeDescriptions(t *testing.T) {
	for _, s := range client.Scopes {
		if scopeDescriptions[s.Name] == "" {
			t.Errorf("the scope %s has no description", s.Name)
		}
	}
}
