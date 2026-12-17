package server

import (
	"bytes"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

var siteFetch = map[string]string{
	"Origin":         "https://chains.keyforge.cards",
	"Sec-Fetch-Site": "same-site",
}

// preHint signs in a browser and removes the hint, like a session from
// before the hint cookie.
func preHint(t *testing.T, h *harness) *browser {
	t.Helper()

	b := h.browser(t)
	b.signIn("https://keyforge.cards/")
	delete(b.cookies, hintCookie)

	return b
}

func (b *browser) wantHint(step string, want bool) {
	b.t.Helper()

	if _, ok := b.cookies[hintCookie]; ok != want {
		b.t.Fatalf("%s: hint cookie %v, want %v", step, ok, want)
	}
}

// TestHintKeptOnValidSession checks that every path that sees a valid
// session sets a missing hint.
func TestHintKeptOnValidSession(t *testing.T) {
	h := newHarness(t)

	b := preHint(t, h)
	if w := b.get(base + "/?return=https%3A%2F%2Fchains.keyforge.cards%2F"); w.Header().
		Get("Location") != "https://chains.keyforge.cards/" {
		t.Fatalf("sign-in page: %d %s", w.Code, w.Header().Get("Location"))
	}

	b.wantHint("sign-in page", true)

	b = preHint(t, h)
	if w := b.do(http.MethodGet, base+"/api/me", nil, siteFetch); w.Code != http.StatusOK {
		t.Fatalf("api me: %d", w.Code)
	}

	b.wantHint("api me", true)

	b = preHint(t, h)
	if w := b.get(base + "/account"); w.Code != http.StatusSeeOther {
		t.Fatalf("account: %d", w.Code)
	}

	b.wantHint("account page", true)

	b = preHint(t, h)
	*h.now = h.now.Add(20 * time.Minute)

	if w := b.do(http.MethodPost, base+"/refresh", nil, siteFetch); w.Code != http.StatusNoContent {
		t.Fatalf("refresh fetch: %d", w.Code)
	}

	b.wantHint("refresh fetch", true)

	b = preHint(t, h)
	*h.now = h.now.Add(20 * time.Minute)
	b.get(base + "/refresh?return=https%3A%2F%2Fkeyforge.cards%2F")
	b.wantHint("refresh redirect", true)
}

// TestHintSignInWithExpiredToken checks that a session from before the
// hint with an expired access token recovers with one click on Sign in:
// the page goes through refresh once and then back to the site.
func TestHintSignInWithExpiredToken(t *testing.T) {
	h := newHarness(t)
	b := preHint(t, h)
	*h.now = h.now.Add(20 * time.Minute)

	w := b.get(base + "/?return=https%3A%2F%2Fchains.keyforge.cards%2F")

	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, base+"/refresh?return=") {
		t.Fatalf("expired: %d %s", w.Code, loc)
	}

	w = b.get(loc)
	loc = w.Header().Get("Location")

	if !strings.Contains(loc, refreshedParam+"=1") {
		t.Fatalf("refresh went to %q", loc)
	}

	b.wantHint("refresh", true)

	if w = b.get(loc); w.Header().Get("Location") != "https://chains.keyforge.cards/" {
		t.Fatalf("after refresh: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// TestHintSignInRefreshFails checks that a failed refresh shows the
// sign-in page once and does not loop.
func TestHintSignInRefreshFails(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")
	delete(b.cookies, refreshCookie)
	*h.now = h.now.Add(20 * time.Minute)

	loc := b.get(base + "/").Header().Get("Location")
	loc = b.get(loc).Header().Get("Location")

	if w := b.get(loc); w.Code != http.StatusOK {
		t.Fatalf("after a failed refresh: %d %s", w.Code, w.Header().Get("Location"))
	}

	b.wantHint("failed refresh", false)
}

// TestHintDroppedWithoutSession checks that every path that finds no
// valid session clears a stale hint, so the sites stop asking.
func TestHintDroppedWithoutSession(t *testing.T) {
	h := newHarness(t)

	stale := h.browser(t)
	stale.cookies[hintCookie] = "1"

	if w := stale.do(
		http.MethodGet,
		base+"/api/me",
		nil,
		siteFetch,
	); w.Code != http.StatusUnauthorized {
		t.Fatalf("api me: %d", w.Code)
	}

	stale.wantHint("api me without a session", false)

	stale.cookies[hintCookie] = "1"
	stale.get(base + "/account")
	stale.wantHint("account without a session", false)

	stale.cookies[hintCookie] = "1"
	if w := stale.get(base + "/"); w.Code != http.StatusOK {
		t.Fatalf("sign-in page: %d", w.Code)
	}

	stale.wantHint("sign-in page without a session", false)

	// A session revoked on another device: the token is still signed.
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	other := h.browser(t)
	maps.Copy(other.cookies, b.cookies)

	other.post(base+"/logout", url.Values{})
	b.do(http.MethodGet, base+"/api/me", nil, siteFetch)
	b.wantHint("api me with a revoked session", false)
}

// TestHintExpiredKept checks that an expired access token keeps the hint:
// the script refreshes and asks again.
func TestHintExpiredKept(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")
	*h.now = h.now.Add(20 * time.Minute)

	if w := b.do(
		http.MethodGet,
		base+"/api/me",
		nil,
		siteFetch,
	); w.Code != http.StatusUnauthorized {
		t.Fatalf("api me: %d", w.Code)
	}

	b.wantHint("expired api me", true)

	delete(b.cookies, refreshCookie)

	if w := b.do(
		http.MethodPost,
		base+"/refresh",
		nil,
		siteFetch,
	); w.Code != http.StatusUnauthorized {
		t.Fatalf("refresh fetch: %d", w.Code)
	}

	b.wantHint("failed refresh fetch", false)
}

// TestHintClearedOnSignOut checks that each sign-out and each account
// delete clears the hint.
func TestHintClearedOnSignOut(t *testing.T) {
	h := newHarness(t)

	cases := map[string]func(b *browser){
		"logout": func(b *browser) { b.post(base+"/logout", url.Values{}) },
		"logout-all": func(b *browser) {
			b.post(base+"/logout-all", url.Values{})
		},
		"api logout": func(b *browser) {
			b.do(http.MethodPost, base+"/api/logout", nil, siteFetch)
		},
		"api logout-all": func(b *browser) {
			b.do(http.MethodPost, base+"/api/logout-all", nil, siteFetch)
		},
		"account delete": func(b *browser) {
			b.post(base+"/account/delete", url.Values{"confirm": {"delete"}})
		},
		"api delete": func(b *browser) {
			r := httptest.NewRequest(
				http.MethodDelete,
				base+"/api/me",
				strings.NewReader(`{"confirm":"delete"}`),
			)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Sec-Fetch-Site", "same-origin")

			for k, v := range b.cookies {
				r.AddCookie(&http.Cookie{Name: k, Value: v})
			}

			w := httptest.NewRecorder()
			b.h.h.ServeHTTP(w, r)

			for _, c := range w.Result().Cookies() {
				if c.MaxAge < 0 {
					delete(b.cookies, c.Name)
				}
			}
		},
	}

	for name, signOut := range cases {
		b := h.browser(t)
		b.signIn("https://keyforge.cards/")
		b.wantHint(name+" before", true)
		signOut(b)
		b.wantHint(name, false)
	}
}

// TestMenuAccountLink checks that /api/me sends the menus of the sites to
// the account page of keyforge.cards.
func TestMenuAccountLink(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	w := b.do(http.MethodGet, base+"/api/me", nil, siteFetch)
	if w.Code != http.StatusOK ||
		!bytes.Contains(w.Body.Bytes(), []byte(`"account":"https://keyforge.cards/account"`)) {
		t.Fatalf("api me: %d %s", w.Code, w.Body)
	}
}
