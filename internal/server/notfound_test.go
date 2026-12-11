package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dmikalova/login/internal/auth"
)

// TestNotFoundPage checks the 404 of the login host: the sign-in page with
// the notice, then the account page after a sign-in, at the same path.
func TestNotFoundPage(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	w := b.get(base + "/no-such-page")
	body := w.Body.String()

	if w.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", w.Code)
	}

	for _, want := range []string{
		`<p class="mk-not-found-note">Page not found</p>`,
		`<meta name="robots" content="noindex">`,
		"Continue with Google",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the 404 page has no %s", want)
		}
	}

	b.signIn("https://keyforge.cards/")

	w = b.get(base + "/no-such-page")
	if w.Code != http.StatusNotFound ||
		!bytes.Contains(w.Body.Bytes(), []byte("mk-not-found-note")) {
		t.Fatalf("signed in: %d", w.Code)
	}

	if bytes.Contains(w.Body.Bytes(), []byte("Continue with Google")) {
		t.Error("a signed-in reader gets the sign-in page")
	}
}

// TestHintCookie checks the hint cookie of the account cache of the sites:
// a sign-in sets it on the cookie domain with no ID, and a sign-out clears
// it.
func TestHintCookie(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	b.signIn("https://keyforge.cards/")

	if b.cookies[hintCookie] != "1" {
		t.Fatalf("the hint cookie after the sign-in is %q", b.cookies[hintCookie])
	}

	b.post(base+"/logout", url.Values{})

	if _, ok := b.cookies[hintCookie]; ok {
		t.Fatal("the sign-out keeps the hint cookie")
	}
}

// TestHintCookieAttributes checks that a script on every site can read the
// hint, and that it holds no ID.
func TestHintCookieAttributes(t *testing.T) {
	h := newHarness(t)
	w := httptest.NewRecorder()
	h.srv.setSession(w, auth.Tokens{Access: "token"})

	for _, c := range w.Result().Cookies() {
		if c.Name != hintCookie {
			continue
		}

		if c.Value != "1" || c.HttpOnly || !c.Secure || c.Domain != h.srv.o.CookieDomain ||
			c.Path != "/" || c.MaxAge <= 0 {
			t.Fatalf("hint cookie %+v", c)
		}

		return
	}

	t.Fatal("no hint cookie")
}
