package server

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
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
