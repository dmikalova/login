package server

import (
	"net/http"
	"testing"
)

// TestSignInPageSendsASignedInUserBack checks that the sign-in page is only
// for a sign-in: a signed-in user goes to the return URL, except for a
// reauth.
func TestSignInPageSendsASignedInUserBack(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)

	if w := b.get("/"); w.Code != http.StatusOK {
		t.Fatalf("signed out: %d", w.Code)
	}

	b.signIn("https://keyforge.cards/")

	w := b.get("/?return=https%3A%2F%2Fchains.keyforge.cards%2F")
	if w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "https://chains.keyforge.cards/" {
		t.Fatalf("signed in: %d %q", w.Code, w.Header().Get("Location"))
	}

	if w := b.get("/"); w.Header().Get("Location") != "https://keyforge.cards/" {
		t.Fatalf("no return goes to the landing page: %q", w.Header().Get("Location"))
	}

	if w := b.get("/?reauth=1"); w.Code != http.StatusOK {
		t.Fatalf("reauth: %d", w.Code)
	}
}
