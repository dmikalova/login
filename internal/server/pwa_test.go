package server

import (
	"net/http"
	"strings"
	"testing"
)

// The site joins the installed app of keyforge.cards: the association file is
// public JSON with no cookie, and the site serves no manifest of its own.
func TestPWAOriginAssociation(t *testing.T) {
	b := newHarness(t).browser(t)

	w := b.do(http.MethodGet, base+"/.well-known/web-app-origin-association", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("association status = %d, want 200", w.Code)
	}

	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content type = %q, want JSON", ct)
	}

	if got := strings.TrimSpace(
		w.Body.String(),
	); got != `{"https://keyforge.cards/":{"scope":"/"}}` {
		t.Errorf("body = %s", got)
	}

	if c := w.Result().Cookies(); len(c) != 0 {
		t.Errorf("association sets cookies: %v", c)
	}

	w = b.do(http.MethodGet, base+"/manifest.webmanifest", nil, nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("manifest status = %d, want 404", w.Code)
	}
}
