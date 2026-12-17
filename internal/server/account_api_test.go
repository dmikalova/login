package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// putJSON sends a JSON PUT from a keyforge.cards page with the cookies of b.
func (b *browser) putJSON(target, body string) *httptest.ResponseRecorder {
	b.t.Helper()

	r := httptest.NewRequest(http.MethodPut, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")

	for k, v := range siteFetch {
		r.Header.Set(k, v)
	}

	for k, v := range b.cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	w := httptest.NewRecorder()
	b.h.h.ServeHTTP(w, r)

	for _, c := range w.Result().Cookies() {
		b.cookies[c.Name] = c.Value
	}

	return w
}

// TestAccountAPI checks what the combined account page of keyforge.cards
// needs from login: the user name API, the sign-in methods to add, and the
// links that come back to that page.
func TestAccountAPI(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	if w := b.putJSON(base+"/api/me/username", `{"username":"Ada_L"}`); w.Code != http.StatusOK ||
		!bytes.Contains(w.Body.Bytes(), []byte(`"Ada_L"`)) {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}

	for name, want := range map[string]string{"admin": "ureserved", "a b": "ubad"} {
		w := b.putJSON(base+"/api/me/username", `{"username":"`+name+`"}`)
		if w.Code != http.StatusBadRequest || !bytes.Contains(w.Body.Bytes(), []byte(want)) {
			t.Errorf("%q: %d %s, want %s", name, w.Code, w.Body.String(), want)
		}
	}

	w := b.do(http.MethodGet, base+"/api/me", nil, siteFetch)

	var me struct {
		User struct {
			Username string `json:"username"`
		} `json:"user"`
		Identities []struct {
			Label string `json:"label"`
		} `json:"identities"`
		LinkOptions []struct {
			ID    string `json:"id"`
			Start string `json:"start"`
		} `json:"linkOptions"`
		URLs map[string]string `json:"urls"`
	}

	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}

	if me.User.Username != "Ada_L" {
		t.Errorf("username %q", me.User.Username)
	}

	if len(me.Identities) != 1 || me.Identities[0].Label == "" {
		t.Errorf("identities %+v, want one with a label", me.Identities)
	}

	for _, o := range me.LinkOptions {
		if o.Start != base+"/start/"+o.ID {
			t.Errorf("link option %+v", o)
		}
	}

	if !strings.Contains(me.URLs["reauth"], url.QueryEscape("https://keyforge.cards/account")) ||
		me.URLs["linkEmail"] != base+"/link/email" {
		t.Errorf("urls %v", me.URLs)
	}

	if w := b.get(base + "/link/email"); w.Code != http.StatusOK ||
		!bytes.Contains(w.Body.Bytes(), []byte(`value="link"`)) ||
		!bytes.Contains(w.Body.Bytes(), []byte("https://keyforge.cards/account")) {
		t.Errorf("link email page: %d", w.Code)
	}
}
