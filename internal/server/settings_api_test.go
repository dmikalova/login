package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"testing"
)

// TestSettingsAPI checks that a site can save, read and remove a setting of
// the person, and that a key or a value that the sites do not use fails.
func TestSettingsAPI(t *testing.T) {
	h := newHarness(t)
	b := h.browser(t)
	b.signIn("https://keyforge.cards/")

	settings := func() map[string]string {
		t.Helper()

		var me struct {
			Settings map[string]string `json:"settings"`
		}

		w := b.do(http.MethodGet, base+"/api/me", nil, siteFetch)
		if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
			t.Fatal(err)
		}

		return me.Settings
	}

	if got := settings(); got == nil || len(got) != 0 {
		t.Fatalf("new account settings = %v, want {}", got)
	}

	for _, body := range []string{
		`{"key":"gallery.intro","value":"always"}`,
		`{"key":"decks.intro","value":"seen"}`,
		`{"key":"theme","value":"dis"}`,
		`{"key":"mode","value":"dark"}`,
		`{"key":"lang","value":"zh-Hans"}`,
		`{"key":"decks.view","value":"no-rarity.together"}`,
	} {
		if w := b.putJSON(base+"/api/me/settings", body); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body.String())
		}
	}

	want := map[string]string{
		"gallery.intro": "always", "decks.intro": "seen", "theme": "dis", "mode": "dark",
		"lang": "zh-Hans", "decks.view": "no-rarity.together",
	}
	if got := settings(); !maps.Equal(got, want) {
		t.Errorf("settings = %v, want %v", got, want)
	}

	if w := b.putJSON(
		base+"/api/me/settings",
		`{"key":"theme","value":""}`,
	); w.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", w.Code, w.Body.String())
	}

	if got := settings(); !maps.Equal(
		got,
		map[string]string{
			"gallery.intro": "always", "decks.intro": "seen", "mode": "dark",
			"lang": "zh-Hans", "decks.view": "no-rarity.together",
		},
	) {
		t.Errorf("after remove = %v", got)
	}

	for _, body := range []string{
		`{"key":"color","value":"red"}`,
		`{"key":"gallery.intro","value":"never"}`,
		`{"key":"decks.intro","value":"never"}`,
		`{"key":"theme","value":"Bad Theme"}`,
		`{"key":"lang","value":"de; Path=/"}`,
		`{"key":"decks.view","value":"No Spaces"}`,
	} {
		if w := b.putJSON(base+"/api/me/settings", body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, w.Code)
		}
	}
}
