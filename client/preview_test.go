package client

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPreviewBotIsNoNavigation(t *testing.T) {
	cases := []struct {
		ua   string
		want bool
	}{
		{"Mozilla/5.0 (Macintosh) Chrome/131.0", true},
		{"Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", false},
		{"Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", false},
		{"facebookexternalhit/1.1", false},
	}

	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/private", nil)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("User-Agent", tc.ua)

		if got := IsNavigation(r); got != tc.want {
			t.Errorf("%q: navigation %v, want %v", tc.ua, got, tc.want)
		}
	}
}
