package discordroles

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAPIRateLimit checks a short rate limit, which the request waits out
// once, and a Cloudflare block, which has no JSON body.
func TestAPIRateLimit(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++

		switch {
		case r.URL.Path == "/blocked":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(
				w,
				"<html>\n<title>Error 1015</title> You are being rate limited</html>",
			)
		case calls == 1:
			w.Header().Set("X-RateLimit-Scope", "user")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(
				w,
				`{"message":"You are being rate limited.","retry_after":0.01,"global":false}`,
			)
		default:
			_, _ = io.WriteString(w, `[{"id":"1","name":"Test"}]`)
		}
	}))
	t.Cleanup(srv.Close)

	a := &API{Token: "t", BaseURL: srv.URL, HTTP: srv.Client()}

	var gs []Guild
	if _, err := a.get(context.Background(), "/users/@me/guilds", &gs); err != nil ||
		len(gs) != 1 || calls != 2 {
		t.Fatalf("after a short rate limit: %v %+v, %d calls", err, gs, calls)
	}

	_, err := a.get(context.Background(), "/blocked", &gs)
	if err == nil || !strings.Contains(err.Error(), "Cloudflare") ||
		!strings.Contains(err.Error(), "Error 1015") {
		t.Errorf("a Cloudflare block: %v", err)
	}
}
