package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dmikalova/login/internal/sns"
)

const hookTopic = "arn:aws:sns:us-west-2:123456789012:support-inbox"

// TestHookRefusesJunk checks that a stranger cannot push messages through
// the SNS hook: an unsigned message gets 403, the hook is only on the admin
// host, and a flood gets 429.
func TestHookRefusesJunk(t *testing.T) {
	h := newHarness(t)

	hits, notified := 0, 0
	verifier := (&sns.Verifier{Topics: []string{hookTopic}}).Handler(
		func(context.Context, sns.Message) { notified++ },
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	h.srv.o.Hook = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		verifier.ServeHTTP(w, r)
	})
	handler := h.srv.Handler()

	junk := `{"Type":"Notification","MessageId":"1","TopicArn":"` + hookTopic +
		`","Message":"spam","Timestamp":"2026-12-03T12:00:00Z",` +
		`"SignatureVersion":"2","Signature":"AAAA",` +
		`"SigningCertURL":"https://evil.example/cert.pem"}`

	post := func(target string) int {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(junk))
		r.Header.Set("Content-Type", "text/plain")

		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)

		return w.Code
	}

	if code := post("https://admin.keyforge.cards/hooks/sns"); code != http.StatusForbidden {
		t.Fatalf("unsigned message: %d, want 403", code)
	}

	post(base + "/hooks/sns")

	if hits != 1 {
		t.Fatalf("hook got %d requests, want 1: it is on the login host", hits)
	}

	limited := false

	for range 40 {
		if post("https://admin.keyforge.cards/hooks/sns") == http.StatusTooManyRequests {
			limited = true

			break
		}
	}

	if !limited {
		t.Fatal("a flood of posts got no 429")
	}

	if notified != 0 {
		t.Fatalf("junk reached the notifier %d times", notified)
	}
}
