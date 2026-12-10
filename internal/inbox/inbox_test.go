package inbox

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dmikalova/login/internal/sns"
)

const rawEmail = "From: Ada <ada@example.com>\r\n" +
	"To: support@keyforge.cards\r\n" +
	"Subject: Help @everyone\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/alternative; boundary=b1\r\n" +
	"\r\n" +
	"--b1\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Content-Transfer-Encoding: quoted-printable\r\n" +
	"\r\n" +
	"My deck is missing caf=C3=A9 cards.\r\n" +
	"--b1\r\n" +
	"Content-Type: text/html\r\n" +
	"\r\n" +
	"<p>My deck</p>\r\n" +
	"--b1--\r\n"

type posted struct {
	Username        string           `json:"username"`
	Embeds          []embed          `json:"embeds"`
	AllowedMentions map[string][]any `json:"allowed_mentions"`
}

func received(spam, dmarc string, content string) sns.Message {
	ev := map[string]any{
		"notificationType": "Received",
		"mail": map[string]any{
			"messageId": "abc123",
			"commonHeaders": map[string]any{
				"from": []string{"Ada <ada@example.com>"}, "to": []string{"support@keyforge.cards"},
				"subject": "Help @everyone",
			},
		},
		"receipt": map[string]any{
			"spamVerdict": map[string]string{
				"status": spam,
			},
			"virusVerdict": map[string]string{"status": "PASS"},
			"dmarcVerdict": map[string]string{"status": dmarc},
		},
		"content": content,
	}
	b, _ := json.Marshal(ev)

	return sns.Message{Type: sns.TypeNotification, Message: string(b)}
}

func setup(t *testing.T) (*Notifier, *[]posted) {
	t.Helper()

	var got []posted

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p posted
		_ = json.NewDecoder(r.Body).Decode(&p)
		got = append(got, p)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	n := New(srv.URL, slog.New(slog.DiscardHandler))
	n.Now = func() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) }

	return n, &got
}

func TestReceived(t *testing.T) {
	n, got := setup(t)
	n.Notify(context.Background(), received("PASS", "PASS", rawEmail))

	if len(*got) != 1 {
		t.Fatalf("posts %d", len(*got))
	}

	p := (*got)[0]
	if mentions, ok := p.AllowedMentions["parse"]; !ok || len(mentions) != 0 {
		t.Fatalf("mentions must be off: %v", p.AllowedMentions)
	}

	e := p.Embeds[0]
	if !strings.Contains(e.Title, "Help") || e.Description != "My deck is missing café cards." ||
		e.Footer == nil || e.Footer.Text != "S3 key support/abc123" || e.Color != colorMail {
		t.Fatalf("embed %+v", e)
	}
}

func TestDMARCFail(t *testing.T) {
	n, got := setup(t)
	n.Notify(context.Background(), received("PASS", "FAIL", rawEmail))

	e := (*got)[0].Embeds[0]
	if e.Color != colorWarn || len(e.Fields) != 3 {
		t.Fatalf("embed %+v", e)
	}
}

func TestDrops(t *testing.T) {
	n, got := setup(t)
	ctx := context.Background()

	n.Notify(ctx, received("FAIL", "PASS", rawEmail))
	n.Notify(ctx, sns.Message{Message: "not json"})
	n.Notify(ctx, sns.Message{Message: `{"notificationType":"AmazonSnsSubscriptionSucceeded"}`})

	if len(*got) != 0 {
		t.Fatalf("posted %d drops", len(*got))
	}
}

func TestRateLimit(t *testing.T) {
	n, got := setup(t)

	for range rateBurst + 5 {
		n.Notify(context.Background(), received("PASS", "PASS", rawEmail))
	}

	if len(*got) != rateBurst {
		t.Fatalf("posts %d, want %d", len(*got), rateBurst)
	}
}

func TestBounceMasked(t *testing.T) {
	n, got := setup(t)
	n.Notify(
		context.Background(),
		sns.Message{Message: `{"eventType":"Bounce","bounce":{"bounceType":"Permanent",` +
			`"bouncedRecipients":[{"emailAddress":"ada@example.com"}]}}`},
	)
	n.Notify(context.Background(), sns.Message{Message: `{"eventType":"Complaint","complaint":{` +
		`"complainedRecipients":[{"emailAddress":"bob@example.com"}]}}`})

	if len(*got) != 2 {
		t.Fatalf("posts %d", len(*got))
	}

	for _, p := range *got {
		d := p.Embeds[0].Description
		if strings.Contains(d, "ada@") || strings.Contains(d, "bob@") ||
			!strings.Contains(d, "***@example.com") {
			t.Fatalf("address not masked: %q", d)
		}
	}
}

func TestSnippet(t *testing.T) {
	cases := map[string]string{
		"": "(no content: the email was too large for SNS; it is in S3)",
		"Subject: x\r\nContent-Type: text/html\r\n\r\n<style>p{}</style><p>Hi <b>there</b></p>": "Hi there",
		"Subject: x\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVs\r\nbG8=\r\n":               "Hello",
		"not an email": "(the email could not be read; it is in S3)",
	}

	for raw, want := range cases {
		if got := snippet(raw); got != want {
			t.Errorf("snippet(%q) = %q, want %q", raw, got, want)
		}
	}

	if got := clip(strings.Repeat("é", 10), 5); got != "éééé…" {
		t.Errorf("clip %q", got)
	}
}
