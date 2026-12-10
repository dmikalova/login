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
	"github.com/dmikalova/login/internal/store"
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

const itemURL = "https://admin.keyforge.cards/inbox/"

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

func setup(t *testing.T) (*Inbox, *store.Memory, *[]posted) {
	t.Helper()

	var got []posted

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p posted
		_ = json.NewDecoder(r.Body).Decode(&p)
		got = append(got, p)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	mem := store.NewMemory()
	b := New(mem, srv.URL, itemURL, slog.New(slog.DiscardHandler))
	b.Now = func() time.Time { return time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC) }

	return b, mem, &got
}

func items(t *testing.T, mem *store.Memory) []store.InboxItem {
	t.Helper()

	out, err := mem.InboxItems(context.Background(), store.InboxAll, 100)
	if err != nil {
		t.Fatal(err)
	}

	return out
}

// TestReceived checks that an email is stored in full and that the notice
// has only the subject and the link: no body and no address.
func TestReceived(t *testing.T) {
	b, mem, got := setup(t)
	b.SES(context.Background(), received("PASS", "PASS", rawEmail))

	all := items(t, mem)
	if len(all) != 1 {
		t.Fatalf("items %d", len(all))
	}

	it := all[0]
	if it.Kind != store.InboxEmail || it.Title != "Help @everyone" ||
		it.Body != "My deck is missing café cards." || len(it.Fields) != 3 ||
		it.Fields[0].Value != "Ada <ada@example.com>" || it.Fields[2].Value != "support/abc123" {
		t.Fatalf("item %+v", it)
	}

	if len(*got) != 1 {
		t.Fatalf("posts %d", len(*got))
	}

	p := (*got)[0]
	if mentions, ok := p.AllowedMentions["parse"]; !ok || len(mentions) != 0 {
		t.Fatalf("mentions must be off: %v", p.AllowedMentions)
	}

	e := p.Embeds[0]
	if e.Title != "📨 New email #1" || e.URL != itemURL+"1" || e.Color != colorMail ||
		!strings.Contains(e.Description, "Help") {
		t.Fatalf("embed %+v", e)
	}

	if strings.Contains(e.Description, "ada@") || strings.Contains(e.Description, "café") {
		t.Fatalf("the notice holds the address or the body: %q", e.Description)
	}
}

func TestDMARCFail(t *testing.T) {
	b, mem, _ := setup(t)
	b.SES(context.Background(), received("PASS", "FAIL", rawEmail))

	it := items(t, mem)[0]
	if len(it.Fields) != 4 || it.Fields[3].Name != "DMARC" {
		t.Fatalf("item %+v", it)
	}
}

func TestDrops(t *testing.T) {
	b, mem, got := setup(t)
	ctx := context.Background()

	b.SES(ctx, received("FAIL", "PASS", rawEmail))
	b.SES(ctx, sns.Message{Message: "not json"})
	b.SES(ctx, sns.Message{Message: `{"notificationType":"AmazonSnsSubscriptionSucceeded"}`})

	if len(*got) != 0 || len(items(t, mem)) != 0 {
		t.Fatalf("kept %d drops, posted %d", len(items(t, mem)), len(*got))
	}
}

// TestRateLimit checks that the limit stops the notices, not the items.
func TestRateLimit(t *testing.T) {
	b, mem, got := setup(t)

	for range rateBurst + 5 {
		b.SES(context.Background(), received("PASS", "PASS", rawEmail))
	}

	if len(*got) != rateBurst {
		t.Fatalf("posts %d, want %d", len(*got), rateBurst)
	}

	if n := len(items(t, mem)); n != rateBurst+5 {
		t.Fatalf("items %d, want %d", n, rateBurst+5)
	}
}

// TestNoWebhook checks that the inbox keeps the items with no Discord.
func TestNoWebhook(t *testing.T) {
	b, mem, got := setup(t)
	b.WebhookURL = ""
	b.SES(context.Background(), received("PASS", "PASS", rawEmail))

	if len(*got) != 0 || len(items(t, mem)) != 1 {
		t.Fatalf("posts %d, items %d", len(*got), len(items(t, mem)))
	}
}

func TestBounceMasked(t *testing.T) {
	b, mem, got := setup(t)
	b.SES(
		context.Background(),
		sns.Message{Message: `{"eventType":"Bounce","bounce":{"bounceType":"Permanent",` +
			`"bouncedRecipients":[{"emailAddress":"ada@example.com"}]}}`},
	)
	b.SES(context.Background(), sns.Message{Message: `{"eventType":"Complaint","complaint":{` +
		`"complainedRecipients":[{"emailAddress":"bob@example.com"}]}}`})

	if len(*got) != 2 {
		t.Fatalf("posts %d", len(*got))
	}

	for _, it := range items(t, mem) {
		if strings.Contains(it.Body, "ada@") || strings.Contains(it.Body, "bob@") ||
			!strings.Contains(it.Body, "***@example.com") {
			t.Fatalf("address not masked: %q", it.Body)
		}
	}

	if k := (*got)[0].Embeds[0].Title; k != "↩️ Login email bounced #1" {
		t.Fatalf("bounce notice %q", k)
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
