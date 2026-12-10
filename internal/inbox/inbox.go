// Package inbox turns verified SNS notifications from SES into Discord
// messages: the email to support@keyforge.cards, and the bounces and
// complaints of the login email.
//
// SES saves the raw email to S3 before it publishes to SNS, so a message
// that is dropped here (spam, a virus, the rate limit) is still in S3.
package inbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/dmikalova/mklv-ui/ratelimit"

	"github.com/dmikalova/login/internal/sns"
)

// Limits of a Discord message.
const (
	maxSnippet = 1500
	maxTitle   = 250
	maxField   = 1000
	maxPart    = 1 << 20
	maxDepth   = 4
	postWait   = 10 * time.Second
	// The posts per rateEvery, after a burst of rateBurst.
	rateEvery = 2 * time.Minute
	rateBurst = 20
	rateKey   = "discord"
	colorMail = 0x5865F2
	colorWarn = 0xED4245
)

// Notifier posts SES notifications to a Discord webhook.
type Notifier struct {
	// WebhookURL is the Discord webhook.
	WebhookURL string
	// HTTP posts to Discord. Nil gets a client with a timeout.
	HTTP *http.Client
	Log  *slog.Logger
	Now  func() time.Time

	bucket *ratelimit.Bucket
}

// New returns a Notifier.
func New(webhookURL string, log *slog.Logger) *Notifier {
	return &Notifier{
		WebhookURL: webhookURL,
		Log:        log,
		bucket:     ratelimit.NewBucket(rateEvery, rateBurst),
	}
}

// The SES notification, with only the fields that the message shows.
type sesEvent struct {
	NotificationType string `json:"notificationType"`
	EventType        string `json:"eventType"`
	Mail             struct {
		MessageID     string `json:"messageId"`
		Source        string `json:"source"`
		CommonHeaders struct {
			From    []string `json:"from"`
			To      []string `json:"to"`
			Subject string   `json:"subject"`
		} `json:"commonHeaders"`
	} `json:"mail"`
	Receipt struct {
		Spam  verdict `json:"spamVerdict"`
		Virus verdict `json:"virusVerdict"`
		DMARC verdict `json:"dmarcVerdict"`
	} `json:"receipt"`
	Content string `json:"content"`
	Bounce  struct {
		BounceType string      `json:"bounceType"`
		Recipients []recipient `json:"bouncedRecipients"`
	} `json:"bounce"`
	Complaint struct {
		Recipients []recipient `json:"complainedRecipients"`
	} `json:"complaint"`
}

type verdict struct {
	Status string `json:"status"`
}

type recipient struct {
	EmailAddress string `json:"emailAddress"`
}

type embed struct {
	Title       string  `json:"title,omitempty"`
	Description string  `json:"description,omitempty"`
	Color       int     `json:"color,omitempty"`
	Fields      []field `json:"fields,omitempty"`
	Footer      *footer `json:"footer,omitempty"`
}

type field struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type footer struct {
	Text string `json:"text"`
}

// Notify handles one verified notification. It never fails the delivery:
// SNS must not retry a message that Discord refused.
func (n *Notifier) Notify(ctx context.Context, m sns.Message) {
	var ev sesEvent
	if err := json.Unmarshal([]byte(m.Message), &ev); err != nil {
		n.Log.Warn("inbox: not an SES notification", "topic", m.TopicArn)

		return
	}

	e, ok := n.embed(ev)
	if !ok {
		return
	}

	if !n.bucket.Allow(rateKey, 1, n.now()) {
		n.Log.Warn(
			"inbox: Discord rate limit, dropped (the raw email is in S3)",
			"id",
			ev.Mail.MessageID,
		)

		return
	}

	if err := n.post(ctx, e); err != nil {
		n.Log.Error("inbox: Discord post failed", "err", err, "id", ev.Mail.MessageID)
	}
}

// embed builds the Discord embed. It reports false for a message to drop.
func (n *Notifier) embed(ev sesEvent) (embed, bool) {
	h := ev.Mail.CommonHeaders

	switch {
	case ev.NotificationType == "Received":
		if ev.Receipt.Spam.Status == "FAIL" || ev.Receipt.Virus.Status == "FAIL" {
			n.Log.Info(
				"inbox: spam or virus, dropped (the raw email is in S3)",
				"id",
				ev.Mail.MessageID,
			)

			return embed{}, false
		}

		e := embed{
			Title:       clip("📨 "+orNone(h.Subject, "(no subject)"), maxTitle),
			Description: clip(snippet(ev.Content), maxSnippet),
			Color:       colorMail,
			Fields: []field{
				{Name: "From", Value: clip(strings.Join(h.From, ", "), maxField), Inline: true},
				{Name: "To", Value: clip(strings.Join(h.To, ", "), maxField), Inline: true},
			},
			Footer: &footer{Text: "S3 key support/" + ev.Mail.MessageID},
		}

		if ev.Receipt.DMARC.Status == "FAIL" {
			e.Color = colorWarn
			e.Fields = append(
				e.Fields,
				field{Name: "⚠️ DMARC", Value: "FAIL: the From address may be forged"},
			)
		}

		return e, true
	case ev.EventType == "Bounce" || ev.NotificationType == "Bounce":
		return embed{
			Title:       "↩️ Login email bounced (" + orNone(ev.Bounce.BounceType, "unknown") + ")",
			Description: "To " + masked(ev.Bounce.Recipients) + ". SES suppresses the address.",
			Color:       colorWarn,
		}, true
	case ev.EventType == "Complaint" || ev.NotificationType == "Complaint":
		return embed{
			Title:       "🚫 Login email marked as spam",
			Description: "By " + masked(ev.Complaint.Recipients) + ". SES suppresses the address.",
			Color:       colorWarn,
		}, true
	case ev.EventType != "":
		return embed{Title: "SES event: " + clip(ev.EventType, maxTitle), Color: colorWarn}, true
	default:
		n.Log.Info("inbox: ignored", "type", ev.NotificationType)

		return embed{}, false
	}
}

func (n *Notifier) post(ctx context.Context, e embed) error {
	body, err := json.Marshal(map[string]any{
		"username": "support@keyforge.cards",
		"embeds":   []embed{e},
		// No mention in an email can ping anyone.
		"allowed_mentions": map[string]any{"parse": []string{}},
	})
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, postWait)
	defer cancel()

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		n.WebhookURL,
		bytes.NewReader(body),
	)
	if err != nil {
		return errors.New("bad webhook URL")
	}

	req.Header.Set("Content-Type", "application/json")

	client := n.HTTP
	if client == nil {
		client = &http.Client{Timeout: postWait}
	}

	res, err := client.Do(req)
	if err != nil {
		return errors.New("webhook unreachable")
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode/100 != 2 {
		return fmt.Errorf("webhook status %d", res.StatusCode)
	}

	return nil
}

func (n *Notifier) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}

	return time.Now()
}

// masked shows each address as a***@domain.
func masked(rs []recipient) string {
	out := make([]string, 0, len(rs))

	for _, r := range rs {
		local, domain, ok := strings.Cut(r.EmailAddress, "@")
		if !ok || local == "" {
			out = append(out, "an address")

			continue
		}

		out = append(out, local[:1]+"***@"+domain)
	}

	return orNone(strings.Join(out, ", "), "an address")
}

func orNone(s, none string) string {
	if strings.TrimSpace(s) == "" {
		return none
	}

	return s
}

// clip cuts s to at most n runes.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}

	return string(r[:n-1]) + "…"
}

var (
	tagRe   = regexp.MustCompile(`(?s)<(script|style)[^>]*>.*?</(script|style)>|<[^>]+>`)
	spaceRe = regexp.MustCompile(`[ \t]+`)
	linesRe = regexp.MustCompile(`\n{3,}`)
)

// snippet returns the start of the text of a raw MIME email.
func snippet(raw string) string {
	if raw == "" {
		return "(no content: the email was too large for SNS; it is in S3)"
	}

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return "(the email could not be read; it is in S3)"
	}

	text, html := bodyText(
		msg.Header.Get("Content-Type"),
		msg.Header.Get("Content-Transfer-Encoding"),
		msg.Body,
		0,
	)
	if text == "" && html != "" {
		text = tagRe.ReplaceAllString(html, " ")
	}

	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = spaceRe.ReplaceAllString(text, " ")
	text = linesRe.ReplaceAllString(strings.TrimSpace(text), "\n\n")

	return orNone(text, "(empty)")
}

// bodyText finds the first text/plain and text/html parts.
func bodyText(ctype, encoding string, body io.Reader, depth int) (string, string) {
	mt, params, err := mime.ParseMediaType(orNone(ctype, "text/plain"))
	if err != nil || depth > maxDepth {
		return "", ""
	}

	if strings.HasPrefix(mt, "multipart/") {
		var text, html string

		mr := multipart.NewReader(body, params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}

			t, h := bodyText(
				p.Header.Get("Content-Type"),
				p.Header.Get("Content-Transfer-Encoding"),
				p,
				depth+1,
			)
			if text == "" {
				text = t
			}

			if html == "" {
				html = h
			}

			if text != "" {
				break
			}
		}

		return text, html
	}

	if mt != "text/plain" && mt != "text/html" {
		return "", ""
	}

	b, err := io.ReadAll(io.LimitReader(decode(encoding, body), maxPart))
	if err != nil && len(b) == 0 {
		return "", ""
	}

	if mt == "text/html" {
		return "", string(b)
	}

	return string(b), ""
}

func decode(encoding string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		// The decoder skips the line breaks of the body.
		return base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	default:
		return r
	}
}
