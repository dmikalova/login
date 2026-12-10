package inbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"strings"

	"github.com/dmikalova/login/internal/sns"
	"github.com/dmikalova/login/internal/store"
)

// The limits of an email item.
const (
	maxEmailTitle = 300
	maxEmailBody  = 20000
	maxField      = 1000
	maxPart       = 1 << 20
	maxDepth      = 4
)

// The SES notification, with only the fields that the item keeps.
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

// SES handles one verified SNS notification from SES. It never fails the
// delivery: SNS must not retry a message that the inbox cannot keep.
func (b *Inbox) SES(ctx context.Context, m sns.Message) {
	var ev sesEvent
	if err := json.Unmarshal([]byte(m.Message), &ev); err != nil {
		b.Log.Warn("inbox: not an SES notification", "topic", m.TopicArn)

		return
	}

	it, ok := b.sesItem(ev)
	if !ok {
		return
	}

	if _, err := b.Add(ctx, it); err != nil {
		b.Log.Error("inbox: SES item not stored (the raw email is in S3)",
			"err", err, "id", ev.Mail.MessageID)
	}
}

// sesItem builds the item of an SES event. It reports false for an event
// to drop.
func (b *Inbox) sesItem(ev sesEvent) (store.InboxItem, bool) {
	h := ev.Mail.CommonHeaders

	switch {
	case ev.NotificationType == "Received":
		if ev.Receipt.Spam.Status == "FAIL" || ev.Receipt.Virus.Status == "FAIL" {
			b.Log.Info(
				"inbox: spam or virus, dropped (the raw email is in S3)",
				"id",
				ev.Mail.MessageID,
			)

			return store.InboxItem{}, false
		}

		it := store.InboxItem{
			Kind:  store.InboxEmail,
			Title: clip(orNone(h.Subject, "(no subject)"), maxEmailTitle),
			Body:  clip(snippet(ev.Content), maxEmailBody),
			Fields: []store.InboxField{
				{Name: "From", Value: clip(strings.Join(h.From, ", "), maxField)},
				{Name: "To", Value: clip(strings.Join(h.To, ", "), maxField)},
				{Name: "S3 key", Value: "support/" + ev.Mail.MessageID},
			},
		}

		if ev.Receipt.DMARC.Status == "FAIL" {
			it.Fields = append(it.Fields, store.InboxField{
				Name: "DMARC", Value: "FAIL: the From address may be forged",
			})
		}

		return it, true
	case ev.EventType == "Bounce" || ev.NotificationType == "Bounce":
		return store.InboxItem{
			Kind:  store.InboxBounce,
			Title: "Login email bounced (" + orNone(ev.Bounce.BounceType, "unknown") + ")",
			Body:  "To " + masked(ev.Bounce.Recipients) + ". SES suppresses the address.",
		}, true
	case ev.EventType == "Complaint" || ev.NotificationType == "Complaint":
		return store.InboxItem{
			Kind:  store.InboxComplaint,
			Title: "Login email marked as spam",
			Body:  "By " + masked(ev.Complaint.Recipients) + ". SES suppresses the address.",
		}, true
	case ev.EventType != "":
		return store.InboxItem{
			Kind:  store.InboxEvent,
			Title: "SES event: " + clip(ev.EventType, maxTitle),
		}, true
	default:
		b.Log.Info("inbox: ignored", "type", ev.NotificationType)

		return store.InboxItem{}, false
	}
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
