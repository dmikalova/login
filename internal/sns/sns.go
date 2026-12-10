// Package sns receives Amazon SNS HTTPS deliveries and accepts only signed
// messages from the allowed topics.
//
// A request is accepted only if every check passes:
//   - the body is a JSON SNS message of at most MaxBody bytes;
//   - its TopicArn is in the allowlist;
//   - its SigningCertURL is https://sns.<region of the topic>.amazonaws.com/*.pem;
//   - its SignatureVersion is 2 (RSA with SHA-256), and the signature over
//     the canonical fields verifies with that certificate;
//   - its Timestamp is less than MaxAge old;
//   - its MessageId was not seen before.
//
// So a stranger who posts to the endpoint cannot get a message through: they
// cannot sign for an AWS certificate. A subscription confirmation visits its
// SubscribeURL only after the same checks, and only on the same SNS host.
package sns

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Limits of a delivery.
const (
	// MaxBody is the largest body read. SNS messages are at most 256 KiB.
	MaxBody = 300 << 10
	// MaxAge is the oldest Timestamp accepted. SNS retries for less.
	MaxAge = time.Hour
	// maxSkew allows a Timestamp a little in the future.
	maxSkew = 5 * time.Minute
	// maxCert is the largest certificate read.
	maxCert = 16 << 10
	// maxCerts bounds the certificate cache.
	maxCerts = 16
	// maxSeen bounds the replay cache.
	maxSeen = 10000
	// fetchTimeout bounds a certificate fetch and a confirmation.
	fetchTimeout = 10 * time.Second
)

// Message types.
const (
	TypeNotification  = "Notification"
	TypeSubscribe     = "SubscriptionConfirmation"
	TypeUnsubscribe   = "UnsubscribeConfirmation"
	signatureVersion2 = "2"
)

// Message is an SNS HTTPS delivery.
type Message struct {
	Type             string `json:"Type"`
	MessageID        string `json:"MessageId"`
	Token            string `json:"Token"`
	TopicArn         string `json:"TopicArn"`
	Subject          string `json:"Subject"`
	Message          string `json:"Message"`
	Timestamp        string `json:"Timestamp"`
	SignatureVersion string `json:"SignatureVersion"`
	Signature        string `json:"Signature"`
	SigningCertURL   string `json:"SigningCertURL"`
	SubscribeURL     string `json:"SubscribeURL"`
}

// Errors of Verify. The handler logs them and answers 403.
var (
	ErrTopic     = errors.New("sns: topic not allowed")
	ErrType      = errors.New("sns: unknown message type")
	ErrVersion   = errors.New("sns: signature version not 2")
	ErrCertURL   = errors.New("sns: certificate URL not on the SNS host of the topic")
	ErrSignature = errors.New("sns: signature does not verify")
	ErrStale     = errors.New("sns: timestamp too old or in the future")
	ErrReplay    = errors.New("sns: message seen before")
)

// Verifier checks SNS messages.
type Verifier struct {
	// Topics are the allowed topic ARNs.
	Topics []string
	// HTTP fetches certificates and confirms subscriptions. Nil gets a
	// client with a timeout.
	HTTP *http.Client
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	mu    sync.Mutex
	certs map[string]*x509.Certificate
	seen  map[string]time.Time
}

// Verify checks a message. It returns nil only for a message that passes
// every check in the package comment.
func (v *Verifier) Verify(ctx context.Context, m Message) error {
	region, ok := v.topicRegion(m.TopicArn)
	if !ok {
		return ErrTopic
	}

	if m.SignatureVersion != signatureVersion2 {
		return ErrVersion
	}

	if !onSNSHost(m.SigningCertURL, region) || !strings.HasSuffix(m.SigningCertURL, ".pem") {
		return ErrCertURL
	}

	text, err := canonical(m)
	if err != nil {
		return err
	}

	now := v.now()

	ts, err := time.Parse(time.RFC3339, m.Timestamp)
	if err != nil || now.Sub(ts) > MaxAge || ts.Sub(now) > maxSkew {
		return ErrStale
	}

	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil {
		return ErrSignature
	}

	cert, err := v.cert(ctx, m.SigningCertURL)
	if err != nil {
		return err
	}

	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return ErrSignature
	}

	sum := sha256.Sum256([]byte(text))
	if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
		return ErrSignature
	}

	if !v.firstSeen(m.MessageID, now) {
		return ErrReplay
	}

	return nil
}

// Confirm visits the SubscribeURL of a verified confirmation.
func (v *Verifier) Confirm(ctx context.Context, m Message) error {
	region, ok := v.topicRegion(m.TopicArn)
	if !ok || !onSNSHost(m.SubscribeURL, region) {
		return ErrCertURL
	}

	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.SubscribeURL, nil)
	if err != nil {
		return fmt.Errorf("sns: confirm request: %w", err)
	}

	res, err := v.client().Do(req)
	if err != nil {
		return fmt.Errorf("sns: confirm: %w", err)
	}
	defer func() { _ = res.Body.Close() }()

	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxCert))

	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("sns: confirm status %d", res.StatusCode)
	}

	return nil
}

// Handler serves the SNS endpoint. It confirms subscriptions of the allowed
// topics and gives each verified notification to notify.
func (v *Verifier) Handler(notify func(context.Context, Message), log *slog.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m Message

		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody))
		if err := dec.Decode(&m); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)

			return
		}

		if err := v.Verify(r.Context(), m); err != nil {
			log.Warn("sns: refused", "err", err, "type", m.Type)
			http.Error(w, "forbidden", http.StatusForbidden)

			return
		}

		switch m.Type {
		case TypeSubscribe:
			if err := v.Confirm(r.Context(), m); err != nil {
				log.Error("sns: confirm failed", "err", err, "topic", m.TopicArn)
				http.Error(w, "confirm failed", http.StatusBadGateway)

				return
			}

			log.Info("sns: subscription confirmed", "topic", m.TopicArn)
		case TypeNotification:
			notify(r.Context(), m)
		default:
			log.Info("sns: unsubscribed", "topic", m.TopicArn)
		}

		w.WriteHeader(http.StatusNoContent)
	})
}

// canonical is the string that SNS signs.
func canonical(m Message) (string, error) {
	var keys []string

	switch m.Type {
	case TypeNotification:
		keys = []string{"Message", "MessageId"}
		if m.Subject != "" {
			keys = append(keys, "Subject")
		}

		keys = append(keys, "Timestamp", "TopicArn", "Type")
	case TypeSubscribe, TypeUnsubscribe:
		keys = []string{
			"Message",
			"MessageId",
			"SubscribeURL",
			"Timestamp",
			"Token",
			"TopicArn",
			"Type",
		}
	default:
		return "", ErrType
	}

	values := map[string]string{
		"Message": m.Message, "MessageId": m.MessageID, "Subject": m.Subject,
		"SubscribeURL": m.SubscribeURL, "Timestamp": m.Timestamp, "Token": m.Token,
		"TopicArn": m.TopicArn, "Type": m.Type,
	}

	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "\n" + values[k] + "\n")
	}

	return b.String(), nil
}

// topicRegion returns the region of an allowed topic ARN.
func (v *Verifier) topicRegion(arn string) (string, bool) {
	for _, t := range v.Topics {
		if t == "" || t != arn {
			continue
		}

		// arn:aws:sns:<region>:<account>:<name>
		parts := strings.Split(arn, ":")
		if len(parts) == 6 && parts[2] == "sns" && parts[3] != "" {
			return parts[3], true
		}
	}

	return "", false
}

// onSNSHost reports whether u is an https URL on the SNS host of region.
func onSNSHost(u, region string) bool {
	p, err := url.Parse(u)

	return err == nil && p.Scheme == "https" && p.User == nil && p.Port() == "" &&
		p.Host == "sns."+region+".amazonaws.com"
}

func (v *Verifier) cert(ctx context.Context, u string) (*x509.Certificate, error) {
	v.mu.Lock()
	c, ok := v.certs[u]
	v.mu.Unlock()

	if ok {
		return c, nil
	}

	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("sns: certificate request: %w", err)
	}

	res, err := v.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("sns: certificate: %w", err)
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxCert))
	if err != nil || res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sns: certificate status %d", res.StatusCode)
	}

	block, _ := pem.Decode(body)
	if block == nil {
		return nil, errors.New("sns: certificate is not PEM")
	}

	c, err = x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("sns: certificate: %w", err)
	}

	v.mu.Lock()
	if v.certs == nil || len(v.certs) >= maxCerts {
		v.certs = map[string]*x509.Certificate{}
	}

	v.certs[u] = c
	v.mu.Unlock()

	return c, nil
}

// firstSeen records a message ID and reports whether it is new.
func (v *Verifier) firstSeen(id string, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.seen == nil {
		v.seen = map[string]time.Time{}
	}

	if _, ok := v.seen[id]; ok {
		return false
	}

	if len(v.seen) >= maxSeen {
		for k, t := range v.seen {
			if now.Sub(t) > MaxAge {
				delete(v.seen, k)
			}
		}
	}

	if len(v.seen) < maxSeen {
		v.seen[id] = now
	}

	return true
}

func (v *Verifier) client() *http.Client {
	if v.HTTP != nil {
		return v.HTTP
	}

	return &http.Client{Timeout: fetchTimeout}
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}

	return time.Now()
}
