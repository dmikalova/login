package sns

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	topic   = "arn:aws:sns:us-west-2:000000000000:support-inbox"
	certURL = "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-test.pem"
	subURL  = "https://sns.us-west-2.amazonaws.com/?Action=ConfirmSubscription&Token=t"
)

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// fakeAWS answers the certificate and the confirmation URL.
type fakeAWS struct {
	certPEM  []byte
	confirms atomic.Int32
	fetches  atomic.Int32
	hosts    []string
}

func (f *fakeAWS) RoundTrip(r *http.Request) (*http.Response, error) {
	f.hosts = append(f.hosts, r.URL.Host)

	body := ""

	switch {
	case strings.HasSuffix(r.URL.Path, ".pem"):
		f.fetches.Add(1)
		body = string(f.certPEM)
	case r.URL.Query().Get("Action") == "ConfirmSubscription":
		f.confirms.Add(1)
		body = "<ConfirmSubscriptionResponse/>"
	default:
		return &http.Response{
			StatusCode: http.StatusNotFound,
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	}

	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(body)),
	}, nil
}

func newKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sns.amazonaws.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func sign(t *testing.T, key *rsa.PrivateKey, m Message) Message {
	t.Helper()

	m.SignatureVersion = signatureVersion2
	if m.SigningCertURL == "" {
		m.SigningCertURL = certURL
	}

	text, err := canonical(m)
	if err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte(text))

	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}

	m.Signature = base64.StdEncoding.EncodeToString(sig)

	return m
}

func notification(id string) Message {
	return Message{
		Type:      TypeNotification,
		MessageID: id,
		TopicArn:  topic,
		Subject:   "Amazon SES Email Receipt Notification",
		Message:   `{"notificationType":"Received"}`,
		Timestamp: now.Add(-time.Minute).Format(time.RFC3339),
	}
}

func setup(t *testing.T) (*Verifier, *rsa.PrivateKey, *fakeAWS) {
	t.Helper()

	key, certPEM := newKey(t)
	aws := &fakeAWS{certPEM: certPEM}
	v := &Verifier{
		Topics: []string{topic},
		HTTP:   &http.Client{Transport: aws},
		Now:    func() time.Time { return now },
	}

	return v, key, aws
}

func TestVerifyAccepts(t *testing.T) {
	v, key, aws := setup(t)
	ctx := context.Background()

	if err := v.Verify(ctx, sign(t, key, notification("m-1"))); err != nil {
		t.Fatal(err)
	}

	if err := v.Verify(ctx, sign(t, key, notification("m-2"))); err != nil {
		t.Fatal(err)
	}

	if aws.fetches.Load() != 1 {
		t.Fatalf("fetched the certificate %d times, want 1 (cached)", aws.fetches.Load())
	}

	noSubject := notification("m-3")
	noSubject.Subject = ""

	if err := v.Verify(ctx, sign(t, key, noSubject)); err != nil {
		t.Fatalf("no subject: %v", err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	v, key, aws := setup(t)
	other, _ := newKey(t)
	ctx := context.Background()

	tampered := sign(t, key, notification("t-1"))
	tampered.Message = `{"notificationType":"Received","junk":true}`

	wrongKey := sign(t, other, notification("t-2"))

	otherTopic := notification("t-3")
	otherTopic.TopicArn = "arn:aws:sns:us-west-2:111111111111:support-inbox"

	httpCert := notification("t-4")
	httpCert.SigningCertURL = "http://sns.us-west-2.amazonaws.com/x.pem"

	evilHost := notification("t-5")
	evilHost.SigningCertURL = "https://sns.us-west-2.amazonaws.com.evil.example/x.pem"

	otherRegion := notification("t-6")
	otherRegion.SigningCertURL = "https://sns.us-east-1.amazonaws.com/x.pem"

	stale := notification("t-7")
	stale.Timestamp = now.Add(-2 * time.Hour).Format(time.RFC3339)

	future := notification("t-8")
	future.Timestamp = now.Add(time.Hour).Format(time.RFC3339)

	v1 := sign(t, key, notification("t-9"))
	v1.SignatureVersion = "1"

	badType := notification("t-10")
	badType.Type = "Junk"

	cases := []struct {
		name string
		m    Message
		want error
	}{
		{"tampered", tampered, ErrSignature},
		{"wrong key", wrongKey, ErrSignature},
		{"other topic", sign(t, key, otherTopic), ErrTopic},
		{"http cert", sign(t, key, httpCert), ErrCertURL},
		{"evil host", sign(t, key, evilHost), ErrCertURL},
		{"other region", sign(t, key, otherRegion), ErrCertURL},
		{"stale", sign(t, key, stale), ErrStale},
		{"future", sign(t, key, future), ErrStale},
		{"version 1", v1, ErrVersion},
		{"unsigned", notification("t-11"), ErrVersion},
	}

	for _, c := range cases {
		if err := v.Verify(ctx, c.m); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}

	badType.SignatureVersion = signatureVersion2
	badType.SigningCertURL = certURL

	if err := v.Verify(ctx, badType); !errors.Is(err, ErrType) {
		t.Errorf("bad type: %v", err)
	}

	for _, h := range aws.hosts {
		if h != "sns.us-west-2.amazonaws.com" {
			t.Errorf("fetched from %s", h)
		}
	}
}

func TestVerifyReplay(t *testing.T) {
	v, key, _ := setup(t)
	m := sign(t, key, notification("r-1"))

	if err := v.Verify(context.Background(), m); err != nil {
		t.Fatal(err)
	}

	if err := v.Verify(context.Background(), m); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
}

func TestHandler(t *testing.T) {
	v, key, aws := setup(t)

	var got []Message

	h := v.Handler(
		func(_ context.Context, m Message) { got = append(got, m) },
		slog.New(slog.DiscardHandler),
	)

	post := func(m any) int {
		b, _ := json.Marshal(m)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/hooks/sns", bytes.NewReader(b)))

		return rec.Code
	}

	sub := sign(t, key, Message{
		Type: TypeSubscribe, MessageID: "s-1", TopicArn: topic, Token: "t", Message: "confirm",
		SubscribeURL: subURL, Timestamp: now.Format(time.RFC3339),
	})
	if code := post(sub); code != http.StatusNoContent || aws.confirms.Load() != 1 {
		t.Fatalf("subscribe: %d, confirms %d", code, aws.confirms.Load())
	}

	evilSub := sign(t, key, Message{
		Type: TypeSubscribe, MessageID: "s-2", TopicArn: topic, Token: "t", Message: "confirm",
		SubscribeURL: "https://evil.example/confirm", Timestamp: now.Format(time.RFC3339),
	})
	if code := post(evilSub); code != http.StatusBadGateway || aws.confirms.Load() != 1 {
		t.Fatalf("evil subscribe URL: %d, confirms %d", code, aws.confirms.Load())
	}

	if code := post(
		sign(t, key, notification("h-1")),
	); code != http.StatusNoContent ||
		len(got) != 1 {
		t.Fatalf("notification: %d, %d", code, len(got))
	}

	if code := post(notification("h-2")); code != http.StatusForbidden || len(got) != 1 {
		t.Fatalf("unsigned: %d, %d", code, len(got))
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/hooks/sns", strings.NewReader("junk")))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("junk: %d", rec.Code)
	}

	big := strings.NewReader(`{"Message":"` + strings.Repeat("a", MaxBody) + `"}`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/hooks/sns", big))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("too big: %d", rec.Code)
	}
}
