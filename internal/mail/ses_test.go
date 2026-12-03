package mail

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"

	"github.com/dmikalova/login/internal/auth"
)

func TestSend(t *testing.T) {
	var body map[string]any

	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256") {
			t.Error("request not signed")
		}

		_ = json.NewDecoder(r.Body).Decode(&body)

		if fail {
			w.Header().Set("X-Amzn-ErrorType", "MessageRejected")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"message":"rejected ada@example.com"}`)

			return
		}

		_, _ = io.WriteString(w, `{"MessageId":"m-1"}`)
	}))
	t.Cleanup(srv.Close)

	s, err := New(Config{AccessKeyID: "AKID", SecretAccessKey: "secret", Region: "us-west-2",
		From: "keyforge.cards <login@mail.keyforge.cards>", ConfigurationSet: "login"})
	if err != nil {
		t.Fatal(err)
	}

	s.client = sesv2.New(
		s.client.Options(),
		func(o *sesv2.Options) { o.BaseEndpoint = aws.String(srv.URL) },
	)

	msg := auth.Message{To: "ada@example.com", Subject: "s", Text: "t", HTML: "<p>h</p>"}
	if err := s.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}

	if body["FromEmailAddress"] != "keyforge.cards <login@mail.keyforge.cards>" ||
		body["ConfigurationSetName"] != "login" {
		t.Fatalf("body %v", body)
	}

	fail = true

	err = s.Send(context.Background(), msg)
	if err == nil || strings.Contains(err.Error(), "ada@example.com") {
		t.Fatalf("the error must not hold the address: %v", err)
	}
}

func TestNewNeedsConfig(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
}
