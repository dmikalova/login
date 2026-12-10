package mail

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dmikalova/login/internal/auth"
)

const stsResponse = `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<AssumeRoleWithWebIdentityResult><Credentials>
<AccessKeyId>ASIATEST</AccessKeyId><SecretAccessKey>secret</SecretAccessKey>
<SessionToken>session-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>
</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`

const roleARN = "arn:aws:iam::000000000000:role/login-ses"

// fakeAWS serves STS AssumeRoleWithWebIdentity and SES SendEmail.
type fakeAWS struct {
	t       *testing.T
	fail    bool
	assumes int
	body    map[string]any
}

func (f *fakeAWS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		f.assume(w, r)

		return
	}

	if r.Header.Get("X-Amz-Security-Token") != "session-token" ||
		!strings.Contains(r.Header.Get("Authorization"), "Credential=ASIATEST/") {
		f.t.Error("SES request not signed with the role credentials")
	}

	_ = json.NewDecoder(r.Body).Decode(&f.body)

	if f.fail {
		w.Header().Set("X-Amzn-ErrorType", "MessageRejected")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"message":"rejected ada@example.com"}`)

		return
	}

	_, _ = io.WriteString(w, `{"MessageId":"m-1"}`)
}

func (f *fakeAWS) assume(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		f.t.Fatal(err)
	}

	if r.Form.Get("Action") != "AssumeRoleWithWebIdentity" || r.Form.Get("RoleArn") != roleARN ||
		r.Form.Get(
			"WebIdentityToken",
		) != "id-token" || r.Form.Get("RoleSessionName") != sessionName {
		f.t.Errorf("assume form %v", r.Form)
	}

	f.assumes++

	w.Header().Set("Content-Type", "text/xml")
	_, _ = io.WriteString(w, stsResponse)
}

func TestSend(t *testing.T) {
	fake := &fakeAWS{t: t}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	s, err := New(Config{
		RoleARN: roleARN, Region: "us-west-2", Endpoint: srv.URL,
		From: "keyforge.cards <login@mail.keyforge.cards>", ConfigurationSet: "login",
		Token: func(context.Context) (string, error) { return "id-token", nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	msg := auth.Message{To: "ada@example.com", Subject: "s", Text: "t", HTML: "<p>h</p>"}
	if err := s.Send(context.Background(), msg); err != nil {
		t.Fatal(err)
	}

	if fake.body["FromEmailAddress"] != "keyforge.cards <login@mail.keyforge.cards>" ||
		fake.body["ConfigurationSetName"] != "login" {
		t.Fatalf("body %v", fake.body)
	}

	fake.fail = true

	err = s.Send(context.Background(), msg)
	if err == nil || strings.Contains(err.Error(), "ada@example.com") {
		t.Fatalf("the error must not hold the address: %v", err)
	}

	if fake.assumes != 1 {
		t.Fatalf("assumed the role %d times, want 1: the credentials are cached", fake.assumes)
	}
}

func TestSendTokenError(t *testing.T) {
	fake := &fakeAWS{t: t}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	s, err := New(Config{
		RoleARN:  roleARN,
		Region:   "us-west-2",
		Endpoint: srv.URL,
		From:     "login@mail.keyforge.cards",
		Token:    func(context.Context) (string, error) { return "", errors.New("no metadata server") },
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Send(context.Background(), auth.Message{To: "ada@example.com"}); err == nil {
		t.Fatal("sent without credentials")
	}

	if fake.assumes != 0 {
		t.Fatal("assumed the role without a token")
	}
}

func TestNewNeedsConfig(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
}

func TestFetchToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			w.WriteHeader(http.StatusForbidden)

			return
		}

		_, _ = io.WriteString(w, "id-token\n")
	}))
	t.Cleanup(srv.Close)

	tok, err := fetchToken(context.Background(), srv.Client(), srv.URL)
	if err != nil || tok != "id-token" {
		t.Fatalf("token %q, %v", tok, err)
	}

	if _, err := fetchToken(
		context.Background(),
		srv.Client(),
		srv.URL+"/missing\x7f",
	); err == nil {
		t.Fatal("bad URL accepted")
	}
}

func TestFetchTokenErrors(t *testing.T) {
	status := http.StatusInternalServerError
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	if _, err := fetchToken(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("server error accepted")
	}

	status = http.StatusOK

	if _, err := fetchToken(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("empty token accepted")
	}
}

func TestMetadataURL(t *testing.T) {
	if !strings.Contains(metadataIdentityURL, "audience=sts.amazonaws.com") ||
		!strings.HasSuffix(metadataIdentityURL, "format=full") {
		t.Fatal(metadataIdentityURL)
	}
}
