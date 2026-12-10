// Package mail sends the sign-in emails through Amazon SES (API v2).
//
// The service has no AWS key. It asks the Cloud Run metadata server for a
// Google ID token of its service account, and AWS STS trades that token for
// short-lived credentials of an IAM role that may only send the login email
// (infrastructure ADR 0011).
package mail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	"github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/dmikalova/login/internal/auth"
)

// Audience is the audience of the Google ID token. The trust policy of the
// AWS role checks it.
const Audience = "sts.amazonaws.com"

// sessionName names the role session in CloudTrail.
const sessionName = "login"

// tokenTimeout bounds one call to the metadata server.
const tokenTimeout = 5 * time.Second

// metadataIdentityURL gives an ID token of the service account of the Cloud
// Run service. format=full adds the azp claim, which AWS matches as aud.
var metadataIdentityURL = "http://metadata.google.internal/computeMetadata/v1/instance/" +
	"service-accounts/default/identity?audience=" + url.QueryEscape(Audience) + "&format=full"

// Config is the SES setup.
type Config struct {
	// RoleARN is the IAM role that may send the login email.
	RoleARN string
	Region  string
	// From is the sender, for example "keyforge.cards <login@mail.keyforge.cards>".
	From string
	// ConfigurationSet sends the bounce and complaint events to logging.
	ConfigurationSet string
	// Token returns a Google ID token for Audience. Nil means the metadata
	// server of Cloud Run.
	Token func(ctx context.Context) (string, error)
	// Endpoint replaces the STS and SES endpoints. Tests use it.
	Endpoint string
}

// SES is an auth.Mailer.
type SES struct {
	client *sesv2.Client
	cfg    Config
}

var _ auth.Mailer = (*SES)(nil)

// New returns an SES mailer that assumes the role with the ID token.
func New(cfg Config) (*SES, error) {
	if cfg.RoleARN == "" || cfg.Region == "" || cfg.From == "" {
		return nil, errors.New("SES needs a role ARN, a region and a sender")
	}

	if cfg.Token == nil {
		cfg.Token = func(ctx context.Context) (string, error) {
			return fetchToken(ctx, http.DefaultClient, metadataIdentityURL)
		}
	}

	stsClient := sts.New(sts.Options{Region: cfg.Region}, func(o *sts.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
		}
	})

	creds := stscreds.NewWebIdentityRoleProvider(stsClient, cfg.RoleARN, tokenRetriever(cfg.Token),
		func(o *stscreds.WebIdentityRoleOptions) { o.RoleSessionName = sessionName })

	c := sesv2.New(sesv2.Options{
		Region:      cfg.Region,
		Credentials: aws.NewCredentialsCache(creds),
	}, func(o *sesv2.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
		}
	})

	return &SES{client: c, cfg: cfg}, nil
}

// Send sends one email. The error never holds the address or the link.
func (s *SES) Send(ctx context.Context, m auth.Message) error {
	in := &sesv2.SendEmailInput{
		FromEmailAddress: aws.String(s.cfg.From),
		Destination:      &types.Destination{ToAddresses: []string{m.To}},
		Content: &types.EmailContent{Simple: &types.Message{
			Subject: &types.Content{Data: aws.String(m.Subject), Charset: aws.String("UTF-8")},
			Body: &types.Body{
				Text: &types.Content{Data: aws.String(m.Text), Charset: aws.String("UTF-8")},
				Html: &types.Content{Data: aws.String(m.HTML), Charset: aws.String("UTF-8")},
			},
		}},
	}

	if s.cfg.ConfigurationSet != "" {
		in.ConfigurationSetName = aws.String(s.cfg.ConfigurationSet)
	}

	if _, err := s.client.SendEmail(ctx, in); err != nil {
		if ae, ok := errors.AsType[smithy.APIError](err); ok {
			return fmt.Errorf("SES send: %s", ae.ErrorCode())
		}

		return errors.New("SES send failed")
	}

	return nil
}

// tokenRetriever adapts a token function to stscreds, which gives no context.
type tokenRetriever func(ctx context.Context) (string, error)

func (f tokenRetriever) GetIdentityToken() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), tokenTimeout)
	defer cancel()

	tok, err := f(ctx)
	if err != nil {
		return nil, err
	}

	return []byte(tok), nil
}

// fetchToken reads an ID token from the metadata server.
func fetchToken(ctx context.Context, c *http.Client, u string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", fmt.Errorf("ID token request: %w", err)
	}

	req.Header.Set("Metadata-Flavor", "Google")

	res, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("ID token: %w", err)
	}
	defer func() { _ = res.Body.Close() }()

	const maxToken = 16 << 10

	body, err := io.ReadAll(io.LimitReader(res.Body, maxToken))
	if err != nil {
		return "", fmt.Errorf("ID token read: %w", err)
	}

	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("ID token: metadata server status %d", res.StatusCode)
	}

	tok := string(bytes.TrimSpace(body))
	if tok == "" {
		return "", errors.New("ID token: empty")
	}

	return tok, nil
}
