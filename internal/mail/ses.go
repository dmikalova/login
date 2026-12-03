// Package mail sends the sign-in emails through Amazon SES (API v2).
package mail

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	"github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"github.com/aws/smithy-go"

	"github.com/dmikalova/login/internal/auth"
)

// Config is the SES setup.
type Config struct {
	AccessKeyID     string
	SecretAccessKey string
	Region          string
	// From is the sender, for example "keyforge.cards <login@mail.keyforge.cards>".
	From string
	// ConfigurationSet sends the bounce and complaint events to logging.
	ConfigurationSet string
}

// SES is an auth.Mailer.
type SES struct {
	client *sesv2.Client
	cfg    Config
}

var _ auth.Mailer = (*SES)(nil)

// New returns an SES mailer with static credentials.
func New(cfg Config) (*SES, error) {
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" || cfg.Region == "" || cfg.From == "" {
		return nil, errors.New("SES needs a key ID, a secret key, a region and a sender")
	}

	c := sesv2.New(sesv2.Options{
		Region: cfg.Region,
		Credentials: aws.NewCredentialsCache(
			credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		),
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
