// Package config loads the runtime settings of the login service.
//
// Cloud Run mounts every secret as one JSON object at /secrets/config.json
// (the cloud-run-app module). The settings that are not secret come from
// the environment. A missing provider secret turns that provider off; it is
// never an error, so the service starts before the secrets exist.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dmikalova/login/internal/sitedata"
)

// DefaultSecretsPath is where the cloud-run-app module mounts the config.
const DefaultSecretsPath = "/secrets/config.json"

// The production defaults.
const (
	DefaultBaseURL      = "https://login.keyforge.cards"
	DefaultAdminHost    = "admin.keyforge.cards"
	DefaultCookieDomain = "keyforge.cards"
	DefaultSESRegion    = "us-west-2"
	DefaultMailFrom     = "keyforge.cards <login@mail.keyforge.cards>"
	DefaultSESConfigSet = "login"
)

// DefaultReturnHosts are the hosts that a return URL may name. The match is
// exact: no wildcard.
var DefaultReturnHosts = []string{
	"keyforge.cards",
	"amasser.keyforge.cards",
	"gallery.keyforge.cards",
	"decks.keyforge.cards",
	"keyfordle.keyforge.cards",
	"chains.keyforge.cards",
	"bingo.keyforge.cards",
	"learn.keyforge.cards",
	"codex.keyforge.cards",
	"login.keyforge.cards",
	"admin.keyforge.cards",
}

// Config is the resolved runtime configuration.
type Config struct {
	DatabaseURL string
	// KEK seals the signing keys and the sign-in flow cookie. Without it,
	// sign-in is off.
	KEK string

	GoogleClientID      string
	GoogleClientSecret  string
	DiscordClientID     string
	DiscordClientSecret string
	// DiscordBotToken is the token of the bot that reads the Discord roles
	// of the users (ADR 0007). Empty turns the Discord role sync off.
	DiscordBotToken string

	// SESRoleARN is the AWS role that may send the login email. The
	// service assumes it with the ID token of its service account.
	SESRoleARN   string
	SESRegion    string
	SESConfigSet string
	MailFrom     string

	Admins []string

	// SNSTopicARNs are the SNS topics that may post to the inbox endpoint.
	SNSTopicARNs []string
	// InboxWebhookURL is the Discord webhook of the inbox notices.
	InboxWebhookURL string
	// ServiceSecret is the bearer secret of the service API for the other
	// keyforge.cards services. Empty turns the API off.
	ServiceSecret string
	// InboxSenders are the service account emails of the sites that may
	// post feedback to the inbox. They are not secret: INBOX_SENDERS in the
	// environment.
	InboxSenders []string
	// DataSites are the sites that keep account data: the export asks them
	// for it, and the delete deletes it (ADR 0004). They are not secret:
	// ACCOUNT_DATA_SITES in the environment, as name=origin pairs.
	DataSites []sitedata.Site

	BaseURL      string
	AdminHost    string
	CookieDomain string
	ReturnHosts  []string
	DatasetURL   string
	Port         string
	Version      string
	// Dev allows http://localhost return URLs and origins, and sets the
	// cookies without a domain.
	Dev bool
	// Mklv is the second domain, mklv.tech. Nil turns it off.
	Mklv *Domain
}

type secrets struct {
	DatabaseURLTransaction string `json:"DATABASE_URL_TRANSACTION"`
	KEK                    string `json:"KEY_ENCRYPTION_KEY"`
	GoogleClientID         string `json:"GOOGLE_CLIENT_ID"`
	GoogleClientSecret     string `json:"GOOGLE_CLIENT_SECRET"`
	DiscordClientID        string `json:"DISCORD_CLIENT_ID"`
	DiscordClientSecret    string `json:"DISCORD_CLIENT_SECRET"`
	DiscordBotToken        string `json:"DISCORD_BOT_TOKEN"`
	SESRoleARN             string `json:"SES_ROLE_ARN"`
	AdminUserIDs           string `json:"ADMIN_USER_IDS"`
	SNSTopicARNs           string `json:"SNS_TOPIC_ARNS"`
	InboxWebhookURL        string `json:"INBOX_WEBHOOK_URL"`
	ServiceSecret          string `json:"SERVICE_SECRET"`
}

// Load reads the mounted secret and the environment, then validates both.
func Load(path string) (Config, error) {
	if path == "" {
		path = DefaultSecretsPath
	}

	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return Config{}, fmt.Errorf("open the secrets directory of %s: %w", path, err)
	}
	defer func() { _ = root.Close() }()

	raw, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		return Config{}, fmt.Errorf("read the secrets file %s: %w", path, err)
	}

	var s secrets
	if err := json.Unmarshal(raw, &s); err != nil {
		return Config{}, errors.New("parse the secrets file: it is not a JSON object of strings")
	}

	cfg := Config{
		DatabaseURL:         s.DatabaseURLTransaction,
		KEK:                 strings.TrimSpace(s.KEK),
		GoogleClientID:      strings.TrimSpace(s.GoogleClientID),
		GoogleClientSecret:  strings.TrimSpace(s.GoogleClientSecret),
		DiscordClientID:     strings.TrimSpace(s.DiscordClientID),
		DiscordClientSecret: strings.TrimSpace(s.DiscordClientSecret),
		DiscordBotToken:     strings.TrimSpace(s.DiscordBotToken),
		SESRoleARN:          strings.TrimSpace(s.SESRoleARN),
		Admins:              splitList(s.AdminUserIDs),
		SNSTopicARNs:        splitFields(s.SNSTopicARNs),
		InboxWebhookURL:     strings.TrimSpace(s.InboxWebhookURL),
		ServiceSecret:       strings.TrimSpace(s.ServiceSecret),
		InboxSenders:        splitList(os.Getenv("INBOX_SENDERS")),
		SESRegion:           env("SES_REGION", DefaultSESRegion),
		SESConfigSet:        env("SES_CONFIGURATION_SET", DefaultSESConfigSet),
		MailFrom:            env("MAIL_FROM", DefaultMailFrom),
		BaseURL:             strings.TrimRight(env("BASE_URL", DefaultBaseURL), "/"),
		AdminHost:           env("ADMIN_HOST", DefaultAdminHost),
		CookieDomain:        env("COOKIE_DOMAIN", DefaultCookieDomain),
		ReturnHosts: slices.Concat(
			DefaultReturnHosts,
			splitList(os.Getenv("RETURN_HOSTS")),
		),
		DatasetURL: os.Getenv("DATASET_URL"),
		Port:       env("PORT", "8080"),
		Version:    env("K_REVISION", "dev"),
		Dev:        os.Getenv("DEV") == "true",
	}

	sites, err := sitedata.ParseSites(os.Getenv("ACCOUNT_DATA_SITES"))
	if err != nil {
		return Config{}, fmt.Errorf("ACCOUNT_DATA_SITES: %w", err)
	}

	cfg.DataSites = sites

	if cfg.Dev {
		cfg.CookieDomain = ""
	}

	cfg.Mklv = mklvDomain(cfg.Dev)

	return cfg, cfg.validate()
}

func env(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}

	return fallback
}

// splitList splits a list and lowercases each item.
func splitList(s string) []string {
	out := splitFields(s)
	for i, f := range out {
		out[i] = strings.ToLower(f)
	}

	return out
}

// splitFields splits a list at commas, spaces and line breaks.
func splitFields(s string) []string {
	return slices.Collect(
		strings.FieldsFuncSeq(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }),
	)
}

func (c Config) validate() error {
	if strings.TrimSpace(c.DatabaseURL) == "" {
		return errors.New("DATABASE_URL_TRANSACTION is empty")
	}

	if !c.isOrigin(c.BaseURL) {
		return errors.New("BASE_URL is not an https origin")
	}

	return c.validateMklv()
}

// SignInReady reports whether sign-in can work: it needs the KEK.
func (c Config) SignInReady() bool { return len(c.KEK) >= 32 }

// GoogleReady reports whether Google sign-in is configured.
func (c Config) GoogleReady() bool {
	return c.SignInReady() && c.GoogleClientID != "" && c.GoogleClientSecret != ""
}

// DiscordReady reports whether Discord sign-in is configured.
func (c Config) DiscordReady() bool {
	return c.SignInReady() && c.DiscordClientID != "" && c.DiscordClientSecret != ""
}

// EmailReady reports whether email sign-in is configured.
func (c Config) EmailReady() bool {
	return c.SignInReady() && c.SESRoleARN != ""
}

// InboxReady reports whether the SNS hook of the support email is on.
func (c Config) InboxReady() bool { return len(c.SNSTopicARNs) > 0 }

// FeedbackReady reports whether the feedback hook of the sites is on.
func (c Config) FeedbackReady() bool { return len(c.InboxSenders) > 0 }

// Missing lists what each off provider needs, for the start-up warnings.
// It names config keys only, never values.
func (c Config) Missing() []string {
	var out []string

	if !c.SignInReady() {
		out = append(out, "KEY_ENCRYPTION_KEY (32+ characters): all sign-in is off")
	}

	if !c.GoogleReady() {
		out = append(out, "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET: Google sign-in is off")
	}

	if !c.DiscordReady() {
		out = append(out, "DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET: Discord sign-in is off")
	}

	if c.DiscordBotToken == "" {
		out = append(out, "DISCORD_BOT_TOKEN: the Discord roles give no site roles")
	}

	if !c.EmailReady() {
		out = append(out, "SES_ROLE_ARN: email sign-in is off")
	}

	if c.Mklv != nil && c.EmailReady() && !c.MklvEmailReady() {
		out = append(out, "MKLV_MAIL_FROM: email sign-in is off on mklv.tech")
	}

	if c.Mklv != nil && c.Mklv.AdminHost == "" {
		out = append(out, "MKLV_ADMIN_HOST: the admin hub of mklv.tech is off")
	}

	if !c.InboxReady() {
		out = append(out, "SNS_TOPIC_ARNS: the support email does not reach the inbox")
	}

	if !c.FeedbackReady() {
		out = append(out, "INBOX_SENDERS: the sites cannot post feedback to the inbox")
	}

	if len(c.DataSites) == 0 {
		out = append(
			out,
			"ACCOUNT_DATA_SITES: the export and the delete do not reach the data on the sites",
		)
	}

	if c.InboxWebhookURL == "" {
		out = append(out, "INBOX_WEBHOOK_URL: no Discord notice of a new inbox item")
	}

	if len(c.Admins) == 0 {
		out = append(out, "ADMIN_USER_IDS: the admin hub has no admin")
	}

	return out
}
