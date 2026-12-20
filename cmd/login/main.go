// Command login serves the accounts of keyforge.cards: sign-in with Google,
// Discord or an email link at login.keyforge.cards, the access token keys
// (JWKS) for the sites, and the admin hub at admin.keyforge.cards.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/idtoken"
	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/avatar"
	"github.com/dmikalova/login/internal/config"
	"github.com/dmikalova/login/internal/discordroles"
	"github.com/dmikalova/login/internal/inbox"
	"github.com/dmikalova/login/internal/keys"
	"github.com/dmikalova/login/internal/mail"
	"github.com/dmikalova/login/internal/oauth"
	"github.com/dmikalova/login/internal/queryerrors"
	"github.com/dmikalova/login/internal/seal"
	"github.com/dmikalova/login/internal/server"
	"github.com/dmikalova/login/internal/sitedata"
	"github.com/dmikalova/login/internal/sns"
	"github.com/dmikalova/login/internal/store"
)

const (
	readHeaderTimeout = 10 * time.Second
	shutdownTimeout   = 20 * time.Second
	startupTimeout    = 30 * time.Second
	datasetTimeout    = 90 * time.Second
	// discordTimeout bounds a Discord call inside a token refresh.
	discordTimeout = 5 * time.Second
)

func main() {
	if err := run(); err != nil {
		slog.Error("login stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	secretsPath := flag.String(
		"secrets",
		config.DefaultSecretsPath,
		"path to the mounted config secret",
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)

	cfg, err := config.Load(*secretsPath)
	if err != nil {
		return fmt.Errorf("load the configuration: %w", err)
	}

	for _, m := range cfg.Missing() {
		log.Warn("not configured", "need", m)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startCtx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()

	db, err := store.Open(startCtx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()

	avatars := loadAvatars(ctx, cfg, log)
	bot := &discordroles.API{
		Token: cfg.DiscordBotToken,
		HTTP:  &http.Client{Timeout: discordTimeout},
	}

	svc := &auth.Service{
		Store:   db,
		Avatars: avatars,
		Discord: &discordroles.Resolver{API: bot, Store: db},
		Log:     log,
		Config: auth.Config{
			Issuer:   cfg.BaseURL,
			Audience: client.DefaultAudience,
			Admins:   cfg.Admins,
		},
	}

	// Make the user name the only name of each account before serving.
	if n, err := svc.MergeNames(startCtx); err != nil {
		log.Error("merge the names", "error", err, "done", n)
	} else if n > 0 {
		log.Info("names merged", "users", n)
	}

	opts := server.Options{
		Service:      svc,
		BaseURL:      cfg.BaseURL,
		AdminHost:    cfg.AdminHost,
		CookieDomain: cfg.CookieDomain,
		Returns: server.Returns{
			Hosts:   cfg.ReturnHosts,
			Dev:     cfg.Dev,
			Default: "https://keyforge.cards/",
		},
		Sites:         server.DefaultSites,
		ServiceSecret: cfg.ServiceSecret,
		DiscordBot:    bot,
		Version:       cfg.Version,
		Dev:           cfg.Dev,
		Log:           log,
	}

	if err := setupSignIn(startCtx, ctx, cfg, svc, &opts, log); err != nil {
		return err
	}

	box := setupInbox(cfg, db, &opts, log)

	if len(cfg.DataSites) > 0 {
		opts.SiteData = &sitedata.Deletes{
			Client: &sitedata.Client{Sites: cfg.DataSites},
			Queue:  db,
			Alert:  box.SiteDeleteAlert,
			Log:    log,
		}
		go opts.SiteData.Run(ctx, sitedata.RetryInterval)
	}

	srv := server.New(opts)
	go srv.Cleanup(ctx)

	return serve(ctx, cfg.Port, srv.Handler(), log)
}

// loadAvatars reads the card dataset for the avatars. A failure keeps the
// service up without avatars; the loader tries again later.
func loadAvatars(ctx context.Context, cfg config.Config, log *slog.Logger) *avatar.Loader {
	url := cfg.DatasetURL
	if url == "" {
		url = avatar.DefaultURL
	}

	l := avatar.NewLoader(url, log)

	loadCtx, cancel := context.WithTimeout(ctx, datasetTimeout)
	defer cancel()

	if err := l.Refresh(loadCtx); err != nil {
		log.Warn("first load of the avatar cards", "error", err)
	}

	go l.Run(ctx, avatar.DefaultInterval)

	return l
}

// setupSignIn turns on the parts of sign-in that have their secrets. With
// no KEK, nothing signs in, and the service still serves its pages.
func setupSignIn(
	startCtx, ctx context.Context,
	cfg config.Config,
	svc *auth.Service,
	opts *server.Options,
	log *slog.Logger,
) error {
	if !cfg.SignInReady() {
		return nil
	}

	ring, err := seal.New(cfg.KEK)
	if err != nil {
		return err
	}

	km := keys.New(svc.Store, ring, nil)
	if err := km.Refresh(startCtx); err != nil {
		return fmt.Errorf("load the signing keys: %w", err)
	}

	go km.Run(ctx, func(err error) { log.Error("refresh the signing keys", "error", err) })

	svc.Signer = km
	opts.Keys, opts.Ring = km, ring

	if cfg.GoogleReady() {
		opts.Providers = append(opts.Providers, &oauth.Google{
			ClientID: cfg.GoogleClientID, ClientSecret: cfg.GoogleClientSecret,
			RedirectURL: cfg.BaseURL + "/callback/google",
		})
	}

	if cfg.DiscordReady() {
		opts.Providers = append(opts.Providers, &oauth.Discord{
			ClientID: cfg.DiscordClientID, ClientSecret: cfg.DiscordClientSecret,
			RedirectURL: cfg.BaseURL + "/callback/discord",
		})
	}

	if cfg.EmailReady() {
		m, err := mail.New(mail.Config{
			RoleARN:          cfg.SESRoleARN,
			Region:           cfg.SESRegion,
			From:             cfg.MailFrom,
			ConfigurationSet: cfg.SESConfigSet,
		})
		if err != nil {
			return err
		}

		svc.Mailer = m
		opts.EmailOn = true
	}

	return nil
}

func serve(ctx context.Context, port string, h http.Handler, log *slog.Logger) error {
	srv := &http.Server{Addr: ":" + port, Handler: h, ReadHeaderTimeout: readHeaderTimeout}
	errs := make(chan error, 1)

	go func() {
		log.Info("listening", "port", port)

		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs <- err
		}
	}()

	select {
	case err := <-errs:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
		log.Info("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	return srv.Shutdown(shutdownCtx)
}

// setupInbox turns on the hooks of the admin inbox: the SNS hook of the
// support email, and the feedback hook of the sites. Each one is off
// without its config. It returns the inbox for the other alerts.
func setupInbox(
	cfg config.Config,
	db *store.Postgres,
	opts *server.Options,
	log *slog.Logger,
) *inbox.Inbox {
	adminURL := "https://" + cfg.AdminHost
	if cfg.Dev {
		adminURL = cfg.BaseURL + "/admin"
	}

	box := inbox.New(db, cfg.InboxWebhookURL, adminURL+"/inbox/", log)

	if cfg.InboxReady() {
		v := &sns.Verifier{Topics: cfg.SNSTopicARNs}
		opts.Hook = v.Handler(box.SES, log)
	}

	if cfg.FeedbackReady() {
		opts.FeedbackHook = box.Feedback(&idtoken.Verifier{
			Audience: "https://" + cfg.AdminHost,
			Allowed:  cfg.InboxSenders,
		})
		opts.QueryErrorsHook = queryerrors.Handler(&idtoken.Verifier{
			Audience: "https://" + cfg.AdminHost,
			Allowed:  cfg.InboxSenders,
		}, db, time.Now, log)
	}

	return box
}
