// Command login serves the accounts of keyforge.cards and mklv.tech: sign-in
// with Google, Discord or an email link at the login host of each domain, the
// access token keys (JWKS) for the sites, and the admin hub of each domain at
// admin.keyforge.cards and admin.mklv.tech.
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
	"github.com/dmikalova/login/internal/web"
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

// devRun is the setup of a local run with the test sign-in. Only the build
// tag devsignin sets devSignIn (devsignin.go), so the production build
// never has a devRun.
type devRun struct {
	Config config.Config
	Store  store.Store
	Keys   client.KeySource
	// Wrap adds the test sign-in route around the handler.
	Wrap func(http.Handler) http.Handler
}

// devSignIn returns the dev run, or nil when the flag is off.
var devSignIn = func() (*devRun, error) { return nil, nil }

func run() error {
	secretsPath := flag.String(
		"secrets",
		config.DefaultSecretsPath,
		"path to the mounted config secret",
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)

	dev, err := devSignIn()
	if err != nil {
		return err
	}

	var cfg config.Config

	if dev != nil {
		cfg = dev.Config
	} else if cfg, err = config.Load(*secretsPath); err != nil {
		return fmt.Errorf("load the configuration: %w", err)
	}

	for _, m := range cfg.Missing() {
		log.Warn("not configured", "need", m)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	startCtx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()

	var (
		db      store.Store
		avatars avatar.Source
	)

	if dev != nil {
		db = dev.Store
	} else {
		pg, err := store.Open(startCtx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer pg.Close()

		db, avatars = pg, loadAvatars(ctx, cfg, log)
	}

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
			Scopes:   client.ScopesOf(client.KeyforgeCards),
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

	if err := addMklv(cfg, svc, &opts); err != nil {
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

	if dev != nil {
		opts.KeySource = dev.Keys
	}

	srv := server.New(opts)
	go srv.Cleanup(ctx)

	h := srv.Handler()
	if dev != nil {
		h = dev.Wrap(h)
	}

	return serve(ctx, cfg.Port, h, log)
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

	opts.Providers = providers(cfg, cfg.BaseURL)

	if cfg.EmailReady() {
		m, err := mailer(cfg, cfg.MailFrom)
		if err != nil {
			return err
		}

		svc.Mailer = m
		opts.EmailOn = true
	}

	return nil
}

// providers returns the configured providers of a login host. The provider
// sends the browser back to a URL of baseURL, which comes from the config.
func providers(cfg config.Config, baseURL string) []oauth.Provider {
	var out []oauth.Provider

	if cfg.GoogleReady() {
		out = append(out, &oauth.Google{
			ClientID: cfg.GoogleClientID, ClientSecret: cfg.GoogleClientSecret,
			RedirectURL: baseURL + "/callback/google",
		})
	}

	if cfg.DiscordReady() {
		out = append(out, &oauth.Discord{
			ClientID: cfg.DiscordClientID, ClientSecret: cfg.DiscordClientSecret,
			RedirectURL: baseURL + "/callback/discord",
		})
	}

	return out
}

// mailer returns an SES mailer with a sender.
func mailer(cfg config.Config, from string) (*mail.SES, error) {
	return mail.New(mail.Config{
		RoleARN:          cfg.SESRoleARN,
		Region:           cfg.SESRegion,
		From:             from,
		ConfigurationSet: cfg.SESConfigSet,
	})
}

// addMklv adds the login host of mklv.tech, if it is configured. Call it
// after setupSignIn: the domain shares the signing keys of svc.
func addMklv(cfg config.Config, svc *auth.Service, opts *server.Options) error {
	d := cfg.Mklv
	if d == nil {
		return nil
	}

	var m auth.Mailer

	if cfg.MklvEmailReady() {
		ses, err := mailer(cfg, d.MailFrom)
		if err != nil {
			return err
		}

		m = ses
	}

	brand := web.MklvTech
	if d.AdminHost != "" {
		brand = web.MklvTechWithHub(hubURL(cfg, d.AdminHost, d.BaseURL) + "/")
	}

	name := string(d.Name)
	opts.Domains = append(opts.Domains, server.Domain{
		Name: d.Name,
		Service: svc.ForDomain(auth.Config{
			Issuer:   d.BaseURL,
			Audience: d.Name.Audience(),
			Product:  auth.Product{Name: name, Signature: name},
			HashTag:  name,
			Scopes:   client.ScopesOf(d.Name),
			Admins:   cfg.Admins,
			// The sites there are the own tools of the admins.
			AdminRoles: client.MklvRoles,
		}, m),
		Providers:    providers(cfg, d.BaseURL),
		EmailOn:      m != nil,
		BaseURL:      d.BaseURL,
		AdminHost:    d.AdminHost,
		Sites:        server.MklvSites,
		CookieDomain: d.CookieDomain,
		Returns: server.Returns{
			Hosts: d.ReturnHosts,
			Dev:   cfg.Dev,
			// The home page of mklv.tech has no account menu, so a sign-in
			// with no return URL must end where a person can sign out.
			Default: d.BaseURL + "/account",
		},
		Brand: brand,
	})

	return nil
}

// hubURL returns the URL of an admin hub: its host, or the path on the login
// host in dev, where a cookie has one host only.
func hubURL(cfg config.Config, adminHost, baseURL string) string {
	if cfg.Dev {
		return baseURL + "/admin"
	}

	return "https://" + adminHost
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
	db store.Store,
	opts *server.Options,
	log *slog.Logger,
) *inbox.Inbox {
	box := inbox.New(
		db,
		cfg.InboxWebhookURL,
		hubURL(cfg, cfg.AdminHost, cfg.BaseURL)+"/inbox/",
		log,
	)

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
