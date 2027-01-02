//go:build devsignin

package main

import (
	"context"
	"flag"
	"net/http"
	"os"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/client/clienttest"
	"github.com/dmikalova/login/internal/config"
	"github.com/dmikalova/login/internal/store"
)

// This file is in the build of `mage dev`, `mage ui:check` and the tests with
// the tag devsignin only. The production binary has no flag, no route and no
// code of the test sign-in.
//
// The run has no database, no secrets and no OAuth or SES: the store is in
// memory with sample data, and the admin hub trusts the key of the Signer.
func init() {
	on := flag.Bool(
		"dev-sign-in",
		false,
		"serve /dev/sign-in with the admin hub on a store in memory, for local work and the browser checks",
	)

	devSignIn = func() (*devRun, error) {
		if !*on {
			return nil, nil
		}

		return newDevRun()
	}
}

func newDevRun() (*devRun, error) {
	s, err := clienttest.New(clienttest.Config{})
	if err != nil {
		return nil, err
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	mem := store.NewMemory()
	if err := seed(context.Background(), mem); err != nil {
		return nil, err
	}

	signIn := s.Handler()

	return &devRun{
		Config: config.Config{
			// The issuer of the test tokens is the login URL of the domain.
			BaseURL:      client.KeyforgeCards.LoginURL(),
			AdminHost:    config.DefaultAdminHost,
			Admins:       []string{clienttest.DevAdminID},
			ReturnHosts:  config.DefaultReturnHosts,
			Port:         port,
			Version:      "dev",
			Dev:          true,
			DatabaseURL:  "none",
			CookieDomain: "",
		},
		Store: mem,
		Keys:  s.Keys(),
		Wrap: func(next http.Handler) http.Handler {
			mux := http.NewServeMux()
			mux.Handle(clienttest.Path, signIn)
			mux.Handle("/", next)

			return mux
		},
	}, nil
}

// seed fills the store with sample data for the admin pages: the test
// people, a session for each, inbox items, audit entries and page views.
func seed(ctx context.Context, m *store.Memory) error {
	now := time.Now()

	people := []store.User{
		{ID: clienttest.DevAdminID, Name: "Admin Tester", Username: "admin-tester"},
		{ID: clienttest.DevUserID, Name: "Dev Tester", Username: "dev-tester"},
		{ID: clienttest.DevOtherID, Name: "Other Tester", Username: "other-tester"},
		{ID: clienttest.DevRolesID, Name: "Roles Tester", Username: "roles-tester"},
	}

	for i, u := range people {
		u.CreatedAt, u.UpdatedAt = now.Add(-time.Duration(i+1)*24*time.Hour), now

		id := store.Identity{
			Provider: store.ProviderEmail, Subject: u.Username + "@example.test",
			Email: u.Username + "@example.test", EmailVerified: true, Name: u.Name,
			CreatedAt: u.CreatedAt, LastUsedAt: now,
		}

		if _, _, err := m.CreateUser(ctx, u, id); err != nil {
			return err
		}

		// The test token names this session, and the admin hub checks it.
		sess := store.Session{
			ID: "dev", UserID: u.ID, Provider: store.ProviderEmail,
			AuthTime: now, CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(30 * 24 * time.Hour),
		}
		if u.ID != clienttest.DevAdminID {
			sess.ID = "dev-" + u.Username
		}

		if err := m.CreateSession(ctx, sess, []byte(sess.ID)); err != nil {
			return err
		}
	}

	if err := m.SetRoles(ctx, clienttest.DevRolesID, client.Roles); err != nil {
		return err
	}

	items := []store.InboxItem{
		{
			Kind: store.InboxFeedback, Site: "gallery.keyforge.cards",
			Title: "Feedback: the gallery filter", Body: "The house filter forgets my choice.",
			Fields:    []store.InboxField{{Name: "Page", Value: "/cards"}},
			AccountID: clienttest.DevUserID, FollowUp: "email", CreatedAt: now.Add(-2 * time.Hour),
		},
		{
			Kind: store.InboxEmail, Title: "Question about my account",
			Body:      "How do I change my user name?",
			Fields:    []store.InboxField{{Name: "From", Value: "reader@example.test"}},
			CreatedAt: now.Add(-26 * time.Hour),
		},
		{
			Kind: store.InboxBounce, Title: "Bounce: login email",
			Body:       "The address does not exist.",
			CreatedAt:  now.Add(-72 * time.Hour),
			ResolvedAt: now.Add(-48 * time.Hour), ResolvedBy: clienttest.DevAdminID,
		},
	}

	for _, it := range items {
		if _, err := m.AddInboxItem(ctx, it); err != nil {
			return err
		}
	}

	audits := []store.AuditEntry{
		{
			At: now.Add(-3 * time.Hour), ActorID: clienttest.DevAdminID,
			Action: "admin.user_export", TargetID: clienttest.DevUserID,
		},
		{
			At: now.Add(-50 * time.Hour), ActorID: clienttest.DevAdminID,
			Action: "admin.user_roles", TargetID: clienttest.DevRolesID,
			Detail: map[string]string{"roles": "beta"},
		},
	}

	for _, e := range audits {
		if err := m.Audit(ctx, e); err != nil {
			return err
		}
	}

	return seedViews(ctx, m, now)
}

// seedViews adds page views of a few sites over the last days.
func seedViews(ctx context.Context, m *store.Memory, now time.Time) error {
	for day := range 7 {
		for v := range 3 + day {
			err := m.RecordView(ctx, store.PageView{
				Day:      now.AddDate(0, 0, -day),
				Visitor:  []byte{byte(v), byte(day)},
				Site:     "gallery.keyforge.cards",
				Path:     "/cards",
				SignedIn: v%2 == 0,
			}, nil)
			if err != nil {
				return err
			}
		}
	}

	return nil
}
