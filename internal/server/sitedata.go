package server

import (
	"context"
	"strings"

	"github.com/dmikalova/login/internal/auth"
	"github.com/dmikalova/login/internal/sitedata"
)

// fullExport is the data export: the account data of the login service,
// and the data of each site that keeps account data (ADR 0004).
type fullExport struct {
	auth.Export

	Sites []sitedata.Section `json:"sites"`
}

// deleteAccount deletes an account and the data of the account on each
// site. It returns the origins of the sites whose delete is still pending.
// The pending deletes are stored before the account goes, so a site that
// is down gets the delete later.
func (s *Server) deleteAccount(ctx context.Context, userID, actorID string) ([]string, error) {
	if _, err := s.svc.Store.User(ctx, userID); err != nil {
		return nil, err
	}

	if err := s.o.SiteData.Plan(ctx, userID); err != nil {
		return nil, err
	}

	if err := s.svc.Delete(ctx, userID, actorID); err != nil {
		return nil, err
	}

	// The person waits for this. A request that ends early leaves the
	// pending deletes to the retry loop.
	return s.o.SiteData.Try(context.WithoutCancel(ctx), userID), nil
}

// pendingNote tells the person which sites still have their data.
func pendingNote(origins []string) string {
	if len(origins) == 0 {
		return ""
	}

	return "Your data on " + hosts(origins) +
		" is not deleted yet. The service tries again automatically until it is deleted."
}

// adminPendingNote tells the admin which site deletes are pending.
func adminPendingNote(origins []string) string {
	if len(origins) == 0 {
		return ""
	}

	return "The delete on " + hosts(origins) +
		" is pending. The service tries again automatically, and the inbox of keyforge.cards gets an alert if it keeps failing."
}

// hosts lists the hosts of origins.
func hosts(origins []string) string {
	out := make([]string, len(origins))
	for i, o := range origins {
		out[i] = strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://")
	}

	return strings.Join(out, ", ")
}

// siteSections returns the data of each site for the export.
func (s *Server) siteSections(ctx context.Context, userID string) []sitedata.Section {
	if !s.o.SiteData.Enabled() {
		return []sitedata.Section{}
	}

	return s.o.SiteData.Client.Export(ctx, userID)
}
