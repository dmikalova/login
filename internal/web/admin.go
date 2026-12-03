package web

import "time"

// SiteStatus is the state of one site for the status panel.
type SiteStatus struct {
	Name  string
	URL   string
	Admin string
	// Healthy is true when /health answered 200.
	Healthy bool
	Health  string
	// Version is the /version answer, or "" when the site does not serve it.
	Version string
	Latency time.Duration
}

// CountRow is the sign-ins and sign-ups of one day and provider.
type CountRow struct {
	Day      string
	Provider string
	SignIns  int
	SignUps  int
}

// AdminUser is one user in a lookup.
type AdminUser struct {
	ID         string
	Name       string
	CreatedAt  time.Time
	Identities []IdentityRow
	Sessions   int
}

// AuditRow is one audit log entry.
type AuditRow struct {
	At     time.Time
	Actor  string
	Action string
	Target string
	Detail string
}

// AdminView is a page of the admin hub.
type AdminView struct {
	Me *Me
	// Base is the path prefix of the hub: "" on admin.keyforge.cards.
	Base    string
	Section string
	Notice  string
	Error   string

	UserTotal int
	Counts    []CountRow
	Sites     []SiteStatus

	Query string
	Users []AdminUser

	Audit []AuditRow
}
