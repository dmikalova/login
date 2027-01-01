package web

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dmikalova/mklv-ui/layout"
	"github.com/dmikalova/mklv-ui/theme"

	"github.com/dmikalova/login/internal/queryerrors"
	"github.com/dmikalova/login/internal/visits"
)

// SiteStatus is the state of one site for the status panel.
type SiteStatus struct {
	Name string
	URL  string
	// Admin is the URL of the admin pages, or "" for none.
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
	Roles      []RoleRow
}

// RoleGroup is one site role and the users who have it.
type RoleGroup struct {
	Name        string
	Description string
	Members     []RoleMember
}

// DiscordSync is the setup of the Discord role sync.
type DiscordSync struct {
	// On is false without a bot token: the sync gives no roles.
	On bool
	// Error is a failed Discord lookup. The stored setup still shows.
	Error  string
	Guilds []DiscordGuild
	// Addable are the servers of the bot that are not set up.
	Addable []DiscordOption
	// SiteRoles are the site roles that a Discord role may give.
	SiteRoles []string
}

// DiscordGuild is a set-up Discord server with its links.
type DiscordGuild struct {
	ID      string
	Name    string
	Enabled bool
	Links   []DiscordLink
	// Roles are the Discord roles of the server, for a new link. They are
	// empty when Discord did not answer.
	Roles []DiscordOption
}

// DiscordLink gives a site role to the members with a Discord role.
type DiscordLink struct {
	DiscordRoleID   string
	DiscordRoleName string
	Role            string
}

// DiscordOption is a Discord server or role in a select.
type DiscordOption struct {
	ID   string
	Name string
}

// RoleMember is one user with a site role.
type RoleMember struct {
	ID       string
	Name     string
	Username string
}

// RoleRow is one site role on the admin hub, and whether the user has it.
type RoleRow struct {
	Name string
	Has  bool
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
	// Base is the path prefix of the hub: "" on the admin host.
	Base    string
	Section string
	Notice  string
	Error   string

	UserTotal int
	Counts    []CountRow
	Sites     []SiteStatus

	Query string
	Users []AdminUser

	Roles []RoleGroup
	// Discord is the Discord role sync of the roles page (ADR 0007), or nil
	// on a hub without it.
	Discord *DiscordSync

	Audit []AuditRow

	Previews []PreviewRow

	// Traffic is the report of the page views of TrafficDays days.
	Traffic     visits.Report
	TrafficDays int
	// QueryErrors are the most common search errors of the sites in the
	// TrafficDays days.
	QueryErrors []queryerrors.Total

	// InboxOpen is the number of open inbox items, for the menu.
	InboxOpen int
	// InboxShow is the filter of the inbox list: "open", "resolved" or
	// "all".
	InboxShow string
	Inbox     []InboxRow
	// Item is the inbox item of the item page, or nil for the list.
	Item *InboxRow
}

// siteAdmins reports whether a site of the status panel has admin pages.
func (v AdminView) siteAdmins() bool {
	return slices.ContainsFunc(v.Sites, func(s SiteStatus) bool { return s.Admin != "" })
}

// maxVisitors is the most visitors of a day of the report, for the bars.
func (v AdminView) maxVisitors() int {
	m := 1
	for _, d := range v.Traffic.Days {
		m = max(m, d.Visitors)
	}

	return m
}

// barStyle is the width of the bar of a day.
func (v AdminView) barStyle(visitors int) string {
	return "width:" + strconv.Itoa(visitors*100/v.maxVisitors()) + "%"
}

// one formats a mean with one decimal.
func one(f float64) string { return strconv.FormatFloat(f, 'f', 1, 64) }

// PreviewRow is one site on the Previews page: its link preview and its
// square tile on the landing page.
type PreviewRow struct {
	Name string
	URL  string
	// Preview is the og:image of the home page, or the static preview of
	// keyforge-ui if the page did not answer: Live is false then.
	Preview string
	Width   int
	Height  int
	Live    bool
	// Tile is the live tile of the landing page, or its static picture.
	Tile     string
	TileLive bool
}

// Swatch is one color role of a theme.
type Swatch struct {
	Role  string
	Color string
}

// ThemeRow is one theme in one mode on the Themes page.
type ThemeRow struct {
	Name     string
	Label    string
	Mode     string
	Contrast string
	Favicon  string
	Colors   map[theme.Role]string
	Swatches []Swatch
}

// Color returns the color of a role.
func (t ThemeRow) Color(r theme.Role) string { return t.Colors[r] }

// swatchRoles are the roles that the Themes page shows.
var swatchRoles = []theme.Role{
	theme.Primary, theme.PrimaryContainer, theme.Secondary,
	theme.SecondaryContainer, theme.Tertiary, theme.Surface,
	theme.SurfaceContainerHigh, theme.OnSurface, theme.Error,
}

// themeRows lists every house theme in each mode, from keyforge-ui.
func themeRows() []ThemeRow {
	b := Site.Theme
	themes := b.Themes()
	rows := make([]ThemeRow, 0, len(themes))

	for _, t := range themes {
		row := ThemeRow{
			Name:     t.Name,
			Label:    t.Label,
			Mode:     string(t.Mode),
			Contrast: strconv.FormatFloat(t.Contrast, 'f', 2, 64),
			Favicon:  Asset(b.Favicon(t.Name, t.Mode)),
			Colors:   t.Colors,
		}
		for _, r := range swatchRoles {
			row.Swatches = append(row.Swatches, Swatch{Role: string(r), Color: t.Colors[r]})
		}

		rows = append(rows, row)
	}

	return rows
}

// Field is one labeled value of an inbox item.
type Field struct {
	Name  string
	Value string
}

// InboxRow is one item of the admin inbox.
type InboxRow struct {
	ID    string
	Kind  string
	Site  string
	Title string
	Body  string
	// Fields are the page, the sender and the other values of the item.
	Fields []Field
	// AccountID and FollowUp are the reader who asks for a follow-up.
	AccountID  string
	FollowUp   string
	CreatedAt  time.Time
	ResolvedAt time.Time
	ResolvedBy string
	// SnoozedUntil is the end of the snooze of a snoozed open item, or the
	// zero time.
	SnoozedUntil time.Time
}

// Resolved reports whether an admin resolved the item.
func (r InboxRow) Resolved() bool { return !r.ResolvedAt.IsZero() }

// Snoozed reports whether the item is open and snoozed.
func (r InboxRow) Snoozed() bool { return !r.Resolved() && !r.SnoozedUntil.IsZero() }

// kindLabels are the names of the item kinds.
var kindLabels = map[string]string{
	"feedback":  "Feedback",
	"email":     "Email",
	"bounce":    "Bounce",
	"complaint": "Complaint",
	"event":     "SES event",
	"site_data": "Site data delete",
}

// KindLabel returns the name of the kind of the item.
func (r InboxRow) KindLabel() string {
	if l, ok := kindLabels[r.Kind]; ok {
		return l
	}

	return r.Kind
}

// followUpLabels are the names of the follow-up channels.
var followUpLabels = map[string]string{"email": "Email", "discord": "Discord"}

// FollowUpLabel returns the name of the follow-up channel.
func (r InboxRow) FollowUpLabel() string {
	if l, ok := followUpLabels[r.FollowUp]; ok {
		return l
	}

	return r.FollowUp
}

// inboxFilters are the filters of the inbox list, in the menu order.
var inboxFilters = []struct{ Show, Label string }{
	{"open", "Open"},
	{"snoozed", "Snoozed"},
	{"resolved", "Resolved"},
	{"all", "All"},
}

// zoneKey is the context key of the time zone of the reader.
type zoneKey struct{}

// WithZone returns ctx with the time zone in which the admin pages show
// the times.
func WithZone(ctx context.Context, loc *time.Location) context.Context {
	return context.WithValue(ctx, zoneKey{}, loc)
}

// Zone returns the time zone of the reader of the admin pages, or UTC.
func Zone(ctx context.Context) *time.Location {
	loc, ok := ctx.Value(zoneKey{}).(*time.Location)
	if !ok || loc == nil {
		return time.UTC
	}

	return loc
}

// when formats a time for the admin pages in the zone of the reader, with
// the zone abbreviation. Without a zone it is UTC.
func when(ctx context.Context, t time.Time) string {
	return t.In(Zone(ctx)).Format("2006-01-02 15:04 MST")
}

// day formats the date of a time in the zone of the reader, as a date
// input wants it.
func day(ctx context.Context, t time.Time) string {
	return t.In(Zone(ctx)).Format(time.DateOnly)
}

// IsLink reports whether the value of the field is an https URL, such as
// the page of a feedback message.
func (f Field) IsLink() bool {
	u, err := url.Parse(f.Value)

	return err == nil && u.Scheme == "https" && u.Host != "" && !strings.ContainsAny(f.Value, " \n")
}

// adminNav is the side navigation of the admin sections of a brand. The
// inbox link counts the open items.
func adminNav(b *Brand, v AdminView) layout.SideNav {
	n := layout.SideNav{Label: "Admin"}

	for _, t := range []struct {
		section, label string
		// keyforge marks a section whose data is only of keyforge.cards.
		keyforge bool
	}{
		{"", "Overview", false},
		{"inbox", "Inbox", true},
		{"traffic", "Traffic", true},
		{"users", "Users", false},
		{"roles", "Roles", false},
		{"audit", "Audit log", false},
		{"previews", "Previews", true},
		{"themes", "Themes", true},
	} {
		if t.keyforge && !b.KeyforgeHub {
			continue
		}

		l := layout.NavLink{
			Href: v.Base + "/" + t.section, Label: t.label, Current: v.Section == t.section,
		}
		if t.section == "inbox" && v.InboxOpen > 0 {
			l.Badge = strconv.Itoa(v.InboxOpen)
		}

		n.Links = append(n.Links, l)
	}

	return n
}
