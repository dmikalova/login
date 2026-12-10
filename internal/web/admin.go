package web

import (
	"strconv"
	"time"

	kfui "github.com/dmikalova/keyforge-ui"
	"github.com/dmikalova/mklv-ui/theme"

	"github.com/dmikalova/login/internal/visits"
)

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

	// Traffic is the report of the page views of TrafficDays days.
	Traffic     visits.Report
	TrafficDays int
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
	Name    string
	URL     string
	Preview string
	Tile    string
}

// previewRows lists the previews of every site, from keyforge-ui.
func previewRows() []PreviewRow {
	rows := make([]PreviewRow, 0, len(kfui.Apps))
	for _, a := range kfui.Apps {
		rows = append(rows, PreviewRow{
			Name:    a.Name,
			URL:     a.URL(),
			Preview: Asset(a.PreviewFile()),
			Tile:    Asset(a.TileFile()),
		})
	}

	return rows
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
