package visits

import (
	"cmp"
	"slices"
	"time"

	"github.com/dmikalova/login/internal/store"
)

// Day is the traffic of all the sites on one UTC day.
type Day struct {
	Day time.Time
	// Visitors is the number of different visitors. One visitor on two
	// sites counts once.
	Visitors int
	// SignedIn is the number of visitors with a sign-in.
	SignedIn int
	Views    int
	// Pages is the mean number of different pages of a visitor.
	Pages float64
}

// Site is the traffic of one site over the period of a report.
type Site struct {
	Site string
	// VisitorDays is the sum of the daily visitors. A visitor on two days
	// counts twice: the key of a visitor changes each day.
	VisitorDays int
	// PerDay is VisitorDays divided by the days of the report.
	PerDay float64
	Views  int
	// Pages is the mean number of different pages of a visitor on a day.
	Pages float64
}

// Page is one page over the period of a report.
type Page struct {
	Site        string
	Path        string
	VisitorDays int
	Views       int
}

// Bucket is the number of visitor days with a number of different pages in
// a range.
type Bucket struct {
	Label string
	Count int
}

// Report is the traffic of a period.
type Report struct {
	Days  []Day
	Sites []Site
	Pages []Page
	// Depth groups the visitor days by their number of different pages.
	Depth []Bucket
	// NotFound is the 404 paths with the most visitor days. A 404 is not a
	// page view: the other parts leave it out.
	NotFound []Page
	// NotFoundViews is the number of 404 views of the period.
	NotFoundViews int
}

// depth is the upper bound of each Bucket; the last is open.
var depth = []struct {
	max   int
	label string
}{
	{1, "1 page"},
	{2, "2 pages"},
	{5, "3–5 pages"},
	{20, "6–20 pages"},
	{0, "21 or more"},
}

// NewReport sums the rows of days days, from the newest day back. It keeps
// the topPages pages and 404 paths with the most visitor days.
func NewReport(rows []store.PageView, days, topPages int) Report {
	var notFound []store.PageView

	rows = slices.DeleteFunc(slices.Clone(rows), func(r store.PageView) bool {
		if r.NotFound {
			notFound = append(notFound, r)
		}

		return r.NotFound
	})

	type dayVisitor struct {
		day     string
		visitor string
	}

	type siteVisitor struct {
		site string
		dv   dayVisitor
	}

	visitorPages := map[dayVisitor]int{}
	signedIn := map[dayVisitor]bool{}
	siteVisitorPages := map[siteVisitor]int{}
	dayViews := map[string]int{}
	dayOf := map[string]time.Time{}
	siteViews := map[string]int{}

	for _, r := range rows {
		dv := dayVisitor{r.Day.Format(time.DateOnly), string(r.Visitor)}
		visitorPages[dv]++
		signedIn[dv] = signedIn[dv] || r.SignedIn
		siteVisitorPages[siteVisitor{r.Site, dv}]++
		dayViews[dv.day] += r.Views
		dayOf[dv.day] = r.Day
		siteViews[r.Site] += r.Views
	}

	var rep Report

	byDay := map[string]*Day{}
	buckets := make([]Bucket, len(depth))

	for i, b := range depth {
		buckets[i].Label = b.label
	}

	for dv, n := range visitorPages {
		d := byDay[dv.day]
		if d == nil {
			d = &Day{Day: dayOf[dv.day], Views: dayViews[dv.day]}
			byDay[dv.day] = d
		}

		d.Visitors++
		d.Pages += float64(n)

		if signedIn[dv] {
			d.SignedIn++
		}

		for i, b := range depth {
			if b.max == 0 || n <= b.max {
				buckets[i].Count++

				break
			}
		}
	}

	for _, d := range byDay {
		d.Pages /= float64(d.Visitors)
		rep.Days = append(rep.Days, *d)
	}

	slices.SortFunc(rep.Days, func(a, b Day) int { return b.Day.Compare(a.Day) })

	bySite := map[string]*Site{}

	for sv, n := range siteVisitorPages {
		s := bySite[sv.site]
		if s == nil {
			s = &Site{Site: sv.site, Views: siteViews[sv.site]}
			bySite[sv.site] = s
		}

		s.VisitorDays++
		s.Pages += float64(n)
	}

	for _, s := range bySite {
		s.Pages /= float64(s.VisitorDays)
		if days > 0 {
			s.PerDay = float64(s.VisitorDays) / float64(days)
		}

		rep.Sites = append(rep.Sites, *s)
	}

	slices.SortFunc(rep.Sites, func(a, b Site) int {
		return cmp.Or(cmp.Compare(b.VisitorDays, a.VisitorDays), cmp.Compare(a.Site, b.Site))
	})

	rep.Pages = topOf(rows, topPages)
	rep.NotFound = topOf(notFound, topPages)

	for _, r := range notFound {
		rep.NotFoundViews += r.Views
	}

	if len(visitorPages) > 0 {
		rep.Depth = buckets
	}

	return rep
}

// topOf sums the rows of each page, and keeps the n pages with the most
// visitor days.
func topOf(rows []store.PageView, n int) []Page {
	type pageKey struct{ site, path string }

	pages := map[pageKey]*Page{}

	for _, r := range rows {
		pk := pageKey{r.Site, r.Path}
		if pages[pk] == nil {
			pages[pk] = &Page{Site: r.Site, Path: r.Path}
		}

		pages[pk].VisitorDays++
		pages[pk].Views += r.Views
	}

	out := make([]Page, 0, len(pages))
	for _, p := range pages {
		out = append(out, *p)
	}

	slices.SortFunc(out, func(a, b Page) int {
		return cmp.Or(
			cmp.Compare(b.VisitorDays, a.VisitorDays),
			cmp.Compare(b.Views, a.Views),
			cmp.Compare(a.Site+a.Path, b.Site+b.Path),
		)
	})

	if len(out) > n {
		out = out[:n]
	}

	return out
}
