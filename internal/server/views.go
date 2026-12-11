package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/dmikalova/mklv-ui/ratelimit"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/queryerrors"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/visits"
	"github.com/dmikalova/login/internal/web"
)

// maxViewBody bounds the body of a view post.
const maxViewBody = 1 << 10

// apiView counts one page view of a keyforge.cards site (ADR 0002). The
// views.js script of mklv-ui posts {"path": "/..."} with the sign-in
// cookie and a text/plain body, so the browser sends no preflight. The first
// post of a 404 page has "notFound": true.
//
// The site is the host of the Origin header: a site of the return hosts,
// not the login or the admin host. The handler answers 204 to each post
// that it takes, also when it does not count it: a bot, an admin, or a
// client over the limit.
func (s *Server) apiView(w http.ResponseWriter, r *http.Request) {
	site, ok := s.viewSite(r.Header.Get("Origin"))
	if !ok {
		http.Error(w, "unknown site", http.StatusForbidden)

		return
	}

	var body struct {
		Path     string `json:"path"`
		NotFound bool   `json:"notFound"`
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxViewBody)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)

		return
	}

	path, ok := visits.Path(body.Path)
	if !ok {
		http.Error(w, "bad path", http.StatusBadRequest)

		return
	}

	defer w.WriteHeader(http.StatusNoContent)

	ua := r.UserAgent()
	if visits.IsBot(ua) || !s.viewBucket.AllowRequest(r, s.now()) {
		return
	}

	userID, admin := s.viewer(r)
	if admin {
		return
	}

	v, err := s.visits.For(r.Context(), userID, ratelimit.ClientIP(r), ua)
	if err != nil {
		s.log.Warn("make the visitor key", "error", err)

		return
	}

	if err := s.svc.Store.RecordView(r.Context(), store.PageView{
		Day:      v.Day,
		Visitor:  v.Key,
		Site:     site,
		Path:     path,
		SignedIn: v.SignedIn,
		NotFound: body.NotFound,
	}, v.Fold); err != nil {
		s.log.Warn("record a page view", "error", err)
	}
}

// viewer returns the user ID of the sign-in of a view, and whether the
// user is an admin. An expired access token still names its user: the
// signature is checked, and a count needs no fresh session. A view without
// a valid signature has no user.
func (s *Server) viewer(r *http.Request) (string, bool) {
	c, err := s.claims(r)
	if c == nil || (err != nil && !errors.Is(err, client.ErrExpired)) {
		return "", false
	}

	return c.Subject, c.Admin || s.svc.IsAdmin(c.Subject)
}

// viewSite returns the host of a site that may post views.
func (s *Server) viewSite(origin string) (string, bool) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return "", false
	}

	if s.o.Dev && u.Hostname() == "localhost" {
		return u.Host, true
	}

	if u.Scheme != "https" || u.Host == s.o.AdminHost || "https://"+u.Host == s.o.BaseURL {
		return "", false
	}

	return u.Host, slices.Contains(s.o.Returns.Hosts, u.Host)
}

// The period and the size of the Traffic page.
const (
	trafficDays   = 30
	trafficPages  = 50
	trafficErrors = 30
)

// adminTraffic shows the page views of the sites. The rows hold only daily
// visitor keys, so a read writes no audit entry.
func (s *Server) adminTraffic(w http.ResponseWriter, r *http.Request) {
	v := s.adminView(r, "traffic")
	since := store.Day(s.now()).AddDate(0, 0, -(trafficDays - 1))

	rows, err := s.svc.Store.PageViews(r.Context(), since)
	if err != nil {
		s.fail(w, r, "read the page views", err)

		return
	}

	v.Traffic = visits.NewReport(rows, trafficDays, trafficPages)
	v.TrafficDays = trafficDays

	errs, err := s.svc.Store.QueryErrors(r.Context(), since)
	if err != nil {
		s.fail(w, r, "read the search errors", err)

		return
	}

	v.QueryErrors = queryerrors.Top(errs, trafficErrors)
	s.render(w, r, http.StatusOK, web.AdminPage(v))
}
