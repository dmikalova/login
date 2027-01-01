package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dmikalova/mklv-ui/layout"
	"github.com/dmikalova/mklv-ui/localday"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

// adminRoutes are the routes of the admin hub of the domain. Every page needs an
// admin (the allowlist of the config) with a sign-in in the last 15
// minutes, and an active session in the store. Every admin action that
// reads or changes user data writes the audit log.
func (s *Server) adminRoutes() http.Handler {
	mux := http.NewServeMux()
	s.common(mux)

	pages := http.NewServeMux()
	pages.HandleFunc("GET /{$}", s.adminOverview)
	pages.HandleFunc("GET /users", s.adminUsers)
	pages.HandleFunc("POST /users/{id}/export", s.adminExport)
	pages.HandleFunc("POST /users/{id}/delete", s.adminDelete)
	pages.HandleFunc("POST /users/{id}/roles", s.adminRoles)
	pages.HandleFunc("GET /roles", s.adminRolesPage)
	pages.HandleFunc("POST /roles/{role}/add", s.adminRoleAdd)
	pages.HandleFunc("POST /roles/{role}/remove", s.adminRoleRemove)
	pages.HandleFunc("GET /audit", s.adminAudit)

	if s.first() {
		s.keyforgePages(pages)
	}

	// Every other path gets the 404 page: the overview with a notice.
	pages.Handle("GET /", layout.NotFoundView(http.HandlerFunc(s.adminOverview)))

	guarded := s.client.Middleware(s.client.RequireAdmin(s.adminCheck(withZone(pages))))
	guarded = client.CrossOrigin(
		client.OriginPolicy{Origins: []string{"https://" + s.o.AdminHost}, Dev: s.o.Dev},
	)(
		guarded,
	)

	mux.Handle("/", guarded)

	if s.first() {
		s.hookRoutes(mux)
	}

	return mux
}

// keyforgePages adds the sections whose data is only of keyforge.cards.
func (s *Server) keyforgePages(pages *http.ServeMux) {
	pages.HandleFunc("GET /inbox", s.adminInbox)
	pages.HandleFunc("GET /inbox/{id}", s.adminInboxItem)
	pages.HandleFunc("POST /inbox/{id}/resolve", s.adminInboxResolve)
	pages.HandleFunc("POST /inbox/{id}/reopen", s.adminInboxReopen)
	pages.HandleFunc("POST /inbox/{id}/snooze", s.adminInboxSnooze)
	pages.HandleFunc("GET /traffic", s.adminTraffic)
	pages.HandleFunc("POST /discord", s.adminDiscordAdd)
	pages.HandleFunc("POST /discord/{id}/enable", s.adminDiscordEnable)
	pages.HandleFunc("POST /discord/{id}/delete", s.adminDiscordDelete)
	pages.HandleFunc("POST /discord/{id}/links", s.adminDiscordLinkAdd)
	pages.HandleFunc("POST /discord/{id}/links/delete", s.adminDiscordLinkDelete)
	pages.HandleFunc("GET /previews", s.adminPreviews)
	pages.HandleFunc("GET /themes", s.adminStatic("themes"))
}

// hookRoutes adds the hooks of the inbox and of the search errors.
func (s *Server) hookRoutes(mux *http.ServeMux) {
	// SNS posts from AWS with no session. The hook accepts only messages
	// that AWS signed for the allowed topics (package sns). The sites post
	// feedback and search error counts with the Google ID token of their
	// service account (package idtoken). The rate limit stops a stranger from making the hooks fetch
	// certificates or keys in a loop.
	for path, h := range map[string]http.Handler{
		"/hooks/sns":          s.o.Hook,
		"/hooks/feedback":     s.o.FeedbackHook,
		"/hooks/query-errors": s.o.QueryErrorsHook,
	} {
		if h == nil {
			continue
		}

		mux.Handle("POST "+path, s.limitHook(h))
	}
}

// limitHook puts a hook behind the hook rate limit.
func (s *Server) limitHook(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.hookBucket.AllowRequest(r, s.now()) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)

			return
		}

		h.ServeHTTP(w, r)
	})
}

// adminCheck checks the allowlist and the session in the store, so a
// removed admin or a revoked session stops at once, not when the token
// expires.
func (s *Server) adminCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := client.UserFrom(r.Context())
		if u == nil || !s.svc.IsAdmin(u.ID) {
			http.Error(w, "not an admin", http.StatusForbidden)

			return
		}

		sess, err := s.svc.Session(r.Context(), u.SessionID)
		if err != nil || sess.UserID != u.ID {
			http.Error(w, "the session ended", http.StatusUnauthorized)

			return
		}

		next.ServeHTTP(w, r)
	})
}

// adminBase is the path prefix of the hub: "" on the admin host, "/admin"
// on the login host in dev.
func (s *Server) adminBase(r *http.Request) string {
	if hostName(r.Host) != s.o.AdminHost {
		return "/admin"
	}

	return ""
}

func (s *Server) adminView(r *http.Request, section string) web.AdminView {
	v := web.AdminView{Section: section, Base: s.adminBase(r)}

	if u := client.UserFrom(r.Context()); u != nil {
		v.Me = &web.Me{
			ID:         u.ID,
			Name:       u.Name,
			Avatar:     u.Avatar,
			Admin:      true,
			AccountURL: s.accountHome(),
		}
	}

	if !s.first() {
		return v
	}

	// The menu shows the open items. A failed count shows 0: the page
	// still works.
	n, err := s.svc.Store.OpenInboxCount(r.Context())
	if err != nil {
		s.log.Warn("count the open inbox items", "error", err)
	}

	v.InboxOpen = n

	return v
}

func (s *Server) adminOverview(w http.ResponseWriter, r *http.Request) {
	v := s.adminView(r, "")

	n, err := s.svc.Store.UserCount(r.Context())
	if err != nil {
		s.fail(w, r, "count the users", err)

		return
	}

	v.UserTotal = n

	// The counts have no domain, so only the first hub shows them.
	if s.first() {
		counts, err := s.svc.Store.DailyCounts(r.Context(), s.now().AddDate(0, 0, -30))
		if err != nil {
			s.fail(w, r, "read the counts", err)

			return
		}

		v.Counts = countRows(counts)
	}

	v.Sites = s.status.Check(r.Context())
	s.render(w, r, http.StatusOK, web.AdminPage(v))
}

// countRows joins the sign-in and sign-up counts of each day and provider.
func countRows(counts []store.DailyCount) []web.CountRow {
	rows := map[string]*web.CountRow{}

	for _, c := range counts {
		day := c.Day.Format(time.DateOnly)
		k := day + "/" + c.Provider

		row, ok := rows[k]
		if !ok {
			row = &web.CountRow{Day: day, Provider: c.Provider}
			rows[k] = row
		}

		if c.Kind == store.KindSignUp {
			row.SignUps += c.Count
		} else {
			row.SignIns += c.Count
		}
	}

	out := make([]web.CountRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, *r)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day > out[j].Day
		}

		return out[i].Provider < out[j].Provider
	})

	return out
}

func (s *Server) adminUsers(w http.ResponseWriter, r *http.Request) {
	v := s.adminView(r, "users")
	v.Query = r.URL.Query().Get("q")

	if v.Query != "" {
		users, err := s.svc.Store.FindUsers(r.Context(), v.Query)
		if err != nil {
			s.fail(w, r, "find users", err)

			return
		}

		for _, u := range users {
			row, err := s.adminUser(r, u)
			if err != nil {
				s.fail(w, r, "load a user", err)

				return
			}

			v.Users = append(v.Users, row)
		}

		admin := client.UserFrom(r.Context())
		s.auditAdmin(
			r,
			admin.ID,
			"admin.user_lookup",
			"",
			map[string]string{"results": strconv.Itoa(len(users))},
		)
	}

	s.render(w, r, http.StatusOK, web.AdminPage(v))
}

func (s *Server) adminUser(r *http.Request, u store.User) (web.AdminUser, error) {
	ids, err := s.svc.Store.Identities(r.Context(), u.ID)
	if err != nil {
		return web.AdminUser{}, err
	}

	sessions, err := s.svc.Store.Sessions(r.Context(), u.ID)
	if err != nil {
		return web.AdminUser{}, err
	}

	active := 0

	for _, ss := range sessions {
		if ss.Active(s.now()) {
			active++
		}
	}

	row := web.AdminUser{ID: u.ID, Name: u.Name, CreatedAt: u.CreatedAt, Sessions: active}
	for _, role := range s.domain.Roles() {
		row.Roles = append(row.Roles, web.RoleRow{Name: role, Has: slices.Contains(u.Roles, role)})
	}

	for _, id := range ids {
		row.Identities = append(row.Identities, web.IdentityRow{
			ID: id.ID, Provider: id.Provider, Label: s.providerLabel(id.Provider),
			Detail: identityDetail(id), LastUsed: id.LastUsedAt,
		})
	}

	return row, nil
}

func (s *Server) auditAdmin(
	r *http.Request,
	actor, action, target string,
	detail map[string]string,
) {
	if err := s.svc.Audit(
		r.Context(),
		store.AuditEntry{ActorID: actor, Action: action, TargetID: target, Detail: detail},
	); err != nil {
		s.log.Error("write the audit log", "action", action, "error", err)
	}
}

func (s *Server) adminExport(w http.ResponseWriter, r *http.Request) {
	admin := client.UserFrom(r.Context())
	id := r.PathValue("id")

	if _, err := s.svc.Store.User(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)

		return
	}

	// The audit entry comes first: no export leaves without a record.
	if err := s.svc.Audit(
		r.Context(),
		store.AuditEntry{ActorID: admin.ID, Action: "admin.user_export", TargetID: id},
	); err != nil {
		s.fail(w, r, "write the audit log", err)

		return
	}

	s.sendExport(w, r, id)
}

// adminRoles replaces the site roles of a user on the domain with the checked
// roles of the form. It ignores a role of another domain in the form, and keeps
// the stored ones.
func (s *Server) adminRoles(w http.ResponseWriter, r *http.Request) {
	admin := client.UserFrom(r.Context())
	id := r.PathValue("id")

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)

		return
	}

	u, err := s.svc.Store.User(r.Context(), id)

	switch {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)

		return
	case err != nil:
		s.fail(w, r, "load a user", err)

		return
	}

	roles := slices.DeleteFunc(slices.Clone(u.Roles), s.ownRole)

	for _, role := range r.PostForm["role"] {
		if s.ownRole(role) {
			roles = append(roles, role)
		}
	}

	switch err := s.svc.Store.SetRoles(r.Context(), id, roles); {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)

		return
	case err != nil:
		s.fail(w, r, "set the roles", err)

		return
	}

	s.auditAdmin(
		r,
		admin.ID,
		"admin.user_roles",
		id,
		map[string]string{"roles": strings.Join(roles, ",")},
	)

	http.Redirect(w, r, s.adminBase(r)+"/users?q="+url.QueryEscape(id), http.StatusSeeOther)
}

func (s *Server) adminDelete(w http.ResponseWriter, r *http.Request) {
	admin := client.UserFrom(r.Context())
	id := r.PathValue("id")
	v := s.adminView(r, "users")

	if r.FormValue("confirm") != id {
		v.Error = "Type the user ID to confirm the delete."
		s.render(w, r, http.StatusBadRequest, web.AdminPage(v))

		return
	}

	pending, err := s.deleteAccount(r.Context(), id, admin.ID)

	switch {
	case errors.Is(err, store.ErrNotFound):
		v.Error = "No user has that ID."
	case err != nil:
		s.fail(w, r, "delete a user", err)

		return
	default:
		v.Notice = strings.TrimSpace(
			"The user is deleted and signed out everywhere. " + adminPendingNote(pending),
		)
	}

	s.render(w, r, http.StatusOK, web.AdminPage(v))
}

func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request) {
	v := s.adminView(r, "audit")

	entries, err := s.recentAudit(r.Context(), 200)
	if err != nil {
		s.fail(w, r, "read the audit log", err)

		return
	}

	for _, e := range entries {
		detail, _ := json.Marshal(e.Detail)
		if len(e.Detail) == 0 {
			detail = nil
		}

		v.Audit = append(
			v.Audit,
			web.AuditRow{
				At:     e.At,
				Actor:  e.ActorID,
				Action: e.Action,
				Target: e.TargetID,
				Detail: string(detail),
			},
		)
	}

	s.render(w, r, http.StatusOK, web.AdminPage(v))
}

// recentAudit returns the entries of the domain. While no other domain has a
// hub, the first hub returns every entry, so no entry is without a reader.
func (s *Server) recentAudit(ctx context.Context, limit int) ([]store.AuditEntry, error) {
	if s.first() && !slices.ContainsFunc(s.others, (*Server).hubOn) {
		return s.svc.Store.RecentAudit(ctx, limit)
	}

	return s.svc.Store.DomainAudit(ctx, s.svc.Config.HashTag, limit)
}

// adminStatic serves a hub page that shows only build-time data: the
// previews and the themes of keyforge-ui.
func (s *Server) adminPreviews(w http.ResponseWriter, r *http.Request) {
	v := s.adminView(r, "previews")
	v.Previews = s.previews.Rows(r.Context())
	s.render(w, r, http.StatusOK, web.AdminPage(v))
}

func (s *Server) adminStatic(section string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.render(w, r, http.StatusOK, web.AdminPage(s.adminView(r, section)))
	}
}

// withZone gives the admin pages the time zone of the tz cookie, so they
// show the times in the local time of the reader.
func withZone(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Cookie")
		next.ServeHTTP(w, r.WithContext(web.WithZone(r.Context(), localday.Zone(r))))
	})
}
