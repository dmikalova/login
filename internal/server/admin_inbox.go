package server

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

// inboxPage is the most items of the inbox list.
const inboxPage = 200

// inboxShows maps the show parameter of the inbox list to its filter.
var inboxShows = map[string]store.InboxFilter{
	"open":     store.InboxOpen,
	"snoozed":  store.InboxSnoozed,
	"resolved": store.InboxDone,
	"all":      store.InboxAll,
}

// adminInbox lists the inbox items. The list has the titles only, so it
// writes no audit entry. The item page does.
func (s *Server) adminInbox(w http.ResponseWriter, r *http.Request) {
	v := s.adminView(r, "inbox")

	v.InboxShow = r.URL.Query().Get("show")
	filter, ok := inboxShows[v.InboxShow]

	if !ok {
		v.InboxShow, filter = "open", store.InboxOpen
	}

	items, err := s.svc.Store.InboxItems(r.Context(), filter, inboxPage)
	if err != nil {
		s.fail(w, r, "read the inbox", err)

		return
	}

	for _, it := range items {
		v.Inbox = append(v.Inbox, inboxRow(it, s.now()))
	}

	s.render(w, r, http.StatusOK, web.AdminPage(v))
}

// adminInboxItem shows one item. An item can hold an email address or a
// message about a person, so each read writes the audit log.
func (s *Server) adminInboxItem(w http.ResponseWriter, r *http.Request) {
	it, ok := s.inboxItem(w, r)
	if !ok {
		return
	}

	s.auditInbox(r, "admin.inbox_read", it)

	v := s.adminView(r, "inbox")
	row := inboxRow(it, s.now())
	v.Item = &row
	s.render(w, r, http.StatusOK, web.AdminPage(v))
}

// adminInboxResolve marks an item resolved, then goes back to the list.
func (s *Server) adminInboxResolve(w http.ResponseWriter, r *http.Request) {
	s.setResolved(w, r, true)
}

// adminInboxReopen opens a resolved item again, then shows it.
func (s *Server) adminInboxReopen(w http.ResponseWriter, r *http.Request) {
	s.setResolved(w, r, false)
}

func (s *Server) setResolved(w http.ResponseWriter, r *http.Request, resolved bool) {
	it, ok := s.inboxItem(w, r)
	if !ok {
		return
	}

	admin := client.UserFrom(r.Context())

	// A zero time opens the item again.
	action, at, next := "admin.inbox_reopen", time.Time{}, "/inbox/"+it.Ref()
	if resolved {
		action, at, next = "admin.inbox_resolve", s.now(), "/inbox"
	}

	if err := s.svc.Store.ResolveInboxItem(r.Context(), it.ID, admin.ID, at); err != nil {
		s.fail(w, r, "change an inbox item", err)

		return
	}

	s.auditInbox(r, action, it)
	http.Redirect(w, r, s.adminBase(r)+next, http.StatusSeeOther)
}

// maxSnooze is the latest end of a snooze, from now.
const maxSnooze = 366 * 24 * time.Hour

// adminInboxSnooze hides an open item until the start of the day in the
// form, in the time zone of the admin. "wake" ends the snooze at once.
// Then it goes back to the list.
func (s *Server) adminInboxSnooze(w http.ResponseWriter, r *http.Request) {
	it, ok := s.inboxItem(w, r)
	if !ok {
		return
	}

	var until time.Time

	if r.PostFormValue("wake") == "" {
		day, err := time.ParseInLocation(
			time.DateOnly,
			r.PostFormValue("until"),
			web.Zone(r.Context()),
		)
		if err != nil || !day.After(s.now()) || day.After(s.now().Add(maxSnooze)) || it.Resolved() {
			v := s.adminView(r, "inbox")
			v.Error = "Pick a day after today and within a year, for an open item."
			row := inboxRow(it, s.now())
			v.Item = &row
			s.render(w, r, http.StatusBadRequest, web.AdminPage(v))

			return
		}

		until = day
	}

	if err := s.svc.Store.SnoozeInboxItem(r.Context(), it.ID, until); err != nil {
		s.fail(w, r, "snooze an inbox item", err)

		return
	}

	action := "admin.inbox_snooze"
	if until.IsZero() {
		action = "admin.inbox_wake"
	}

	s.auditInbox(r, action, it)
	http.Redirect(w, r, s.adminBase(r)+"/inbox", http.StatusSeeOther)
}

// inboxItem reads the item of the {id} path value. It answers 404 for an
// unknown item.
func (s *Server) inboxItem(w http.ResponseWriter, r *http.Request) (store.InboxItem, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		http.NotFound(w, r)

		return store.InboxItem{}, false
	}

	it, err := s.svc.Store.InboxItem(r.Context(), id)

	switch {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)

		return store.InboxItem{}, false
	case err != nil:
		s.fail(w, r, "read an inbox item", err)

		return store.InboxItem{}, false
	}

	return it, true
}

// auditInbox writes the audit entry of an inbox action. The target is the
// account of a follow-up, if the item has one.
func (s *Server) auditInbox(r *http.Request, action string, it store.InboxItem) {
	admin := client.UserFrom(r.Context())
	s.auditAdmin(r, admin.ID, action, it.AccountID,
		map[string]string{"item": it.Ref(), "kind": it.Kind})
}

func inboxRow(it store.InboxItem, now time.Time) web.InboxRow {
	row := web.InboxRow{
		ID: it.Ref(), Kind: it.Kind, Site: it.Site, Title: it.Title, Body: it.Body,
		AccountID: it.AccountID, FollowUp: it.FollowUp, CreatedAt: it.CreatedAt,
		ResolvedAt: it.ResolvedAt, ResolvedBy: it.ResolvedBy,
	}

	if it.Snoozed(now) {
		row.SnoozedUntil = it.SnoozedUntil
	}

	for _, f := range it.Fields {
		row.Fields = append(row.Fields, web.Field{Name: f.Name, Value: f.Value})
	}

	return row
}
