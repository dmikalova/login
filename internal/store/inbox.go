package store

import (
	"strconv"
	"time"
)

// The kinds of an inbox item.
const (
	// InboxFeedback is a message from the feedback form of a site.
	InboxFeedback = "feedback"
	// InboxEmail is an email to support@keyforge.cards.
	InboxEmail = "email"
	// InboxBounce is a login email that bounced.
	InboxBounce = "bounce"
	// InboxComplaint is a login email that a person marked as spam.
	InboxComplaint = "complaint"
	// InboxEvent is another SES event.
	InboxEvent = "event"
	// InboxSiteData is a delete of the data of a deleted account on a site
	// that keeps failing (ADR 0004).
	InboxSiteData = "site_data"
)

// InboxRetention keeps a resolved inbox item. Cleanup deletes it after
// this time. An open item stays.
const InboxRetention = 365 * 24 * time.Hour

// InboxField is one labeled value of an inbox item, such as the page of a
// feedback message or the sender of an email.
type InboxField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// InboxItem is one message in the inbox of the admin hub.
type InboxItem struct {
	ID   int64
	Kind string
	// Site is the host of the site of a feedback message, or "".
	Site   string
	Title  string
	Body   string
	Fields []InboxField
	// AccountID is the account of a reader who asks for a follow-up, or "".
	// The store clears it when the account is deleted.
	AccountID string
	// FollowUp is the channel of the follow-up, such as "email", or "".
	FollowUp   string
	CreatedAt  time.Time
	ResolvedAt time.Time
	// ResolvedBy is the user ID of the admin who resolved the item.
	ResolvedBy string
	// SnoozedUntil hides an open item from the open list and the open
	// count until that time. The zero time is no snooze.
	SnoozedUntil time.Time
}

// Snoozed reports whether an open item is snoozed at now.
func (i InboxItem) Snoozed(now time.Time) bool {
	return !i.Resolved() && i.SnoozedUntil.After(now)
}

// Resolved reports whether an admin resolved the item.
func (i InboxItem) Resolved() bool { return !i.ResolvedAt.IsZero() }

// Ref returns the item ID as text, such as "12".
func (i InboxItem) Ref() string { return strconv.FormatInt(i.ID, 10) }

// InboxFilter selects the items of a list.
type InboxFilter int

// The filters.
const (
	// InboxOpen is the items that are not resolved and not snoozed.
	InboxOpen InboxFilter = iota
	// InboxDone is the resolved items.
	InboxDone
	// InboxAll is every item: the open items first.
	InboxAll
	// InboxSnoozed is the open items that are snoozed.
	InboxSnoozed
)
