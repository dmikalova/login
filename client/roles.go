package client

import (
	"net/http"
	"slices"
)

// The site roles. An admin gives them to a user on the admin hub. A role
// gives rights on a site, not on the login service.
const (
	// RoleRulingsJudge drafts rulings and approves them on
	// codex.keyforge.cards.
	RoleRulingsJudge = "rulings-judge"
	// RoleRulingsEditor edits the wording of rulings and gives the editor
	// approval on codex.keyforge.cards.
	RoleRulingsEditor = "rulings-editor"
	// RoleRulingsProposer proposes new rulings and changes on
	// codex.keyforge.cards. without an approval.
	RoleRulingsProposer = "rulings-proposer"
	// RoleRulingsViewer reads the rulings review on codex.keyforge.cards.
	RoleRulingsViewer = "rulings-viewer"
	// RoleRulingsEditorTimingChart edits and publishes the Comprehensive
	// Timing Chart on codex.keyforge.cards.
	RoleRulingsEditorTimingChart = "rulings-editor-timing-chart"
	// RoleRulingsAgentic sees the agentic proposals on codex.keyforge.cards:
	// the proposals that an agent wrote, before they go to the reviewers.
	RoleRulingsAgentic = "rulings-agentic"
)

// Roles lists every site role, in the order of the admin hub.
var Roles = []string{
	RoleRulingsJudge, RoleRulingsEditor, RoleRulingsProposer, RoleRulingsViewer,
	RoleRulingsEditorTimingChart, RoleRulingsAgentic,
}

// KnownRole reports whether a role is in Roles.
func KnownRole(role string) bool {
	return slices.Contains(Roles, role)
}

// HasRole reports whether the user has at least one of the roles.
func (u *User) HasRole(roles ...string) bool {
	if u == nil {
		return false
	}

	for _, r := range roles {
		if slices.Contains(u.Roles, r) {
			return true
		}
	}

	return false
}

// RequireRole lets only a user with at least one of the roles through. Put
// it inside Middleware.
//
//   - No user: a navigation goes to the sign-in page; another request gets
//     401.
//   - A user without the roles gets 403.
//
// A role change reaches the token at the next refresh, within 15 minutes.
// It also sets X-Robots-Tag: noindex on every response.
func (c *Client) RequireRole(next http.Handler, roles ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Cache-Control", "no-store")

		u := UserFrom(r.Context())

		switch {
		case u == nil:
			c.RequireUser(next).ServeHTTP(w, r)
		case !u.HasRole(roles...):
			http.Error(w, "you do not have the role for this page", http.StatusForbidden)
		default:
			next.ServeHTTP(w, r)
		}
	})
}
