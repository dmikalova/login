package client

import (
	"net/http"
	"slices"
)

// The site roles. An admin gives them to a user on the admin hub. A role
// gives rights on a site, not on the login service.
const (
	// RoleCodexJudge drafts rulings and approves them on
	// codex.keyforge.cards.
	RoleCodexJudge = "codex-judge"
	// RoleCodexEditor edits the wording of rulings and publishes them on
	// codex.keyforge.cards.
	RoleCodexEditor = "codex-editor"
	// RoleCodexProposer proposes new rulings and changes on
	// codex.keyforge.cards, without an approval.
	RoleCodexProposer = "codex-proposer"
	// RoleCodexViewer reads the rulings on codex.keyforge.cards.
	RoleCodexViewer = "codex-viewer"
	// RoleCodexEditorTiming edits and publishes the Comprehensive Timing
	// Chart on codex.keyforge.cards.
	RoleCodexEditorTiming = "codex-editor-timing"
	// RoleCodexJudgeAgentic sees the agentic proposals on
	// codex.keyforge.cards: the proposals that an agent wrote, before they
	// go to the reviewers.
	RoleCodexJudgeAgentic = "codex-judge-agentic"
	// RoleTasksUser uses tasks.mklv.tech with the data of the user.
	RoleTasksUser = "tasks-user"
)

// NoAccessPath is the page of the login host for a signed-in user without
// the role of a site. Only a domain with closed sites has it.
const NoAccessPath = "/no-access"

// Roles lists every site role: the roles of keyforge.cards, then the roles of
// mklv.tech.
var Roles = slices.Concat(KeyforgeRoles, MklvRoles)

// KeyforgeRoles lists the site roles of keyforge.cards, in the order of its
// admin hub: the Codex roles from the fewest rights to the most.
var KeyforgeRoles = slices.Clone(DiscordRoles)

// MklvRoles lists the site roles of mklv.tech. An admin has all of them there
// (ADR 0008).
var MklvRoles = []string{RoleTasksUser}

// DiscordRoles lists the site roles that a Discord role may give (ADR
// 0007): every Codex role, so a server admin can give the editor roles too.
// A role of mklv.tech is never here. A server admin must not give access to
// the tools of mklv.tech.
var DiscordRoles = []string{
	RoleCodexViewer, RoleCodexProposer, RoleCodexJudge, RoleCodexJudgeAgentic,
	RoleCodexEditor, RoleCodexEditorTiming,
}

// LegacyRoles maps the old names of the Codex roles to the new ones. The
// login service renames the stored roles at start, and a token from before
// the rename reads with the new names.
var LegacyRoles = map[string]string{
	"rulings-judge":               RoleCodexJudge,
	"rulings-editor":              RoleCodexEditor,
	"rulings-proposer":            RoleCodexProposer,
	"rulings-viewer":              RoleCodexViewer,
	"rulings-editor-timing-chart": RoleCodexEditorTiming,
	"rulings-agentic":             RoleCodexJudgeAgentic,
	"codex-editor-timing-chart":   RoleCodexEditorTiming,
	"codex-agentic":               RoleCodexJudgeAgentic,
}

// currentRoles gives each role its current name.
func currentRoles(roles []string) []string {
	if roles == nil {
		return nil
	}

	out := make([]string, len(roles))
	for i, r := range roles {
		if n, ok := LegacyRoles[r]; ok {
			r = n
		}

		out[i] = r
	}

	return out
}

// Roles returns the site roles of the sites of the domain. The admin hub of
// the domain gives only these.
func (d Domain) Roles() []string {
	switch d {
	case KeyforgeCards:
		return KeyforgeRoles
	case MklvTech:
		return MklvRoles
	default:
		return nil
	}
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
//   - A user without the roles gets 403. On mklv.tech, a navigation goes to
//     the page NoAccessPath of the login host, where the user can sign out.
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
		case !u.HasRole(roles...) && c.domain == MklvTech && IsNavigation(r):
			http.Redirect(w, r, c.loginURL+NoAccessPath, http.StatusSeeOther)
		case !u.HasRole(roles...):
			http.Error(w, "you do not have the role for this page", http.StatusForbidden)
		default:
			next.ServeHTTP(w, r)
		}
	})
}
