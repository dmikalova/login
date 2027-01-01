package server

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
	"github.com/dmikalova/login/internal/web"
)

// roleDescriptions tell the admin what each site role allows. Every role of
// client.Roles needs one: a test checks it.
var roleDescriptions = map[string]string{
	client.RoleCodexJudge: "Drafts rulings and approves them on codex.keyforge.cards.",
	client.RoleCodexEditor: "Edits the wording of rulings and publishes them after the judge approvals " +
		"on codex.keyforge.cards.",
	client.RoleCodexProposer: "Proposes new rulings and changes on codex.keyforge.cards, with no approval.",
	client.RoleCodexViewer:   "Reads the rulings on codex.keyforge.cards and changes nothing.",
	client.RoleCodexEditorTiming: "Approves and publishes the edits of the Comprehensive Timing Chart " +
		"on codex.keyforge.cards.",
	client.RoleCodexJudgeAgentic: "Sees the agentic proposals on codex.keyforge.cards and moves them " +
		"to the reviewers or discards them.",
	client.RoleTasksUser: "Uses tasks.mklv.tech with the data of the user.",
}

// ownRole reports whether the hub of the domain may show and change a role. A
// hub never changes a role of another domain.
func (s *Server) ownRole(role string) bool { return slices.Contains(s.domain.Roles(), role) }

// adminRolesPage lists each site role of the domain and the users who have it.
func (s *Server) adminRolesPage(w http.ResponseWriter, r *http.Request) {
	v := s.adminView(r, "roles")
	s.renderRoles(w, r, v, http.StatusOK)
}

func (s *Server) renderRoles(w http.ResponseWriter, r *http.Request, v web.AdminView, status int) {
	for _, role := range s.domain.Roles() {
		users, err := s.svc.Store.UsersWithRole(r.Context(), role)
		if err != nil {
			s.fail(w, r, "list the role members", err)

			return
		}

		g := web.RoleGroup{Name: role, Description: roleDescriptions[role]}
		for _, u := range users {
			g.Members = append(
				g.Members,
				web.RoleMember{ID: u.ID, Name: u.Name, Username: u.Username},
			)
		}

		v.Roles = append(v.Roles, g)
	}

	if s.first() {
		sync, err := s.discordSync(r)
		if err != nil {
			s.fail(w, r, "read the Discord role sync", err)

			return
		}

		v.Discord = &sync
	}

	s.render(w, r, status, web.AdminPage(v))
}

// adminRoleAdd gives a role to the one user that the form names by user ID,
// email or user name.
func (s *Server) adminRoleAdd(w http.ResponseWriter, r *http.Request) {
	role := r.PathValue("role")
	if !s.ownRole(role) {
		http.NotFound(w, r)

		return
	}

	v := s.adminView(r, "roles")

	users, err := s.svc.Store.FindUsers(r.Context(), r.FormValue("user"))
	if err != nil {
		s.fail(w, r, "find a user", err)

		return
	}

	switch len(users) {
	case 0:
		v.Error = "No user has that user ID, email or user name."
		s.renderRoles(w, r, v, http.StatusBadRequest)

		return
	case 1:
	default:
		v.Error = "More than one user matches. Use the user ID."
		s.renderRoles(w, r, v, http.StatusBadRequest)

		return
	}

	if !s.changeRole(w, r, users[0], role, true) {
		return
	}

	http.Redirect(w, r, s.adminBase(r)+"/roles", http.StatusSeeOther)
}

// adminRoleRemove takes a role from a user.
func (s *Server) adminRoleRemove(w http.ResponseWriter, r *http.Request) {
	role := r.PathValue("role")
	if !s.ownRole(role) {
		http.NotFound(w, r)

		return
	}

	u, err := s.svc.Store.User(r.Context(), r.FormValue("user_id"))

	switch {
	case errors.Is(err, store.ErrNotFound):
		http.NotFound(w, r)

		return
	case err != nil:
		s.fail(w, r, "load a user", err)

		return
	}

	if !s.changeRole(w, r, u, role, false) {
		return
	}

	http.Redirect(w, r, s.adminBase(r)+"/roles", http.StatusSeeOther)
}

// changeRole adds or removes one role of a user and writes the audit log.
// It reports whether it worked; on failure it wrote the response.
func (s *Server) changeRole(
	w http.ResponseWriter,
	r *http.Request,
	u store.User,
	role string,
	add bool,
) bool {
	roles := slices.DeleteFunc(slices.Clone(u.Roles), func(x string) bool { return x == role })
	if add {
		roles = append(roles, role)
	}

	if err := s.svc.Store.SetRoles(r.Context(), u.ID, roles); err != nil {
		s.fail(w, r, "set the roles", err)

		return false
	}

	admin := client.UserFrom(r.Context())
	s.auditAdmin(
		r,
		admin.ID,
		"admin.user_roles",
		u.ID,
		map[string]string{"roles": strings.Join(roles, ",")},
	)

	return true
}
