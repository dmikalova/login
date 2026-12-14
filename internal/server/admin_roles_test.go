package server

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
)

func TestAdminRoles(t *testing.T) {
	h := newHarness(t)

	admin := h.browser(t)
	admin.signIn("https://keyforge.cards/")
	h.srv.svc.Config.Admins = []string{admin.subject()}
	admin.signIn("https://keyforge.cards/")

	h.google.ext.Subject, h.google.ext.Email = "g-2", "bob@example.com"
	bob := h.browser(t)
	bob.signIn("https://keyforge.cards/")
	id := bob.subject()

	form := url.Values{"role": {client.RoleRulingsJudge, "admin", client.RoleRulingsJudge}}

	w := adminRequest(admin, "/users/"+id+"/roles", http.MethodPost, form)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("set the roles: %d %s", w.Code, w.Body)
	}

	u, err := h.store.User(context.Background(), id)
	if err != nil || !slices.Equal(u.Roles, []string{client.RoleRulingsJudge}) {
		t.Fatalf("roles = %v, %v", u.Roles, err)
	}

	bob.signIn("https://keyforge.cards/")

	c, err := h.srv.verifier.Verify(context.Background(), bob.cookies[client.CookieName])
	if err != nil || !slices.Equal(c.Roles, []string{client.RoleRulingsJudge}) {
		t.Fatalf("token roles = %v, %v", c, err)
	}

	// /api/me gives the roles, so the sites can show the links of a role.
	w = bob.do(http.MethodGet, base+"/api/me", nil, siteFetch)
	if !bytes.Contains(w.Body.Bytes(), []byte(`"roles":["`+client.RoleRulingsJudge+`"]`)) {
		t.Fatalf("api me has no roles: %s", w.Body)
	}

	w = admin.do(http.MethodGet, base+"/api/me", nil, siteFetch)
	if !bytes.Contains(w.Body.Bytes(), []byte(`"roles":[]`)) {
		t.Fatalf("api me without roles: %s", w.Body)
	}

	audit, _ := h.store.AuditFor(context.Background(), id)
	if !slices.ContainsFunc(
		audit,
		func(e store.AuditEntry) bool { return e.Action == "admin.user_roles" },
	) {
		t.Errorf("no audit entry: %+v", audit)
	}

	w = adminRequest(admin, "/users/"+store.NewID()+"/roles", http.MethodPost, form)
	if w.Code != http.StatusNotFound {
		t.Errorf("an unknown user: %d", w.Code)
	}

	if w := adminRequest(
		bob,
		"/users/"+id+"/roles",
		http.MethodPost,
		form,
	); w.Code != http.StatusForbidden {
		t.Errorf("a non-admin: %d", w.Code)
	}
}

func TestAdminRolesPage(t *testing.T) {
	h := newHarness(t)

	admin := h.browser(t)
	admin.signIn("https://keyforge.cards/")
	h.srv.svc.Config.Admins = []string{admin.subject()}
	admin.signIn("https://keyforge.cards/")

	h.google.ext.Subject, h.google.ext.Email = "g-2", "bob@example.com"
	bob := h.browser(t)
	bob.signIn("https://keyforge.cards/")
	id := bob.subject()

	add := "/roles/" + client.RoleRulingsEditor + "/add"

	if w := adminRequest(
		admin,
		add,
		http.MethodPost,
		url.Values{"user": {"BOB@example.com"}},
	); w.Code != http.StatusSeeOther {
		t.Fatalf("add by email: %d %s", w.Code, w.Body)
	}

	w := adminRequest(admin, "/roles", http.MethodGet, nil)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(id)) ||
		!bytes.Contains(w.Body.Bytes(), []byte(roleDescriptions[client.RoleRulingsJudge])) {
		t.Fatalf("roles page: %d", w.Code)
	}

	if w := adminRequest(
		admin,
		add,
		http.MethodPost,
		url.Values{"user": {"nobody@example.com"}},
	); w.Code != http.StatusBadRequest {
		t.Errorf("add an unknown user: %d", w.Code)
	}

	if w := adminRequest(
		admin,
		"/roles/admin/add",
		http.MethodPost,
		url.Values{"user": {id}},
	); w.Code != http.StatusNotFound {
		t.Errorf("an unknown role: %d", w.Code)
	}

	remove := "/roles/" + client.RoleRulingsEditor + "/remove"
	if w := adminRequest(
		admin,
		remove,
		http.MethodPost,
		url.Values{"user_id": {id}},
	); w.Code != http.StatusSeeOther {
		t.Fatalf("remove: %d", w.Code)
	}

	if u, _ := h.store.User(context.Background(), id); len(u.Roles) != 0 {
		t.Errorf("roles after the remove: %v", u.Roles)
	}
}

func TestEveryRoleHasADescription(t *testing.T) {
	for _, role := range client.Roles {
		if roleDescriptions[role] == "" {
			t.Errorf("%s has no description", role)
		}
	}
}
