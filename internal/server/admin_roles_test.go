package server

import (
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
