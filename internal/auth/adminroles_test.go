package auth

import (
	"context"
	"slices"
	"testing"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
)

// TestAdminRoles checks that an admin has the roles of a domain only there,
// and only while the admin is in the allowlist.
func TestAdminRoles(t *testing.T) {
	f := newFixture(t)
	admin := store.User{ID: store.NewID(), Roles: []string{client.RoleCodexViewer}}
	f.svc.Config.Admins = []string{admin.ID}

	mklv := f.svc.ForDomain(Config{Admins: []string{admin.ID}, AdminRoles: client.MklvRoles}, nil)
	former := f.svc.ForDomain(Config{AdminRoles: client.MklvRoles}, nil)

	for _, tc := range []struct {
		name string
		svc  *Service
		user store.User
		want bool
	}{
		{"an admin on mklv.tech", mklv, admin, true},
		{"an admin on keyforge.cards", f.svc, admin, false},
		{"a user on mklv.tech", mklv, store.User{ID: store.NewID()}, false},
		{"a former admin on mklv.tech", former, admin, false},
	} {
		got := tc.svc.Roles(context.Background(), tc.user)
		if slices.Contains(got, client.RoleTasksUser) != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}

		if len(tc.user.Roles) > 0 && !slices.Contains(got, client.RoleCodexViewer) {
			t.Errorf("%s lost the stored role: %v", tc.name, got)
		}
	}
}
