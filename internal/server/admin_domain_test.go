package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/internal/store"
)

// kfHub and mklvHub are the origins of the two admin hubs.
const (
	kfHub   = "https://admin.keyforge.cards"
	mklvHub = "https://admin.mklv.tech"
)

func (d side) hub() string {
	if d.domain == client.MklvTech {
		return mklvHub
	}

	return kfHub
}

// makeAdmin signs in on a side as the first user and makes the user an admin
// of both domains. The next sign-in has the admin flag.
func (b *browser) makeAdmin(d side) string {
	b.t.Helper()
	b.signInAt(d, d.site+"/")

	users, err := b.h.store.UsersWithVerifiedEmail(context.Background(), "ada@example.com")
	if err != nil || len(users) != 1 {
		b.t.Fatalf("users %v %v", users, err)
	}

	b.h.setAdmins(users...)
	b.signInAt(d, d.site+"/")

	return users[0]
}

func (h *harness) setAdmins(ids ...string) {
	h.srv.svc.Config.Admins = ids
	h.srv.others[0].svc.Config.Admins = ids
	h.srv.status.sites, h.srv.others[0].status.sites = nil, nil
}

// secondUser makes a user who is not an admin.
func (h *harness) secondUser(t *testing.T) store.User {
	t.Helper()

	u, _, err := h.store.CreateUser(
		context.Background(),
		store.User{Name: "Bob", Username: "bob"},
		store.Identity{
			Provider: store.ProviderEmail, Subject: "bob@example.com",
			Email: "bob@example.com", EmailVerified: true,
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	return u
}

// visit opens a page of the hub of a side, as a navigation.
func (b *browser) visit(d side, path string) (int, string, string) {
	b.t.Helper()

	w := b.do(http.MethodGet, d.hub()+path, nil, map[string]string{"Sec-Fetch-Mode": "navigate"})

	return w.Code, w.Header().Get("Location"), inlineRe.ReplaceAllString(w.Body.String(), "")
}

// submit posts a form of the hub of a side.
func (b *browser) submit(d side, path string, form url.Values) int {
	b.t.Helper()

	return b.do(http.MethodPost, d.hub()+path, form, map[string]string{"Origin": d.hub()}).Code
}

// TestHubsRefuseTheOtherDomain opens each hub with the session of the other
// domain: with its own cookies, with the cookies under the names of the
// domain of the hub, and as a bearer token.
func TestHubsRefuseTheOtherDomain(t *testing.T) {
	eachDirection(t, func(t *testing.T, h *harness, from, to side) {
		b := h.browser(t)
		id := b.makeAdmin(from)

		if code, _, _ := b.visit(from, "/"); code != http.StatusOK {
			t.Fatalf("its own hub: %d", code)
		}

		signIn := to.base + "/?return=" + url.QueryEscape(to.hub()+"/")
		access := b.cookies[from.domain.SessionCookie()]
		thief := h.browser(t)

		for name, cookies := range map[string]map[string]string{
			"its cookies":     b.cookies,
			"renamed cookies": renamed(b.cookies, from.domain, to.domain),
		} {
			thief.cookies = cookies
			if code, loc, _ := thief.visit(to, "/"); code != http.StatusSeeOther || loc != signIn {
				t.Errorf("%s: %d %s", name, code, loc)
			}

			if code := thief.submit(
				to, "/users/"+id+"/delete", url.Values{"confirm": {id}},
			); code != http.StatusUnauthorized {
				t.Errorf("%s: a delete gives %d", name, code)
			}
		}

		thief.cookies = map[string]string{}

		w := thief.do(http.MethodGet, to.hub()+"/", nil,
			map[string]string{"Authorization": "Bearer " + access})
		if w.Code != http.StatusUnauthorized {
			t.Errorf("bearer: %d", w.Code)
		}

		if n, _ := h.store.UserCount(context.Background()); n != 1 {
			t.Error("the other domain deleted the account")
		}
	})
}

// TestHubGuards checks each guard on both hubs.
func TestHubGuards(t *testing.T) {
	eachDirection(t, func(t *testing.T, h *harness, d, _ side) {
		b := h.browser(t)

		if code, loc, _ := b.visit(d, "/users?q=x"); code != http.StatusSeeOther ||
			loc != d.base+"/?return="+url.QueryEscape(d.hub()+"/users?q=x") {
			t.Errorf("no sign-in: %d %s", code, loc)
		}

		b.signInAt(d, d.site+"/")

		if code, _, _ := b.visit(d, "/"); code != http.StatusForbidden {
			t.Errorf("not an admin: %d", code)
		}

		id := b.makeAdmin(d)
		h.setAdmins()

		if code, _, _ := b.visit(d, "/"); code != http.StatusForbidden {
			t.Errorf("a removed admin: %d", code)
		}

		h.setAdmins(id)

		if err := h.store.RevokeUserSessions(context.Background(), id, *h.now); err != nil {
			t.Fatal(err)
		}

		if code, _, _ := b.visit(d, "/"); code != http.StatusUnauthorized {
			t.Errorf("a revoked session: %d", code)
		}

		b.signInAt(d, d.site+"/")

		for _, origin := range []string{
			d.site, d.base, kfSide.hub(), mklvSide.hub(), "https://evil.example",
		} {
			want := http.StatusForbidden
			if origin == d.hub() {
				want = http.StatusSeeOther
			}

			w := b.do(http.MethodPost, d.hub()+"/users/"+id+"/roles", url.Values{},
				map[string]string{"Origin": origin})
			if w.Code != want {
				t.Errorf("a form of %s: %d, want %d", origin, w.Code, want)
			}
		}
	})
}

// TestHubStepUp checks that an old sign-in goes to the login host of the same
// domain, and comes back to the page of the hub.
func TestHubStepUp(t *testing.T) {
	h := newDomainHarness(t)
	b := h.browser(t)
	b.makeAdmin(mklvSide)
	*h.now = h.now.Add(16 * time.Minute)

	_, loc, _ := b.visit(mklvSide, "/users")
	if want := mklvBase + "/refresh?return=" + url.QueryEscape(mklvHub+"/users"); loc != want {
		t.Fatalf("expired token: %s", loc)
	}

	if loc = b.get(loc).Header().Get("Location"); loc != mklvHub+"/users" {
		t.Fatalf("refresh goes to %s", loc)
	}

	_, loc, _ = b.visit(mklvSide, "/users")
	if want := mklvBase + "/?reauth=1&return=" + url.QueryEscape(mklvHub+"/users"); loc != want {
		t.Fatalf("step-up: %s", loc)
	}

	if loc = b.signInAt(mklvSide, mklvHub+"/users").Header().Get("Location"); loc !=
		mklvHub+"/users" {
		t.Fatalf("the sign-in goes to %s", loc)
	}

	if code, _, _ := b.visit(mklvSide, "/users"); code != http.StatusOK {
		t.Errorf("after the step-up: %d", code)
	}
}

// TestHubRolesPerDomain checks that each hub shows and changes only the roles
// of its domain, and that the roles of the other domain survive.
func TestHubRolesPerDomain(t *testing.T) {
	ctx := context.Background()

	eachDirection(t, func(t *testing.T, h *harness, d, other side) {
		b := h.browser(t)
		b.makeAdmin(d)
		u := h.secondUser(t)

		own, foreign := d.domain.Roles()[0], other.domain.Roles()[0]

		roles := func() []string {
			t.Helper()

			got, err := h.store.User(ctx, u.ID)
			if err != nil {
				t.Fatal(err)
			}

			return got.Roles
		}

		if err := h.store.SetRoles(ctx, u.ID, []string{foreign}); err != nil {
			t.Fatal(err)
		}

		for _, path := range []string{"/roles", "/users?q=bob"} {
			_, _, page := b.visit(d, path)
			if !strings.Contains(page, own) {
				t.Errorf("%s has no %s", path, own)
			}

			for _, role := range other.domain.Roles() {
				if strings.Contains(page, role) {
					t.Errorf("%s shows %s", path, role)
				}
			}
		}

		both := []string{own, foreign}
		slices.Sort(both)

		for _, step := range []struct {
			name, path string
			form       url.Values
			code       int
			want       []string
		}{
			{
				"save its own role", "/users/" + u.ID + "/roles",
				url.Values{"role": {own}}, http.StatusSeeOther, both,
			},
			{
				"clear the roles", "/users/" + u.ID + "/roles",
				url.Values{}, http.StatusSeeOther, []string{foreign},
			},
			{
				"add its own role", "/roles/" + own + "/add",
				url.Values{"user": {u.ID}}, http.StatusSeeOther, both,
			},
			{
				"remove the other role", "/roles/" + foreign + "/remove",
				url.Values{"user_id": {u.ID}}, http.StatusNotFound, both,
			},
			{
				"remove its own role", "/roles/" + own + "/remove",
				url.Values{"user_id": {u.ID}}, http.StatusSeeOther, []string{foreign},
			},
		} {
			if code := b.submit(d, step.path, step.form); code != step.code {
				t.Errorf("%s: %d, want %d", step.name, code, step.code)
			}

			if got := roles(); !slices.Equal(got, step.want) {
				t.Errorf("%s: roles %v, want %v", step.name, got, step.want)
			}
		}

		if err := h.store.SetRoles(ctx, u.ID, nil); err != nil {
			t.Fatal(err)
		}

		if code := b.submit(
			d, "/users/"+u.ID+"/roles", url.Values{"role": {foreign}},
		); code != http.StatusSeeOther || len(roles()) != 0 {
			t.Errorf("save the other role: %d %v", code, roles())
		}

		if code := b.submit(
			d, "/roles/"+foreign+"/add", url.Values{"user": {u.ID}},
		); code != http.StatusNotFound || len(roles()) != 0 {
			t.Errorf("add the other role: %d %v", code, roles())
		}
	})
}

// TestMklvHubSections checks that the hub of mklv.tech has only the sections
// with data of mklv.tech, and names no site of keyforge.cards outside the
// notes about the shared account.
func TestMklvHubSections(t *testing.T) {
	h := newDomainHarness(t)

	hooks := 0
	hook := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hooks++ })
	mklv := h.srv.others[0]
	mklv.o.Hook, mklv.o.FeedbackHook, mklv.o.QueryErrorsHook = hook, hook, hook
	h.h = h.srv.Handler()

	b := h.browser(t)
	b.makeAdmin(mklvSide)

	_, _, page := b.visit(mklvSide, "/")
	for path, on := range map[string]bool{
		"/": true, "/users": true, "/roles": true, "/audit": true,
		"/inbox": false, "/traffic": false, "/previews": false, "/themes": false,
	} {
		want := http.StatusNotFound
		if on {
			want = http.StatusOK
		}

		code, _, body := b.visit(mklvSide, path)
		if code != want {
			t.Errorf("%s: %d, want %d", path, code, want)
		}

		if linked := strings.Contains(page, `href="`+path+`"`); linked != on {
			t.Errorf("the overview links %s: %v", path, linked)
		}

		for _, bad := range []string{"KF Cards", "admin.keyforge.cards", "Discord role sync", "codex"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s shows %q", path, bad)
			}
		}
	}

	for _, path := range []string{
		"/inbox/1/resolve", "/discord", "/discord/1/enable",
		"/hooks/sns", "/hooks/feedback", "/hooks/query-errors",
	} {
		code := b.submit(mklvSide, path, url.Values{})
		if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: %d", path, code)
		}
	}

	if hooks != 0 {
		t.Errorf("%d posts reached a hook", hooks)
	}
}

// TestHubAuditPerDomain checks that each hub lists only the entries of its
// own domain.
func TestHubAuditPerDomain(t *testing.T) {
	h := newDomainHarness(t)
	b := h.browser(t)
	b.makeAdmin(kfSide)
	b.signInAt(mklvSide, mklvSide.site+"/")
	u := h.secondUser(t)

	b.visit(kfSide, "/users?q=bob")
	b.submit(mklvSide, "/roles/"+client.RoleTasksUser+"/add", url.Values{"user": {u.ID}})

	_, _, kf := b.visit(kfSide, "/audit")
	_, _, mklv := b.visit(mklvSide, "/audit")

	const lookup, roles = "admin.user_lookup", "admin.user_roles"
	if !strings.Contains(kf, lookup) || strings.Contains(kf, roles) {
		t.Error("the keyforge.cards audit log is wrong")
	}

	if !strings.Contains(mklv, roles) || strings.Contains(mklv, lookup) {
		t.Error("the mklv.tech audit log is wrong")
	}
}

// TestHubAccountIsShared checks that both hubs list each account, and that the
// page says that an export and a delete are for the whole account.
func TestHubAccountIsShared(t *testing.T) {
	eachDirection(t, func(t *testing.T, h *harness, d, _ side) {
		b := h.browser(t)
		b.makeAdmin(d)
		u := h.secondUser(t)

		_, _, page := b.visit(d, "/users?q=bob@example.com")
		if !strings.Contains(page, u.ID) ||
			!strings.Contains(page, "the whole account, on keyforge.cards and mklv.tech") {
			t.Error("the page does not tell that the account is shared")
		}

		w := b.do(http.MethodPost, d.hub()+"/users/"+u.ID+"/export", url.Values{},
			map[string]string{"Origin": d.hub()})
		if body, _ := io.ReadAll(w.Body); w.Code != http.StatusOK ||
			!bytes.Contains(body, []byte("bob@example.com")) {
			t.Errorf("export: %d", w.Code)
		}

		if code := b.submit(
			d, "/users/"+u.ID+"/delete", url.Values{"confirm": {u.ID}},
		); code != http.StatusOK {
			t.Errorf("delete: %d", code)
		}

		if _, err := h.store.User(context.Background(), u.ID); err == nil {
			t.Error("the account is still there")
		}
	})
}

// TestMklvHubOff checks the domain without its hub: the host gets the answer
// of an unknown host, login.mklv.tech does not trust it, and the audit log of
// the other hub still shows the entries of mklv.tech.
func TestMklvHubOff(t *testing.T) {
	h := newHarnessWith(t, func(o *Options) {
		secondDomain(o)

		d := &o.Domains[0]
		d.AdminHost = ""
		d.Returns.Hosts = slices.DeleteFunc(
			d.Returns.Hosts,
			func(host string) bool { return host == "admin.mklv.tech" },
		)
	})
	b := h.browser(t)
	b.makeAdmin(mklvSide)

	w := b.do(http.MethodGet, mklvHub+"/", nil, map[string]string{"Sec-Fetch-Mode": "navigate"})
	if !bytes.Contains(w.Body.Bytes(), []byte("Login to KF Cards")) {
		t.Errorf("the host: %d", w.Code)
	}

	if loc := b.signInAt(mklvSide, mklvHub+"/").Header().Get("Location"); loc !=
		"https://mklv.tech/" {
		t.Errorf("a sign-in goes to %s", loc)
	}

	if w := b.do(
		http.MethodPost, mklvBase+"/logout", url.Values{}, map[string]string{"Origin": mklvHub},
	); w.Code != http.StatusForbidden {
		t.Errorf("login.mklv.tech trusts the host: %d", w.Code)
	}

	if err := h.srv.others[0].svc.Audit(
		context.Background(), store.AuditEntry{Action: "account.delete"},
	); err != nil {
		t.Fatal(err)
	}

	b.signInAt(kfSide, kfSide.site+"/")

	if _, _, page := b.visit(kfSide, "/audit"); !strings.Contains(page, "account.delete") {
		t.Error("no hub shows the mklv.tech entries")
	}
}

// TestHubPolicy checks that the header of a hub can call the login host of
// its domain and no other one.
func TestHubPolicy(t *testing.T) {
	eachDirection(t, func(t *testing.T, h *harness, d, other side) {
		csp := h.browser(t).get(d.hub() + "/health").Header().Get("Content-Security-Policy")
		if !strings.Contains(csp, "connect-src 'self' "+d.base+";") ||
			strings.Contains(csp, other.base) {
			t.Errorf("policy %s", csp)
		}
	})
}
