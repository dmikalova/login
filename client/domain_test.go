package client

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestDomainNames pins the names that the sites and the browsers know.
func TestDomainNames(t *testing.T) {
	if KeyforgeCards.LoginURL() != DefaultLoginURL || KeyforgeCards.Audience() != DefaultAudience ||
		KeyforgeCards.SessionCookie() != CookieName ||
		KeyforgeCards.RefreshedCookie() != RefreshedCookie ||
		KeyforgeCards.SignedInCookie() != "kf_signed_in" {
		t.Error("the names of keyforge.cards changed")
	}

	if MklvTech.LoginURL() != "https://login.mklv.tech" || MklvTech.Audience() != "mklv.tech" ||
		MklvTech.SessionCookie() != "mklv_session" ||
		MklvTech.RefreshedCookie() != "mklv_refreshed" ||
		MklvTech.SignedInCookie() != "mklv_signed_in" {
		t.Error("the names of mklv.tech changed")
	}
}

// TestDefaultDomain checks that a site with an empty config stays on
// keyforge.cards.
func TestDefaultDomain(t *testing.T) {
	c := New(Config{})
	if c.domain != KeyforgeCards || c.verifier.Issuer != DefaultLoginURL ||
		c.verifier.Audience != DefaultAudience || c.AccountURL() != DefaultLoginURL+"/account" {
		t.Errorf("client %+v, verifier %+v", c, c.verifier)
	}
}

// TestDomainIsolation sends a token of each domain to a site of each domain,
// fresh and expired. An expired token of the other domain must not start a
// refresh.
func TestDomainIsolation(t *testing.T) {
	pub, priv := newKey(t)

	for _, from := range []Domain{KeyforgeCards, MklvTech} {
		for _, to := range []Domain{KeyforgeCards, MklvTech} {
			for _, age := range []time.Duration{time.Minute, time.Hour} {
				cl := claims()
				cl.Issuer, cl.Audience = from.LoginURL(), from.Audience()

				site := New(Config{
					Domain: to, Keys: StaticKeys{"k1": pub},
					Now: func() time.Time { return t0.Add(age) },
				})

				r := httptest.NewRequest(http.MethodGet, "https://site.example/", nil)
				r.AddCookie(&http.Cookie{
					Name: to.SessionCookie(), Value: sign(t, priv, "k1", cl),
				})

				want := Anonymous

				if from == to {
					want = SignedIn
					if age == time.Hour {
						want = Expired
					}
				}

				if u, s := site.Authenticate(r); s != want || (u != nil) != (want == SignedIn) {
					t.Errorf("%s to %s after %v: %v, want %v", from, to, age, s, want)
				}
			}
		}
	}
}

// TestDomainCookieName checks that a site reads only the cookie of its own
// domain.
func TestDomainCookieName(t *testing.T) {
	pub, priv := newKey(t)
	cl := claims()
	cl.Issuer, cl.Audience = MklvTech.LoginURL(), MklvTech.Audience()

	site := New(Config{
		Domain: MklvTech, Keys: StaticKeys{"k1": pub}, Now: func() time.Time { return t0 },
	})
	r := httptest.NewRequest(http.MethodGet, "https://tasks.mklv.tech/", nil)
	r.AddCookie(&http.Cookie{Name: CookieName, Value: sign(t, priv, "k1", cl)})

	if u, s := site.Authenticate(r); u != nil || s != Anonymous {
		t.Errorf("the site reads %s: %v", CookieName, s)
	}
}

// TestDomainRefresh checks that an expired token goes through the login host
// of the domain one time.
func TestDomainRefresh(t *testing.T) {
	pub, priv := newKey(t)
	cl := claims()
	cl.Issuer, cl.Audience = MklvTech.LoginURL(), MklvTech.Audience()

	h := New(Config{
		Domain: MklvTech, Keys: StaticKeys{"k1": pub},
		Now: func() time.Time { return t0.Add(time.Hour) },
	}).Middleware(http.NotFoundHandler())

	r := httptest.NewRequest(http.MethodGet, "https://tasks.mklv.tech/x", nil)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.AddCookie(&http.Cookie{
		Name: MklvTech.SessionCookie(), Value: sign(t, priv, "k1", cl),
	})

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if loc := w.Header().Get("Location"); !strings.HasPrefix(
		loc, "https://login.mklv.tech/refresh?return=https%3A%2F%2Ftasks.mklv.tech%2Fx",
	) {
		t.Errorf("refresh at %q", loc)
	}

	r.AddCookie(&http.Cookie{Name: MklvTech.RefreshedCookie(), Value: "1"})

	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("a redirect loop: %d", w.Code)
	}
}

// TestBearerWithDomainCookie checks that a Bearer header does not open the
// cross-origin check for a request with the session cookie of any domain.
func TestBearerWithDomainCookie(t *testing.T) {
	h := CrossOrigin(OriginPolicy{Origins: []string{"https://tasks.mklv.tech"}})(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))

	for _, d := range []Domain{KeyforgeCards, MklvTech} {
		r := httptest.NewRequest(http.MethodPost, "https://tasks.mklv.tech/x", nil)
		r.Header.Set("Authorization", "Bearer abc")
		r.Header.Set("Origin", "https://evil.example")
		r.AddCookie(&http.Cookie{Name: d.SessionCookie(), Value: "t"})

		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)

		if w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", d, w.Code)
		}
	}
}

// TestNoAccess checks that a closed site refuses each user without its role,
// also an admin and a user with the roles of the other domain.
func TestNoAccess(t *testing.T) {
	pub, priv := newKey(t)
	site := New(Config{
		Domain: MklvTech, Keys: StaticKeys{"k1": pub}, Now: func() time.Time { return t0 },
	})
	h := site.Middleware(
		site.RequireRole(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTeapot)
		}), RoleTasksUser),
	)

	for _, tc := range []struct {
		name  string
		roles []string
		admin bool
		mode  string
		want  int
		loc   string
	}{
		{"the role", []string{RoleTasksUser}, false, "navigate", http.StatusTeapot, ""},
		{"no role", nil, false, "navigate", http.StatusSeeOther, "https://login.mklv.tech/no-access"},
		{"an admin", nil, true, "navigate", http.StatusSeeOther, "https://login.mklv.tech/no-access"},
		{
			"other roles", DiscordRoles, false, "navigate", http.StatusSeeOther,
			"https://login.mklv.tech/no-access",
		},
		{"no role on an API", nil, false, "cors", http.StatusForbidden, ""},
	} {
		cl := claims()
		cl.Issuer, cl.Audience = MklvTech.LoginURL(), MklvTech.Audience()
		cl.Roles, cl.Admin = tc.roles, tc.admin

		r := httptest.NewRequest(http.MethodGet, "https://tasks.mklv.tech/", nil)
		r.Header.Set("Sec-Fetch-Mode", tc.mode)
		r.AddCookie(&http.Cookie{Name: MklvTech.SessionCookie(), Value: sign(t, priv, "k1", cl)})

		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)

		if w.Code != tc.want || w.Header().Get("Location") != tc.loc {
			t.Errorf("%s: %d %q", tc.name, w.Code, w.Header().Get("Location"))
		}
	}
}

// TestDiscordGivesNoMklvRole keeps the tools of mklv.tech out of the hands of
// the admins of a Discord server.
func TestDiscordGivesNoMklvRole(t *testing.T) {
	if slices.Contains(DiscordRoles, RoleTasksUser) || !KnownRole(RoleTasksUser) {
		t.Errorf("Discord roles %v, roles %v", DiscordRoles, Roles)
	}
}
