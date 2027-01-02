//go:build devsignin

package clienttest_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/dmikalova/login/client"
	"github.com/dmikalova/login/client/clienttest"
)

// signIn calls the handler and returns the cookies that it sets.
func signIn(
	t *testing.T,
	s *clienttest.Signer,
	query string,
) (*httptest.ResponseRecorder, []*http.Cookie) {
	t.Helper()

	rec := httptest.NewRecorder()
	s.Handler().
		ServeHTTP(rec, local(httptest.NewRequest(http.MethodGet, "http://localhost"+clienttest.Path+query, nil)))

	return rec, rec.Result().Cookies()
}

func TestPeople(t *testing.T) {
	s, err := clienttest.New(clienttest.Config{})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		query     string
		id        string
		admin     bool
		roles     int
		wantError bool
	}{
		{"", clienttest.DevUserID, false, 0, false},
		{"?as=user", clienttest.DevUserID, false, 0, false},
		{"?as=other", clienttest.DevOtherID, false, 0, false},
		{"?as=admin", clienttest.DevAdminID, true, 0, false},
		{"?as=roles", clienttest.DevRolesID, false, len(client.Roles), false},
	}

	for _, tc := range tests {
		t.Run(tc.query, func(t *testing.T) {
			rec, cookies := signIn(t, s, tc.query)
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("status = %d", rec.Code)
			}

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, c := range cookies {
				req.AddCookie(c)
			}

			var got *client.User

			h := s.Client().
				Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					got = client.UserFrom(r.Context())
				}))
			h.ServeHTTP(httptest.NewRecorder(), req)

			if got == nil {
				t.Fatal("not signed in")
			}

			if got.ID != tc.id || got.Admin != tc.admin || len(got.Roles) != tc.roles {
				t.Errorf("user = %+v", got)
			}
		})
	}
}

func TestOnlyLocalGet(t *testing.T) {
	s, _ := clienttest.New(clienttest.Config{})

	for _, tc := range []struct {
		method, url string
		want        int
	}{
		{http.MethodPost, "http://localhost/dev/sign-in?as=admin", http.StatusMethodNotAllowed},
		{http.MethodGet, "http://decks.keyforge.cards/dev/sign-in", http.StatusNotFound},
		{http.MethodGet, "http://127.0.0.1:8080/dev/sign-in", http.StatusSeeOther},
		{http.MethodGet, "http://[::1]:8080/dev/sign-in", http.StatusSeeOther},
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, local(httptest.NewRequest(tc.method, tc.url, nil)))

		if rec.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.url, rec.Code, tc.want)
		}
	}
}

func TestBadPerson(t *testing.T) {
	s, _ := clienttest.New(clienttest.Config{})

	rec, _ := signIn(t, s, "?as=root")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestNextIsALocalPath(t *testing.T) {
	s, _ := clienttest.New(clienttest.Config{})

	for next, want := range map[string]string{
		"/decks":             "/decks",
		"//evil.example":     "/",
		`/\evil.example`:     "/",
		"https://evil.test/": "/",
		"":                   "/",
		"/\t/evil.example":   "/",
		"/\n/evil.example":   "/",
		"/\r/evil.example":   "/",
	} {
		rec, _ := signIn(t, s, "?next="+url.QueryEscape(next))
		if got := rec.Header().Get("Location"); got != want {
			t.Errorf("next %q -> %q, want %q", next, got, want)
		}
	}
}

// A token of one Signer is not valid for another, and not for the live
// site: each Signer makes its own key.
func TestKeyIsOwn(t *testing.T) {
	a, _ := clienttest.New(clienttest.Config{})
	b, _ := clienttest.New(clienttest.Config{})

	_, cookies := signIn(t, a, "")
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	for _, c := range cookies {
		req.AddCookie(c)
	}

	var got *client.User

	b.Client().Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = client.UserFrom(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), req)

	if got != nil {
		t.Errorf("a token of another key signed in %+v", got)
	}
}

func TestMklvDomain(t *testing.T) {
	s, _ := clienttest.New(clienttest.Config{Domain: client.MklvTech})

	_, cookies := signIn(t, s, "")

	names := map[string]bool{}
	for _, c := range cookies {
		names[c.Name] = true
	}

	if !names["mklv_session"] || !names["mklv_signed_in"] {
		t.Errorf("cookies = %v", names)
	}
}

// local makes a request come from the loopback address.
func local(r *http.Request) *http.Request {
	r.RemoteAddr = "127.0.0.1:50000"

	return r
}

// The Host header is set by the client, so the remote address decides too.
func TestRemoteAddrMustBeLoopback(t *testing.T) {
	s, _ := clienttest.New(clienttest.Config{})

	rec := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "http://localhost/dev/sign-in?as=admin", nil)
	r.RemoteAddr = "192.168.1.20:50000"
	s.Handler().ServeHTTP(rec, r)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 for a remote address", rec.Code)
	}
}

func TestSessionsDiffer(t *testing.T) {
	s, _ := clienttest.New(clienttest.Config{})

	_, a := signIn(t, s, "?as=admin")
	_, u := signIn(t, s, "?as=user")

	if a[0].Value == u[0].Value {
		t.Error("two people have the same token")
	}
}
