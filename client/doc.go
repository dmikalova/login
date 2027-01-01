// Package client lets a site of keyforge.cards or mklv.tech use the accounts
// of the login service. It uses only the Go standard library.
//
// The login service signs a short access token (15 minutes, EdDSA) and puts
// it in the kf_session cookie on .keyforge.cards. A site checks the token
// offline against the public keys of the login service (its JWKS). The keys
// are cached, and a token with a new key ID fetches the keys again.
//
// # Adopt it on a site
//
// 1. Make one Client at start:
//
//	auth := client.New(client.Config{})
//
// A site on mklv.tech sets the domain. The login host is then
// login.mklv.tech, the cookie is mklv_session, and a token of keyforge.cards
// is not valid:
//
//	auth := client.New(client.Config{Domain: client.MklvTech})
//
// 2. Put the routes behind the middleware. It adds the user to the request
// context. A page navigation with an expired token goes through the refresh
// endpoint of the login service and comes back.
//
//	h := auth.Middleware(mux)
//
// 3. Put the state-changing routes (POST, PUT, PATCH and DELETE, which
// includes the Datastar POSTs) behind the cross-origin check:
//
//	h = client.CrossOrigin(client.OriginPolicy{Origins: []string{"https://chains.keyforge.cards"}})(h)
//
// 4. Read the user in a handler:
//
//	if u := client.UserFrom(r.Context()); u != nil { ... }
//
// 5. Link to the sign-in page with auth.SignInURL(pageURL) and to sign-out
// with auth.SignOutURL(pageURL).
//
// 6. Put the admin pages behind auth.RequireAdmin. It needs a sign-in in the
// last 15 minutes (step-up), and sends the admin to sign in again if not.
//
// 7. Put the routes that a program may call behind auth.RequireScope. A program
// has a personal token of the user and trades it for an access token with a
// scope. No other route accepts that token.
//
//	mux.Handle("/api/", auth.RequireScope(api, client.ScopeTasks))
//
// 8. Serve the deployed version for the status panel of the admin hub:
//
//	mux.Handle("GET /version", client.VersionHandler(version))
//
// See the README of the login repository for the full guide.
package client
