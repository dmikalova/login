# login

Conventions for this repository. The design is in
`docs/adr/0001-go-login-with-own-sessions.md`. The page view counter is in
`docs/adr/0002-count-page-views-without-cookies.md`. The admin inbox is in
`docs/adr/0003-admin-inbox.md`. The export and the delete of the site data
are in `docs/adr/0004-site-data-in-export-and-delete.md`. The site roles are
in `docs/adr/0005-site-roles-in-the-token.md`. The site roles from Discord
roles are in `docs/adr/0007-site-roles-from-discord-roles.md`. The second
domain, mklv.tech, is in `docs/adr/0008-a-second-domain-with-its-own-sessions.md`.
The personal tokens of the programs are in
`docs/adr/0009-personal-tokens-with-a-scope.md`.

## Validation

Each commit must build and pass `go build ./... && go test ./...`. Run
`mage ci:fix && mage ci:check` before calling work done. It must print
`ALL GREEN`. The check fails when a `.templ` file changed without
`mage templ`.

Load a changed page in headless Chrome before you push. Look for console
errors and Content Security Policy errors.

## Package layout

| Path                    | Role                                                         |
| ----------------------- | ------------------------------------------------------------ |
| `client`                | The package that the sites import. Standard library only.    |
| `client/clienttest`     | The test sign-in. Only with the build tag `devsignin`.       |
| `cmd/login`             | The Cloud Run entrypoint                                     |
| `internal/config`       | Reading `/secrets/config.json` and the environment           |
| `internal/store`        | The Store interface, Postgres, and Memory for tests          |
| `internal/seal`         | The keys derived from the KEK: seal, open, MAC, token hash   |
| `internal/keys`         | The signing keys: rotation, JWKS, signing                    |
| `internal/auth`         | The account rules: sign-in, link, sessions, tokens, email    |
| `internal/oauth`        | Google (OIDC) and Discord (OAuth 2)                          |
| `internal/pow`          | The proof-of-work challenge of the email form                |
| `internal/mail`         | Amazon SES                                                   |
| `internal/sns`          | Checks the AWS signature of SNS messages                     |
| `internal/inbox`        | The admin inbox: the SES and feedback hooks, Discord notices |
| `internal/discordroles` | The site roles from Discord roles (ADR 0007)                 |
| `internal/sitedata`     | The export and the delete of the account data on the sites   |
| `idtoken`               | Checks the service ID tokens. The sites import it too.       |
| `internal/avatar`       | The card art avatars and the crop rule                       |
| `internal/visits`       | The page view counter: daily keys, bot filter, report        |
| `internal/server`       | The routes of the login hosts and the admin hubs             |
| `internal/web`          | templ pages and the embedded static files                    |
| `db/schema.hcl`         | The Atlas schema that CI applies                             |

## Rules

- **Use a new browser feature as an enhancement.** A Baseline Newly available
  feature is allowed if the page still works without it. Do not add a
  polyfill. Do not use a feature that only one browser engine has.
- **Keep `client` on the standard library.** Every site imports it.
- **Store no raw token.** Store the SHA-256 hash of a refresh token, a
  personal token, an email token and a used challenge.
- **A token with a scope is never a session (ADR 0009).** Keep its own type,
  its own audience and no session ID. Do not add the admin flag or the roles
  to `client.ScopedClaims`. Only `client.RequireScope` accepts it. Do not
  change `released` in `client/scope_test.go`.
- **Put a new token of a program in `personal_tokens`.** Add a scope to
  `client.Scopes` for it. Do not put it in `sessions`. The agents of the owner
  use these tokens too. Do not add a Google identity for them.
- **A zero `store.PersonalToken.ExpiresAt` is a token that never ends.** Use
  `Ended` to check the end. Do not compare the time.
- **No secret in a log, an error or a URL.** The email link is the one
  token in a URL; its page does not use it on GET.
- **No signature-skipping fallback.** A token that fails a check is not
  valid.
- **A provider without its secrets is off, not an error.** The service must
  start with any provider missing.
- **Every admin action that reads or changes user data writes the audit
  log.**
- **Every account delete goes through `Server.deleteAccount`.** It stores a
  pending delete for each site before the account goes (ADR 0004). Do not
  call `auth.Service.Delete` from a route.
- **Exact return hosts only.** Add a host to `config.DefaultReturnHosts`, or
  to `config.MklvReturnHosts` for mklv.tech. Do not add a wildcard. Do not put
  a host in both lists.
- **Keep the domains apart (ADR 0008).** In a route, take each cookie name,
  URL and return host from the `Server` value. Do not build a URL from the
  `Host` header. Hash a stored token with `auth.Service.hash`.
- **An admin hub handles only its own domain (ADR 0008).** Take the roles from
  `client.Domain.Roles`. Keep the stored roles of the other domain. Put a
  section with data of keyforge.cards only in `Server.keyforgePages`. Write an
  audit entry with `auth.Service.Audit`, which adds the domain.
- **Never change a `kf_` cookie, or the issuer or audience of
  keyforge.cards.** A change signs every person out.
- **No third-party resource on a page.** The Content Security Policy in
  `internal/server/server.go` enforces it.
- **Commit the generated templ code.**
- A change to the cookies, the stored data or the token claims changes the
  privacy policy (keyforge.cards repository, `internal/web/legal.templ`),
  the ADR and the README in the same change.
