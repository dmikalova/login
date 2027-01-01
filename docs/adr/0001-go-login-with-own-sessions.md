# 0001: Go login with its own sessions, JWKS and email links

Status: accepted (2026-12-03). This ADR replaces the Deno login service in
front of Supabase Auth.

## Context

The keyforge.cards sites need accounts: first for the account basics, later
for the minigame progress. The old `login` service was Deno and Hono in front
of Supabase Auth, with Google only. It had these flaws:

- It kept no refresh token. A session ended when the Supabase token expired.
- `/callback?token=` accepted any string.
- Its token check skipped the signature when the check failed.
- It loaded third-party CDN scripts and Google One Tap.

The privacy standard (project-standards ADR 0012) allows no third-party
script and no consent banner. Accounts need data export and deletion before
launch. keyforge-data ADR 0009 planned Go OIDC with Google and Discord.

## Decision

**The login service is a Go service at login.keyforge.cards. It keeps its own
users, sessions and keys in the `login` schema. It signs short access tokens
that every site checks offline.**

### Providers

| Provider | Protocol                                   | Verified email signal |
| -------- | ------------------------------------------ | --------------------- |
| Google   | OIDC code flow, PKCE (S256), state, nonce  | `email_verified`      |
| Discord  | OAuth 2 code flow, PKCE, state, `@me`      | `verified`            |
| Email    | A single-use link through Amazon SES       | The click on the link |

- The server runs every flow. No page loads a provider SDK or One Tap.
- The state, the nonce and the PKCE verifier travel in a sealed cookie
  (`kf_oauth`, AES-256-GCM, 10 minutes, path `/callback/`). The callback
  compares the state in constant time.
- A provider without its secrets is off. Its button does not show, and the
  service logs a warning. So the service deploys before the secrets exist.

### Accounts and linking

- A user has one or more identities. The last identity cannot go.
- **Merge rule.** A new identity joins an existing user only if the provider
  reports the email as verified and exactly one user has that verified
  email. An unverified email makes a separate account. The user can link it
  later, while signed in, from the account page.
- A link refuses an identity of another user, and a verified email of
  another user.
- Each new user gets the art of a random card as the avatar. The user row
  keeps only the card ID and the crop rule version. The service computes the
  crop box (`internal/avatar`). A card without art is never offered. A
  gigantic creature always crops its art half.

### Sessions and tokens

| Credential   | Where                                         | Lifetime                     |
| ------------ | --------------------------------------------- | ---------------------------- |
| Access token | `kf_session` cookie on `.keyforge.cards`      | 15 minutes inside the token  |
| Refresh      | `kf_refresh` cookie, login host, `/refresh`   | Rolling, 1 year without use  |
| Hint         | `kf_signed_in` cookie on `.keyforge.cards`    | Same as the access cookie    |
| Session      | `login.sessions` row                          | Rolling, 1 year without use  |

- The `kf_session` and `kf_refresh` cookies are HttpOnly, Secure and
  SameSite=Lax. The sites match the cookie by its exact name.
- The `kf_signed_in` cookie is `1` while a sign-in lives. It holds no ID.
  It is Secure and SameSite=Lax, but not HttpOnly: the account cache of
  mklv-ui reads it. The cache shows the last known avatar before the first
  paint, only when the cookie is there. So a sign-out on one site also
  clears the avatar on the other sites. The service sets it with the
  access cookie and clears it with the access cookie. It is part of the
  sign-in, so it is strictly necessary (project-standards ADR 0012).
- Without the cookie, the header script does not ask `/api/me`. A
  signed-out page thus makes no request to the login host. The service
  sets a missing cookie on each path that finds a valid session: the
  sign-in page, `/api/me`, the account pages and refresh. A session from
  before the cookie thus comes back with one click on Sign in. The sign-in
  page sends an expired access token through refresh one time first. The
  service clears the cookie on each path that finds no valid session, so a
  stale cookie does not make the sites ask on each page. An expired access
  token keeps the cookie, because the script refreshes it.
- The access token is a JWS with EdDSA (Ed25519) and a key ID. It carries the
  user ID, the session ID, the auth time, the name (the user name, ADR 0006), the user name
  (`usr`, when the user set one), the avatar, the admin flag and the site
  roles (`rol`, ADR 0005).
- The sites check it offline against `/.well-known/jwks.json`. The client
  package caches the keys for an hour, and fetches again for an unknown key
  ID, at most once a minute.
- A refresh token works once. Each use gives a new one. A second use more
  than 20 seconds later revokes the session and writes an audit entry
  (reuse detection). A second use inside 20 seconds, from two tabs at once,
  changes nothing.
- Sign-out revokes the session. "Sign out everywhere" revokes every session.
  An account delete revokes all and deletes the user. A site sees a
  revocation within 15 minutes, when the access token expires. The login
  host checks the store on each request, so it sees it at once.

### Keys

- The signing keys are in the store. The private key is sealed with the key
  encryption key (KEK) of the config. Tofu makes the KEK.
- A key signs for 30 days. A new key is in the JWKS for 2 hours before it
  signs. An old key stays in the JWKS for 45 days. The service deletes a key
  after 90 days.

### Email links

- The form needs a proof of work (ALTCHA style, served by this service, no
  cookie, no third party) and passes per-IP and per-email limits.
- The answer is always "check your email". A limited request sends nothing
  and looks the same.
- A link works once, for 15 minutes. The store keeps only its SHA-256 hash.
- Opening the link does not use it, so a mail scanner uses nothing. A POST
  uses it.
- A cookie (`kf_email`) binds the link to the browser that asked. In another
  browser, the page shows the masked address and asks to confirm.

### Requests

- Return URLs match an exact host list over https, or localhost in dev.
- Every state-changing request passes SameSite=Lax and an Origin or Referer
  check. The client package gives the sites the same check.
- The JSON API allows CORS only for the keyforge.cards origins.

### Admin

- The admin allowlist is a config value. An admin page needs a sign-in in
  the last 15 minutes (step-up). The hub also checks the allowlist and the
  session in the store on each request.
- Every admin lookup, export and delete writes the audit log.

### Privacy

- The lawful basis is the contract (GDPR Art. 6(1)(b)). Accounts are for
  people 13 and over. The sign-in page and the privacy policy say so.
- The privacy policy and the terms of use are on keyforge.cards
  (`https://keyforge.cards/privacy`, `https://keyforge.cards/terms`). They
  cover every keyforge.cards site and the accounts. The login host serves
  no privacy page; its pages link to these two.
- The data is private. There are no public profiles.
- Export and delete are on the account page and in the API.
- The daily counts hold no user ID.

### Database

- The service starts on Supabase Postgres (the `mklv` database), in the
  `login` schema. It moves to Cloud SQL later, with the other schemas.
- The service does not read `auth.users`. The old `domain_logins` table goes.

## Consequences

- [ADR 0008](0008-a-second-domain-with-its-own-sessions.md) replaces this
  line: the `tasks` app on mklv.tech loses its login.
- [ADR 0008](0008-a-second-domain-with-its-own-sessions.md) replaces this
  line: login.mklv.tech goes away, and login.keyforge.cards is the only login
  host.
- A revoked session can still read a site for up to 15 minutes.
- Email sign-in needs SES production access. Until then, SES sends only to
  verified addresses.
- The service reads the card dataset (about 3 MB) for the avatars.
- The sites need no database access for auth. They need the client package
  and the JWKS URL.
