# 0004: Export and delete the account data on the sites

Status: accepted (2026-12-10).

## Context

The account page has "Download my data" and "Delete my account". Both
covered only the data of the login service. decks.keyforge.cards now keeps
deck data for each account: the claimed decks, the private notes and tags,
and the sharing setting. A person who deleted the account kept that deck
data. The export did not have it. Later sites can keep account data too,
such as minigame progress.

## Decision

**The login service calls each site that keeps account data. The export
asks each site for its data and puts it in the one export file. The account
delete deletes the data on each site. A failed site delete stays in a queue
in the login database and is tried again until the site confirms it.**

### The sites

`ACCOUNT_DATA_SITES` in the environment lists the sites as `name=origin`
pairs, such as `decks=https://decks.keyforge.cards`. The infrastructure
repository sets it. Without it, the export and the delete do not call a
site, as in local work and tests. To add a site, add the pair and the two
endpoints.

Each site serves two endpoints:

| Endpoint                                  | Answer                               |
| ----------------------------------------- | ------------------------------------ |
| `GET {origin}/internal/users/{id}/export` | 200 and the data of the user as JSON |
| `DELETE {origin}/internal/users/{id}`     | 2xx when the data is deleted         |

### The token

Each call has a Google ID token of the service account of the login service
(`login-run@`). The metadata server of Cloud Run makes it for the audience
`{origin}`. The site checks the token with the public `idtoken` package of
this module: the signature, the audience, the expiry, the issuer, and the
service account email in its allowlist. decks.keyforge.cards reads the
allowlist from `ACCOUNT_DATA_CALLERS`. A call without a good token gets a
1. A call of another service account gets a 403. This is the same check
as the feedback hook (ADR 0003), in the other direction. So no site needs a
shared secret.

The check was `internal/idtoken`. It moved to `idtoken` so that the sites
can import it. `client` stays on the standard library; `idtoken` uses
go-oidc. `idtoken/idtokentest` signs test tokens for the tests of a site.

### The export

The export file has a `sites` list. Each entry has the site name, the
origin, a status and the data of the site as the site sends it. The service
asks the sites at the same time, with 10 seconds for each site. A site that
fails gets the status `unavailable` and a note: download the data again
later. One site never stops the export.

### The delete

1. Store a pending delete for each site in `site_deletes`.
2. Delete the account in the login database.
3. Call the delete endpoint of each site. Remove the pending delete of each
   site that confirms it.

A crash after step 1 leaves a pending delete, never site data without a
delete. If step 2 fails, the person sees an error and tries again; the
pending delete of the site still runs.

A site that does not confirm keeps its row. The account page tells the
person that the data on that site is not deleted yet and that the service
tries again automatically. `DELETE /api/me` answers 202 with the pending
origins and the same note. The admin delete shows the note too.

A loop tries the due rows every 5 minutes. The wait after a failed try
starts at 5 minutes and doubles up to 6 hours. Each failed try writes an
error line to the log. The third failed try adds a `site_data` item to the
admin inbox, with a Discord notice (ADR 0003). The item has the user ID,
the number of tries and the error, and no other user data. The row has no
foreign key: the user row is gone.

## Considered options

| Option                                     | Why not                                                |
| ------------------------------------------ | ------------------------------------------------------ |
| Keep the account until every site confirms | A site that is down blocks the delete of the account   |
| Delete the account, log the site failure   | A lost log line leaves the data on the site            |
| A Pub/Sub topic that the sites read        | New infrastructure for each site; harder to test       |
| A shared secret for the calls              | A secret to make, rotate and keep in each site         |
| Copy a small token check into each site    | Each site gets its own copy of a security check        |
| Move the token check to mklv-ui            | The login service owns the token pattern and its tests |

## Consequences

- A new site that keeps account data must serve the two endpoints, check
  the token with `idtoken`, and join `ACCOUNT_DATA_SITES`. Its service
  allowlist must have the login service account.
- The sites import the login module for `idtoken`, so they also get go-oidc.
- `site_deletes` keeps the user ID of a deleted account until the site
  confirms the delete. The admin inbox item keeps it until Cleanup deletes
  the resolved item.
- The retry loop runs when Cloud Run gives the instance CPU. The warming
  pings and the requests give it CPU often enough for a retry within the
  hour.
