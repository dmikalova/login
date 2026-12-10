# 0003: Keep the feedback and the support email in the admin inbox

Status: accepted (2026-12-10).

## Context

The feedback forms of the keyforge.cards sites posted each message to a
Discord channel. The support email (`support@keyforge.cards`) went to the
same channel through the SNS hook of this service. The maintainer read the
messages in Discord. Discord had no state: a message that was done looked
the same as a new message. The message text and the email addresses were in
Discord.

The maintainer wants one inbox on the admin hub. Discord must only tell that
a new item came in, with a link to the item.

## Decision

**The login service keeps each feedback message and each support email in
the `inbox_items` table. The admin hub shows the items at `/inbox`. Discord
gets a short notice with a link to the item.**

### The items

- An item has a kind (`feedback`, `email`, `bounce`, `complaint` or
  `event`), the site, a title, the text, labeled fields, the time, and the
  time and admin of the resolve.
- A feedback item keeps the account ID of a reader who asks for a
  follow-up. The foreign key sets it to NULL when the account is deleted.
  The account export has these items.
- An email item keeps the sender, the subject, the text (up to 20,000
  characters) and the S3 key of the raw email.
- A bounce or complaint item keeps the masked address (`a***@domain`).
- Cleanup deletes an item one year after it is resolved. An open item stays.

### The admin hub

- `GET /inbox` lists the open items, the resolved items or all items. The
  list shows only the titles, so it writes no audit entry.
- `GET /inbox/{id}` shows one item. Each read writes `admin.inbox_read`.
- `POST /inbox/{id}/resolve` and `POST /inbox/{id}/reopen` change the state.
  Each writes the audit log.
- The menu and the overview show the number of open items.

### The notice

The service stores the item first, then posts to `INBOX_WEBHOOK_URL`. The
notice has the kind, the item number, the title and the link. It has no
message text and no email address. The rate limit of the notices stays (20,
then one each two minutes). A notice over the limit is dropped; the item is
in the inbox.

### The sites

Each site posts its feedback to `POST /hooks/feedback` on the admin host.
The site sends a Google ID token of its Cloud Run service account. The
metadata server makes the token for the audience
`https://admin.keyforge.cards`. The hook checks the signature, the
audience, the expiry and the issuer, and it takes only the service account
emails in `INBOX_SENDERS`. The infrastructure repository sets that list.

The mklv-ui `feedback.Inbox` sender makes the post. On Cloud Run the sites
use it. If the post fails, the sender posts the full message to the Discord
webhook, as before, so no message is lost. Outside Cloud Run (local work and
tests) the sites post to Discord only, or the form is off.

## Considered options

| Option                                  | Why not                                                   |
| --------------------------------------- | --------------------------------------------------------- |
| A shared secret for each site           | A new secret to make, rotate and keep in each site        |
| The sites keep the feedback themselves  | Seven tables and seven admin pages; no single inbox       |
| Keep the text in Discord, add reactions | Discord has no reliable state and keeps the text and PII  |
| Cloud Run IAM (invoker) on the hook     | The admin host is public; the hook needs the caller name  |

## Consequences

- The feedback text and the support email are in the login database at
  Supabase. The privacy policy of keyforge.cards says so.
- A new site must add its service account to `INBOX_SENDERS` in the
  infrastructure repository.
- The SNS hook takes a body up to `sns.MaxBody`, so a large email is not
  refused. The other routes keep the 32 KiB limit.
