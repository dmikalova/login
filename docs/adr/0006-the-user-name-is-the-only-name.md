# 0006: Make the user name the only name of an account

Status: accepted (2026-12-17).

## Context

An account had two names:

- A display name. The sign-up copied it from the Google or Discord profile.
  It was free text, so it was often the real name of the person.
- A user name. It was optional, unique and chosen by the person. The decks
  profile page (`/u/<user name>`) and the `user:` search used it.

The header and the owner badges showed the display name, and the profile
URL showed the user name. Two names for one person were confusing, and the
display name could show a real name that the person did not choose.

## Decision

**The user name is the only name. The `name` claim of the token and the
`name` of `/api/me` are the user name.**

- A new account gets a user name at sign-up (`AssignUsername`). The service
  makes it from the provider name: the ASCII letters and digits, at most 20.
  If the name is taken, the service adds 2, 3 and so on. A name with too
  few letters, or a reserved name, gives `player1`, `player2` and so on.
- The person can change the user name on the account page.
- At each start, the service gives a user name to each account without one,
  and copies the user name into `display_name` (`MergeNames`).
- The service keeps the `display_name` column, and writes the user name in
  it. A later change can drop the column.
- The display name form, `POST /account/name` and `PATCH /api/me` are
  removed.

## Consequences

- The sites need no change to show the user name: they read `name`.
- The decks site keeps its own copy of the name of each person, and updates
  it at the next visit of the person. Until then, it shows the user name
  that it has.
- An identity keeps the name that the provider sends. Only the person sees
  it, on the account page.
