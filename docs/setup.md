# Setup

Some steps of the login setup need a person: accounts, consoles and secrets.
This page lists them in order.

A wizard script runs the same steps. It opens each page, asks for each
value and writes it to the SOPS files of the infrastructure repo. The repo
allows no shell script, so the wizard is not in git. On the setup machine
it is at `tmp/setup-wizard.sh`:

```sh
tmp/setup-wizard.sh
```

Set `INFRA=/path/to/infrastructure` if the infrastructure repo is not next
to this repo.

## How the service reaches AWS

The service has no AWS key. It sends the email through Amazon SES with the
role `service/login-ses`. The role trusts the Google ID token of the
service account `login-run` (infrastructure ADR 0012). The OpenTofu stacks
reach AWS the same way, as the service account `tofu-ci`.

## Why the infrastructure change is on a branch

CI applies the infrastructure repo on each push to main. The AWS stacks
need the account ID in `secrets/aws.sops.json`, and the first apply needs a
key of the admin user. Before those values exist, an apply fails. So the
change waits on the `aws-wif` branch. It has 4 commits, and each one goes to
main alone (step 8).

## What works before the setup

The login service deploys without the new secrets. With no
`KEY_ENCRYPTION_KEY`, the sign-in page says that sign-in is not available
yet. Each provider turns on when its keys arrive.

## Steps

1. **Check the tools.** You need `sops`, `jq`, `git`, `gh` and `gcloud`.
   Run `gcloud auth application-default login`. Then
   `sops decrypt secrets/discord.sops.json` must work. Open a new terminal
   if the shell still sets `SOPS_AGE_RECIPIENTS`: that variable wins over
   the KMS key in `.sops.yaml`.

2. **Write the AWS values.** Write the 12-digit `AWS_ACCOUNT_ID` and a key
   of the admin user `dmikalova` (`AWS_ACCESS_KEY_ID`,
   `AWS_SECRET_ACCESS_KEY`) to `secrets/aws.sops.json`. Only the first
   apply uses the key.

3. **Make the Google OAuth client** in the project `keyforge-cards-auth`
   (infrastructure ADR 0013), not in `mklv-infrastructure`. Set up the
   consent screen first (step 4). Then in Google Auth Platform → Clients,
   make a Web application client with the redirect URI
   `https://login.keyforge.cards/callback/google` and no JavaScript
   origins. Write `LOGIN_GOOGLE_CLIENT_ID` and `LOGIN_GOOGLE_CLIENT_SECRET`
   to `secrets/gcp.sops.json`.

4. **Put the consent screen in production.** Branding: the name
   keyforge.cards, the home page `https://keyforge.cards`, the privacy page
   `https://keyforge.cards/privacy`, the terms of service
   `https://keyforge.cards/terms`, the authorized domain
   keyforge.cards. Data access: only `openid`, `userinfo.email` and
   `userinfo.profile`, so Google needs no review. Audience: publish the app.

5. **Make the Discord application.** In the Discord developer portal, make
   the application keyforge.cards. Add the redirect
   `https://login.keyforge.cards/callback/discord`. The service asks for
   the scopes `identify email`. Reset the secret. Write
   `LOGIN_DISCORD_CLIENT_ID` and `LOGIN_DISCORD_CLIENT_SECRET` to
   `secrets/discord.sops.json`.

6. **Check the admin list.** `secrets/login.sops.json` has
   `ADMIN_USER_IDS` with an empty value. Step 12 fills it.

7. **Commit the secret files to main**, push, and watch the CI run. No
   stack on main reads the new keys yet.

8. **Land the `aws-wif` branch, one commit per apply.** Rebase it on main.
   Push each commit to main alone, and wait for its CI run before the next:
   1. The AWS baseline: it imports the admin user and makes the role
      `tofu-ci`, with the static key.
   2. The baseline assumes `tofu-ci`, and the backups bucket is imported.
   3. SES, its DNS records and the role `service/login-ses`; the new
      config of the login service and the host admin.keyforge.cards.
   4. The static key path goes from the AWS provider.

   If a run fails, revert that commit on main, then fix it.

9. **Keep or rotate the admin key.** No stack reads the key after step 8:
   the AWS stacks use the role `tofu-ci`, also from a laptop with gcloud
   ADC. The key stays in `secrets/aws.sops.json` for the AWS CLI. Rotate it
   in IAM when you want.

10. **Ask for SES production access.** In the SES console (us-west-2), check
    that `mail.keyforge.cards` is verified. Then use "Request production
    access": mail type Transactional, the site `https://keyforge.cards`, and
    a use case that says the service sends only sign-in links that a person
    asks for, with a proof of work, rate limits, bounce and complaint
    suppression, and fewer than 100 emails a day. Until AWS answers, SES
    sends only to verified addresses.

11. **Test each sign-in** at `https://login.keyforge.cards`: Google, then
    "Add Discord" and "Add an email address" on the account page, then sign
    out and sign in with each. Each one must open the same account. Copy
    "Your user ID" from the account page.

12. **Make yourself the admin.** Write your user ID to `ADMIN_USER_IDS` in
    `secrets/login.sops.json`, and push to main. After CI, sign in again
    and open `https://admin.keyforge.cards`.

13. **Optional.** Subscribe your address to the SNS topic
    `ses-login-events` to read the bounces and complaints.

## Turn on mklv.tech

The service serves mklv.tech as a second domain (ADR 0008). These steps turn
it on after the steps above. Until step 4, the service serves only
keyforge.cards. No step changes a session of keyforge.cards.

Warning: do step 2 and step 3 before step 4. If you do not, the Google and
Discord buttons on login.mklv.tech show an error of the provider.

1. **Deploy the code.** Push the login repo to main and wait for CI. Make sure
   that you are still signed in at `https://keyforge.cards`.

2. **Add the Google redirect URI.** Open Google Auth Platform in the project
   `keyforge-cards-auth`.
   1. In Branding, add the authorized domain `mklv.tech`.
   2. In Clients, open the web client of login.
   3. Add the redirect URI `https://login.mklv.tech/callback/google`.
   4. Keep the redirect URI of login.keyforge.cards.

3. **Add the Discord redirect.** In the Discord developer portal, open the
   application keyforge.cards. In OAuth2, add the redirect
   `https://login.mklv.tech/callback/discord`. Keep the other redirect.

4. **Add the host.** In the infrastructure repo, push the commit that adds
   login.mklv.tech to `gcp/apps/login`. It makes the domain mapping and the
   DNS record, and sets `MKLV_BASE_URL`. Wait for the certificate. Then
   `https://login.mklv.tech/health` answers `ok`.

5. **Test the sign-in.** Open
   `https://login.mklv.tech/?return=https%3A%2F%2Flogin.mklv.tech%2Faccount`.
   Sign in with Google, and then with Discord. Each one must show the user ID
   of your keyforge.cards account. Make sure that you are still signed in at
   `https://keyforge.cards`.

6. **Make the email sender.** Push the commit that adds `mail.mklv.tech` to
   `aws/apps/login`. It makes the SES identity and its DNS records. It also
   lets the role `service/login-ses` send from `login@mail.mklv.tech`. In the
   SES console (us-west-2), wait until `mail.mklv.tech` is verified.

7. **Turn on the email.** Push the commit that sets `MKLV_MAIL_FROM` in
   `gcp/apps/login`. Ask for a link at `https://login.mklv.tech` and open it.
   The email must name mklv.tech, and the link must go to login.mklv.tech.

8. **Turn on the admin hub.** Deploy the login code first. Then push the commit
   that adds admin.mklv.tech to `gcp/apps/login`. It makes the domain mapping
   and the DNS record, and sets `MKLV_ADMIN_HOST`. Wait for the certificate.
   Then `https://admin.mklv.tech/health` answers `ok`. Open
   `https://admin.mklv.tech` and sign in on login.mklv.tech. Give the role
   `tasks-user` there. The hub of keyforge.cards does not have it.

To turn only the hub off, remove `MKLV_ADMIN_HOST`. To turn mklv.tech off, remove `MKLV_BASE_URL`. The sessions of keyforge.cards
stay.
