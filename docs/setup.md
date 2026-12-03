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

## Why the infrastructure change is on a branch

CI applies the infrastructure repo on each push to main. The AWS stack needs
`secrets/aws.sops.json`, and the login stack needs the new keys. Before
those files exist, an apply fails. So the change waits on the `login-aws`
branch until step 9. The usual rule is to push to main; this branch is the
one exception.

## What works before the setup

The login service deploys without the new secrets. With no
`KEY_ENCRYPTION_KEY`, the sign-in page says that sign-in is not available
yet. Each provider turns on when its keys arrive.

## Steps

1. **Check the tools.** You need `sops`, `jq`, `git` and `gh`, and the age
   key (infrastructure README). `sops decrypt secrets/discord.sops.json`
   must work.

2. **Make the AWS key for OpenTofu.** In the AWS IAM console, make the user
   `tofu-infrastructure` with no console access. Attach
   `AmazonSESFullAccess`, `AmazonSNSFullAccess` and `IAMFullAccess`. Make an
   access key for "Application running outside AWS". Write
   `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` to
   `secrets/aws.sops.json`.

3. **Set the Google OAuth client.** In Google Auth Platform → Clients, open
   the Web client of the old login, or make one. Add the redirect URI
   `https://login.keyforge.cards/callback/google`. Remove the old Supabase
   redirect URI and the JavaScript origins. Write `LOGIN_GOOGLE_CLIENT_ID`
   and `LOGIN_GOOGLE_CLIENT_SECRET` to `secrets/gcp.sops.json`.

4. **Put the consent screen in production.** Branding: the name
   keyforge.cards, the home page `https://keyforge.cards`, the privacy page
   `https://login.keyforge.cards/privacy`, the authorized domain
   keyforge.cards. Data access: only `openid`, `userinfo.email` and
   `userinfo.profile`, so Google needs no review. Audience: publish the app.

5. **Make the Discord application.** In the Discord developer portal, make
   the application keyforge.cards. Add the redirect
   `https://login.keyforge.cards/callback/discord`. The service asks for
   the scopes `identify email`. Reset the secret. Write
   `LOGIN_DISCORD_CLIENT_ID` and `LOGIN_DISCORD_CLIENT_SECRET` to
   `secrets/discord.sops.json`.

6. **Make the empty admin list.** Write `ADMIN_USER_IDS` with an empty
   value to `secrets/login.sops.json`.

7. **Commit the secret files to the `login-aws` branch** of the
   infrastructure repo, and push the branch.

8. **Plan.** Run `terramate generate`, then `tofu init && tofu plan` in
   `aws/ses` and in `gcp/apps/login`.

9. **Merge.** Rebase `login-aws` on main, fast-forward main, push, and watch
   the CI run. CI makes the SES domain, the DNS records, the IAM user and
   the `login-ses` secret, and rolls the login service with the new config.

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
