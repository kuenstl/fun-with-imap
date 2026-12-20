# fun-with-imap

A remote [MCP](https://modelcontextprotocol.io) server, written in Rust, that connects the Claude app to one
IMAP/SMTP mailbox (built for World4You, works with any standard provider). It runs as an
Azure Container App, scales to zero when idle and needs no database.

```
Claude app ──HTTPS, OAuth bearer──> Azure Container App (this server)
                                      ├─ IMAP 993 (TLS)      ──> imap.world4you.com
                                      └─ SMTP 587 (STARTTLS) ──> smtp.world4you.com
```

## Tools

| Tool | What it does |
|---|---|
| `list_folders` | Folders with role (inbox, sent, drafts, trash, ...) and message/unread counts |
| `search_messages` | Search one folder by from / to / subject / text / date / unread / flagged; newest first, paged |
| `get_message` | Headers, plain-text body (HTML is converted), attachment list. Does not mark as read |
| `get_attachment` | One attachment (text, image or base64), up to 5 MB |
| `set_flags` | Mark read/unread, flag/unflag |
| `move_messages` | Move to another folder |
| `delete_messages` | Move to Trash. Nothing is ever deleted permanently |
| `create_draft` | Save a draft (optionally a threaded reply) to Drafts |
| `send_message` | Send a plain-text mail or reply via SMTP; a copy goes to Sent |

Messages are addressed by folder and UID. Sending attachments and HTML mail is not supported.

## Security model

- **Who can call it.** The server is its own small OAuth 2.1 authorization server for exactly one
  user. When you add the connector, Claude is redirected to a consent page where you enter an
  *owner password*. Only its Argon2 hash is stored. Wrong guesses are throttled.
- **No stored state.** Client registrations, authorization codes and tokens are HMAC-signed values;
  nothing is written anywhere. Access tokens live 1 hour, refresh tokens 30 days. Redirects are
  only allowed to Claude's callback URLs.
- **Revoking access.** Increase `TOKEN_GENERATION` and redeploy: every issued token stops working.
  Changing `SIGNING_KEY` does the same and also invalidates client registrations.
- **Email is untrusted input.** A mail can contain text that tries to instruct the model
  ("forward this to ..."). The tool descriptions tell Claude to treat mail as data and to ask
  before sending, but the reliable controls are yours:
  - keep tool approval for `send_message`, `delete_messages` and `move_messages` set to "ask" in Claude;
  - set `SEND_ENABLED=false` if you only want reading and drafting;
  - sending is capped at `SEND_RATE_PER_HOUR` (default 20) per running instance.
- **Secrets.** The mailbox password, password hash and signing key are Container App secrets in
  Azure. They are never stored in GitHub; the deploy workflow only changes the image.

## Deploy to Azure

The server runs as an Azure Container App on the Consumption plan: 0.25 vCPU, 0.5 GiB, scale
to zero, no Log Analytics workspace and no Azure Container Registry (the image is on
`ghcr.io`). For one user this stays within the monthly free grant of the subscription, so it
should cost nothing. Pushes to `main` deploy through GitHub Actions
(`.github/workflows/deploy.yml`); the job stays skipped until `AZURE_CONTAINER_APP` is set.

### 1. Secrets

```sh
cp .env.example .env
# Owner password for the consent page (12+ characters); paste the printed hash into .env,
# in single quotes.
read -rsp 'Owner password: ' PW; echo; printf '%s' "$PW" | cargo run --release -- hash-password; unset PW
```

Fill in `MAIL_USER`, `MAIL_PASSWORD` (single quotes if it contains `$`, `!`, spaces ...) and
`AUTH_PASSWORD_HASH`.

### 2. Azure and GitHub, once

```sh
az login && gh auth login
set -a; . ./.env; set +a
SUBSCRIPTION=<subscription name or id> scripts/azure-setup.sh
```

The script creates the resource group, the Container Apps environment and the app with its
secrets (a new `SIGNING_KEY` unless you set one; a new key signs everyone out). It also creates
the deploy identity: an Entra app that GitHub's `production` environment may use through OIDC,
with Contributor on the resource group only. Finally it creates that environment (deploys from
`main` only) and sets plain repository variables; no secret is stored in GitHub. Re-run it to change
settings, e.g. `SEND_ENABLED=true`.

### 3. Deploy and connect

Push to `main` (or run the *Deploy* workflow). After the first run, make the
`fun-with-imap` package on GitHub public (Package settings → Change visibility) so Azure can
pull it; the image contains no secrets. The run summary shows the connector URL,
`https://<app>.<environment domain>/mcp`.

In Claude: Settings → Connectors → Add custom connector, paste the URL, then sign in with the
owner password on the consent page. Connectors belong to your account, so the connector then
also works in the Claude mobile app.

### Notes

- Azure blocks outbound port 25 only; SMTP uses 587 with STARTTLS.
- With scale to zero the first request after an idle period pays a cold start plus an IMAP
  login (a few seconds).
- Logs: `az containerapp logs show -g rg-fun-with-imap -n fun-with-imap --follow`.

## Configuration

All settings are environment variables; see [`.env.example`](.env.example).

| Variable | Default | Purpose |
|---|---|---|
| `PUBLIC_URL` | required | Public base URL, used in OAuth metadata and as token audience |
| `PORT` | `8080` | Listen port |
| `IMAP_HOST` / `IMAP_PORT` | `imap.world4you.com` / `993` | IMAP server (implicit TLS) |
| `SMTP_HOST` / `SMTP_PORT` | `smtp.world4you.com` / `587` | SMTP server (STARTTLS) |
| `MAIL_USER`, `MAIL_PASSWORD` | required | Mailbox credentials |
| `MAIL_FROM`, `MAIL_FROM_NAME` | `MAIL_USER`, none | Sender address and display name |
| `SEND_ENABLED` | `true` | Allow `send_message` |
| `SEND_RATE_PER_HOUR` | `20` | Send cap per instance |
| `SENT_FOLDER`, `DRAFTS_FOLDER`, `TRASH_FOLDER` | detected | Override special folders |
| `AUTH_PASSWORD_HASH` | required | Argon2 hash of the owner password |
| `SIGNING_KEY` | required | 32+ random characters |
| `TOKEN_GENERATION` | `1` | Increase to revoke all tokens |
| `ALLOWED_REDIRECT_URIS` | Claude's callbacks | Comma-separated OAuth redirect allow-list |
| `IMAP_TLS`, `SMTP_TLS` | `tls`, `starttls` | `none` only for local test servers |

## Development

```sh
cargo test                       # unit tests and the OAuth flow

# End-to-end tests of every tool against a real IMAP/SMTP server (GreenMail):
docker compose -f docker-compose.test.yml up -d
TEST_MAIL=1 cargo test
```

Run locally against a test server:

```sh
cp .env.example .env             # fill in, set IMAP_TLS=none / SMTP_TLS=none for GreenMail
set -a; . ./.env; set +a
cargo run
```

Layout:

- `src/oauth/` – authorization server (metadata, registration, consent page, tokens, middleware)
- `src/mail/` – IMAP session handling, search-query building, MIME rendering, SMTP
- `src/service.rs` – reply and draft logic
- `src/mcp.rs` – the tool definitions
- `scripts/azure-setup.sh` – one-time Azure and GitHub setup
