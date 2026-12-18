# fun-with-imap

A remote [MCP](https://modelcontextprotocol.io) server, written in Rust, that connects the Claude app to one
IMAP/SMTP mailbox (built for World4You, works with any standard provider). It runs as a
Scaleway Serverless Container, scales to zero when idle and needs no database.

```
Claude app ──HTTPS, OAuth bearer──> Scaleway Serverless Container (this server)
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
- **Secrets.** The mailbox password, password hash and signing key are Scaleway secret environment
  variables. They also end up in the OpenTofu state, so keep the state bucket private.

## Deploy to Scaleway

Deployment is OpenTofu (`infra/`) driven by GitHub Actions (`.github/workflows/deploy.yml`) on
every push to `main`. The deploy job stays skipped until the `TF_STATE_BUCKET` variable exists.

### 1. Scaleway, once

1. Create an API key (IAM) that may manage Serverless Containers, Container Registry and Object
   Storage in your project.
2. Create a private Object Storage bucket in `fr-par` for the OpenTofu state.

### 2. Create the app secrets

```sh
# Owner password for the consent page (12+ characters). Prints the hash to store.
cargo run --release -- hash-password      # type the password, then Enter and Ctrl-D

# Signing key
openssl rand -base64 48
```

### 3. GitHub repository settings

Create an environment named `production` (Settings → Environments) and add:

| Kind | Name | Value |
|---|---|---|
| Variable | `TF_STATE_BUCKET` | Name of the state bucket |
| Variable | `MAIL_USER` | Mailbox login, usually the full address |
| Variable | `MAIL_FROM_NAME` | Optional display name for sent mail |
| Variable | `CUSTOM_DOMAIN` | Optional, e.g. `mail-mcp.example.at` (see below) |
| Variable | `IMAP_HOST`, `SMTP_HOST` | Optional; default `imap.world4you.com` / `smtp.world4you.com` |
| Variable | `SEND_ENABLED` | Optional; `false` turns sending off |
| Variable | `TOKEN_GENERATION` | Optional; increase to revoke all tokens |
| Secret | `SCW_ACCESS_KEY`, `SCW_SECRET_KEY` | Scaleway API key |
| Secret | `SCW_DEFAULT_PROJECT_ID`, `SCW_DEFAULT_ORGANIZATION_ID` | Scaleway project and organization |
| Secret | `MAIL_PASSWORD` | Mailbox password |
| Secret | `AUTH_PASSWORD_HASH` | Output of `hash-password` |
| Secret | `SIGNING_KEY` | The random signing key |

Check the mail host names in the World4You control panel (E-Mail → mail client settings); the
defaults here are the commonly documented ones and were not verified against your account.

### 4. Deploy and connect

Push to `main` (or run the *Deploy* workflow manually). The run summary shows the connector URL,
`https://<container domain>/mcp`.

In Claude: Settings → Connectors → Add custom connector, paste the URL, then sign in with the
owner password on the consent page.

### Custom domain (optional)

1. Deploy once and note the *default domain* from the run summary.
2. Create a CNAME record for your hostname pointing at it (for a World4You domain: in the DNS
   settings of the control panel).
3. Set the `CUSTOM_DOMAIN` variable and run the Deploy workflow again. Add the connector with the
   custom domain; a connector added under the old URL has to be removed and added again.

### Notes on the platform

- Scaleway blocks outbound ports 25 and 465 from serverless, so SMTP uses 587 with STARTTLS.
  Port 587 is not on Scaleway's blocked list, but this was not tested from Scaleway itself. If
  sending fails after deployment while reading works, this is the first thing to check.
- With `min_scale = 0` the first request after an idle period pays a cold start plus an IMAP
  login (a few seconds).
- The container gets 140 mvCPU and 256 MB; adjust in `infra/main.tf`.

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
- `infra/` – OpenTofu for Scaleway
