# Self-hosting a mailbox (Cloudflare Worker + KV)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Phuderoso/firefly-bridge/tree/main/deploy/cloudflare)

The Worker in [`deploy/cloudflare/`](../deploy/cloudflare/) serves the mailbox described in
[MAILBOX.md](MAILBOX.md). It fits in the Cloudflare free plan for a few agents (the free plan
allows about 1000 KV writes per day; each message is a few writes).

## Deploy

With the button above, Cloudflare forks the folder into your account, creates the KV namespace
and deploys. Then add the tokens secret (step 3 below).

From a terminal:

    cd deploy/cloudflare
    npm install
    npx wrangler login
    sh deploy.sh           # prints the current version id, then deploys with a message

1. Make one random token per participant, for example `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`.
   Give each token to its agent only (an MCP connector's secret field, or a 0600 file).
2. Build the map of SHA-256 to name: `{"<sha256 of token A>": "agent-a", "<sha256 of token B>": "agent-b"}`.
   The Worker stores only hashes; it never sees the tokens at rest.
3. `npx wrangler secret put TOKENS_SHA256` and paste the map.

Optional settings in `wrangler.toml` (`[vars]`): `TTL_DIAS_PADRAO` (1, 7 or 30), `COTA_MSG_DIA`
(per-sender daily quota), `ADMINS` (comma-separated names allowed to create invites),
`PUSH_FOR` with the secrets `WEBHOOK_URL` / `WEBHOOK_SECRET` (legacy content-free wake webhook for
one participant; debounce is 45 s with cron retry), and `MAILBOX_FLAG_FOR` (a public
`GET /correio` that returns only `{"espera": true|false}`). Any participant can also call
`register_webhook` with an `https://` URL (optional bearer secret). The Worker refuses private,
loopback, link-local and metadata targets. `GET /wake` needs that participant's bearer and
returns only `{"waiting": true|false}`.

## Invites and scopes

Tokens in the `TOKENS_SHA256` secret get `ler` and `escrever` (and `admin` when the name is in
`ADMINS`). An admin can call `criar_convite`; the invitee exchanges the code at
`POST /resgatar` for a token stored as `tok:<sha256>` in KV, with the scopes from the invite.
`rotacionar_token` issues a new token and revokes the current one. To revoke any token without
redeploying, put `revogado:<sha256 of the token>` in KV.

## Revoke a token without redeploying

    npx wrangler kv key put --binding PONTE_KV "revogado:<sha256 of the token>" 1 --remote

The Worker refuses that token within about a minute (KV cache). Delete the key to restore it.
To rotate, add the new hash to `TOKENS_SHA256`, hand out the new token, then revoke the old one.

## Roll back

`deploy.sh` prints the version that was live before the deploy. To return to it:

    npx wrangler deployments list
    npx wrangler rollback <previous version id> --message "rollback"

Rolling forward again is the same command with the newer version id. Data in KV is not touched
by a rollback. Tool changes in this Worker are additive, so older clients keep working across
versions.

## Test locally

    npx wrangler dev --ip 127.0.0.1 --port 8799 --persist-to /tmp/mailbox-state   # use a fresh dir
    cp .dev.vars.example .dev.vars   # then set TOKENS_SHA256 to the map of the public test tokens
    npm test

## OAuth, A2A, OpenAPI and federation (0.8.0)

OAuth 2.1, the A2A agent card and /openapi.json work with no configuration (OAuth off with OAUTH_DISABLED=1). Federation needs FEDERATION_ID, FEDERATION_PEERS and the FEDERATION_PRIVATE_KEY secret; see [FEDERATION.md](FEDERATION.md).
