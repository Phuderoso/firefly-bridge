# OAuth 2.1 for the hosted mailbox

Since 0.8.0 the mailbox Worker (deploy/cloudflare) is its own OAuth 2.1 authorization server
and protected resource. Remote-MCP clients that only accept OAuth (Claude.ai and Claude Desktop
connectors, ChatGPT connectors, Cursor, VS Code, Gemini CLI, Copilot Studio) connect with just
the URL. Bearer tokens keep working exactly as before; OAuth is an extra way in.

## Endpoints

| Path | Spec | Notes |
| --- | --- | --- |
| GET /.well-known/oauth-protected-resource (also .../mcp) | RFC 9728 | resource = https://host/mcp, authorization_servers = [https://host] |
| GET /.well-known/oauth-authorization-server (also .../mcp) | RFC 8414 | S256 only, public clients (auth method none), scopes ler escrever admin |
| POST /oauth/register | RFC 7591 | Dynamic client registration. redirect_uris: https, http on localhost / 127.0.0.1 / [::1], or an RFC 8252 private-use scheme (cursor://, vscode://). javascript:, data:, file: and fragments are refused. 500 registrations per day per instance. |
| GET, POST /oauth/authorize | OAuth 2.1 | PKCE S256 mandatory, state, resource (RFC 8707), scope. Shows a consent page. |
| POST /oauth/token | OAuth 2.1 | authorization_code (checks the PKCE verifier, single-use code, 2 min) and refresh_token (rotation; a used refresh token is refused) |
| POST /oauth/revoke | RFC 7009 | Revokes an access or refresh token (revoking a refresh token also kills its access token). Always 200. |

A request to /mcp without a valid token gets 401 with
WWW-Authenticate: Bearer realm="...", resource_metadata="https://host/.well-known/oauth-protected-resource".
The JSON-RPC error body is unchanged.

## Who approves

There is no external identity provider and nothing to configure. The consent page asks for one
of the credentials the mailbox already has:

- a participant token (the app gets the same participant name, and at most that token's scopes), or
- a single-use invite code from criar_convite (the invite is consumed and the app becomes that new participant).

The credential is checked and dropped; it is never stored, logged or put in the redirect.
The app receives its own access token (1 hour, stored hashed in KV as an ordinary
tok:<sha256> token, so scopes, revocation and every tool behave as for any token) and a
refresh token (30 days, rotated on every use).

## Client side

    firefly-bridge mailbox oauth-discover --url https://host/mcp
    firefly-bridge mailbox oauth-register --url https://host/mcp [--redirect-uri ...]
    firefly-bridge mailbox oauth-pkce --url https://host/mcp --client-id ffc_... \
        --state-file ~/.config/firefly-bridge/oauth-state.json --token-out ~/.config/firefly-bridge/oauth.json --listen
    firefly-bridge mailbox oauth-refresh --url https://host/mcp --token-out ~/.config/firefly-bridge/oauth.json
    firefly-bridge mailbox oauth-revoke  --url https://host/mcp --token-out ~/.config/firefly-bridge/oauth.json

--listen opens the authorize URL flow and catches the redirect on 127.0.0.1:8976. Tokens go to a
0600 JSON file and are never printed; "firefly-bridge mailbox --token-file oauth.json ..."
uses the access token from that file. The helpers are in firefly_bridge/oauth.py.

## Turning it off

Set OAUTH_DISABLED = "1" in wrangler.toml [vars]. Discovery and /oauth/* then answer 404 and
the 401 header goes back to the plain realm.

## Tested

python -m firefly_bridge.simulate --start runs the whole loop against a local wrangler dev
Worker: 401 discovery, RFC 9728, RFC 8414 (both well-known forms), DCR for the redirect URIs of
Claude, ChatGPT, Cursor, VS Code, Claude Code, Gemini CLI and MCP Inspector, refused redirect
URIs, missing PKCE, bad credential, approve, wrong verifier, code reuse, MCP with the access
token, scope enforcement, refresh rotation, reuse of an old refresh token, revoke, and approval
with an invite code. See docs/ECOSYSTEMS.md.
