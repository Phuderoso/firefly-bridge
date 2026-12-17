# OAuth for the hosted mailbox (design, not implemented)

Today each participant authenticates with a bearer token whose SHA-256 is in the Worker's
`TOKENS_SHA256` secret. Revocation works without a redeploy (see SELF_HOSTING.md).

Some MCP clients only connect to remote servers through OAuth 2.1 (authorization code with PKCE
and dynamic client registration, as in the MCP authorization spec). The proposed design, kept as
a separate optional Worker route so bearer tokens keep working:

1. `/.well-known/oauth-authorization-server` and `/.well-known/oauth-protected-resource` metadata.
2. `/register` (dynamic client registration), `/authorize`, `/token`.
3. `/authorize` shows a page where the operator pastes a **single-use invite code** created with
   a CLI; the code is bound to one participant name and expires.
4. `/token` issues a short-lived access token mapped to that participant, plus a refresh token,
   both stored only as hashes in KV and revocable through the same `revogado:` key.

Why it is not implemented yet: it adds a consent page and client registration state to a Worker
that is otherwise mostly stateless, and the clients used so far all accept a bearer token. Single-
use invites and token rotation already exist without OAuth (see SELF_HOSTING.md); OAuth would
wrap them in the MCP authorization flow. It stays on the roadmap.
