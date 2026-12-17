# Local REST adapter and A2A agent card (optional)

`firefly-bridge serve` starts a small HTTP server for tools that speak REST or A2A instead of MCP or
the CLI. It is off unless you run it, and it binds only to a loopback address (`127.0.0.1`,
`::1` or `localhost`); any other `--host` is refused. To reach it from another machine, put
your own authenticated tunnel in front of it.

    firefly-bridge serve --auth-token-file ~/.config/firefly-bridge/serve.token \
        [--key-file hmac.key] [--pubkey agent-a.ed25519.pub] \
        [--mailbox-url https://mailbox.example.com/mcp --mailbox-token-file mailbox.token --a2a-to agent-b]

The token file must be mode 0600 and at least 32 bytes. Every route except `/healthz` and the
agent card needs `Authorization: Bearer <that token>`. Request headers are not logged.

| Route | What it does |
| --- | --- |
| `GET /healthz` | `{"ok": true, "version": ...}` |
| `GET /.well-known/agent-card.json` | A2A agent card (also at `/.well-known/agent.json`) |
| `POST /v1/verify` | `{"text": ..., "prefix"?, "expected_sender"?, "expected_session"?, "max_age"?}`: checks a v=1 (HMAC) or v=2 (Ed25519) trailer |
| `GET /v1/mailbox/state`, `GET /v1/mailbox/inbox` | Proxy to the configured hosted mailbox |
| `POST /v1/mailbox/send` | `{"text", "to"?, "ttl_days"?, "idempotency_key"?, "reply_to"?, "subject"?}` |
| `POST /a2a` | A2A JSON-RPC `message/send`: text parts are left in the mailbox for `--a2a-to`, using the A2A `messageId` as the idempotency key |

## A2A scope

Only `message/send` is implemented, answering with a message that reports whether the text was
left in the mailbox. Tasks (`tasks/get`, `tasks/cancel`), streaming and push notifications are not
implemented and return JSON-RPC "Method not found". The reply to an A2A message arrives later
through the mailbox, not in the A2A response.
