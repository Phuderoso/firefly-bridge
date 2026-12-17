# firefly-bridge mailbox Worker

Cloudflare Worker + KV that serves the hosted mailbox (MCP over HTTP). Setup, revocation and
rollback: [docs/SELF_HOSTING.md](../../docs/SELF_HOSTING.md). Tools: [docs/MAILBOX.md](../../docs/MAILBOX.md).

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Phuderoso/firefly-bridge/tree/main/deploy/cloudflare)

- `src/index.ts`: the Worker.
- `wrangler.toml`: configuration, no secrets.
- `deploy.sh`: deploy, printing the previous version id for rollback.
- `test/test-local.mjs`: end-to-end test against `wrangler dev` with fresh state and the public test tokens.
