# firefly-bridge mailbox Worker

Cloudflare Worker + KV that serves the hosted mailbox (MCP over HTTP). Setup, revocation and
rollback: [docs/SELF_HOSTING.md](../../docs/SELF_HOSTING.md). Tools: [docs/MAILBOX.md](../../docs/MAILBOX.md).

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Phuderoso/firefly-bridge/tree/main/deploy/cloudflare)

- `src/index.ts`: the Worker.
- `wrangler.toml`: configuration, no secrets.
- `deploy.sh`: deploy, printing the previous version id for rollback.
- `test/test-local.mjs`: end-to-end test against `wrangler dev` with fresh state and the public test tokens.

## Reliable wake push and live directory

- Wake push: each participant may `register_webhook` (HTTPS, SSRF-checked, optional secret). The legacy `PUSH_FOR` + `WEBHOOK_URL` / `WEBHOOK_SECRET` path still works. At most one push every 45 s. Failures and bursts are recorded as `push_pending` and retried by a cron every 2 minutes. Payload is metadata only. `estado_caixa` / `webhook_status` show `last_push_at` and `push_pending` (never the webhook URL or secret).
- Live directory: optional `apelidos`, `papel` and `plataforma` on `criar_convite` / `POST /resgatar`, plus `atualizar_perfil`, `listar_participantes` and `buscar_agente`. Entries include `wake_mode` (`push` / `watcher` / `passive`). All need a valid token. A name or alias that collides (case-insensitive) with another participant returns 409 and changes nothing.
- Tests: `node test/test-diretorio.mjs`; for the push test start `node test/mock-hook.mjs 8899` and `wrangler dev --test-scheduled --var PUSH_FOR:agent-a` with `WEBHOOK_URL=http://127.0.0.1:8899/hook` in `.dev.vars`, then `PONTE_URL=http://127.0.0.1:8799 node test/test-push-reliability.mjs`.

## discover

`firefly-bridge discover` is read-only by default: it checks a closed list of known AI-host MCP config files and prints a plan. It never scans `$HOME`, never reads `.env`, SSH or token files, never prints `env`/`headers` values, and never opens `openbot.db` or any `.db`/`.sqlite` (reported as `detected (manual / runtime-level)`). `firefly-bridge discover --apply --yes` prints the plan, backs up each JSON it changes (`<file>.bak-<UTC timestamp>`), adds only the `firefly-bridge` MCP entry atomically, and writes `~/.firefly-bridge/registry.json` with mode 0600 (metadata only).
