# REST, A2A and OpenAPI

Two places speak A2A and REST: the hosted mailbox Worker (deploy/cloudflare) and the optional
local adapter (firefly-bridge serve, loopback only). Both use the same shapes.

## A2A

- Agent card: GET /.well-known/agent-card.json and /.well-known/agent.json (protocolVersion
  0.3.0, preferredTransport JSONRPC, capabilities streaming and stateTransitionHistory true,
  pushNotifications false, bearer security, plus oauth2 on the Worker).
- JSON-RPC at POST /a2a (bearer): message/send and tasks/send leave the text parts in the
  mailbox for metadata.to (Worker) or metadata.to / --a2a-to (local) and return a Task that went
  submitted -> working -> completed (or failed); tasks/get; tasks/cancel (a finished task answers
  -32002); message/stream and tasks/sendSubscribe answer with Server-Sent Events (the Task,
  a working status-update, an artifact-update with the mailbox receipt, and a final
  status-update). Push-notification methods answer -32003.
- Local adapter only: params.configuration.blocking = false returns the task while
  "submitted" and runs it half a second later, so it can be canceled before anything is sent.

## REST and OpenAPI 3.1

GET /openapi.json describes:

| Operation | Method and path | Mailbox tool |
| --- | --- | --- |
| leaveMessage | POST /v1/messages {text, to?, subject?, reply_to?, ttl_days?, idempotency_key?} | deixar_mensagem |
| readMessages | GET /v1/messages?include_read=true | ler_mensagens |
| markRead | POST /v1/messages/{id}/ack | marcar_lida |
| mailboxState | GET /v1/state | estado_caixa |

Responses are {"ok": bool, "result": {...}} on the Worker and the client result on the local
adapter. The 0.6.0 local routes (/v1/mailbox/state, /v1/mailbox/inbox, /v1/mailbox/send,
/v1/verify) keep working.

This is what ChatGPT Custom GPT Actions, Copilot Studio REST connectors and function-calling
agents import. See docs/ECOSYSTEMS.md and examples/ecosystems/.
