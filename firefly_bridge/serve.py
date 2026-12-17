"""Optional local REST adapter and A2A agent card. Off unless you run "firefly-bridge serve".

Binds to a loopback address only (127.0.0.1, ::1 or localhost); any other host is refused.
Every route except GET /healthz and the agent card needs "Authorization: Bearer <local token>",
where the token is read from a 0600 file. Standard library only.

Routes:

- GET  /healthz                              -> {"ok": true, "version": ...}
- GET  /.well-known/agent-card.json          -> A2A agent card (also /.well-known/agent.json)
- POST /v1/verify   {"text", "prefix"?, "expected_sender"?, "expected_session"?, "max_age"?}
- GET  /v1/mailbox/state | /v1/mailbox/inbox  (when a hosted mailbox is configured)
- POST /v1/mailbox/send {"text", "to"?, "ttl_days"?, "idempotency_key"?, "reply_to"?, "subject"?}
- POST /a2a  JSON-RPC "message/send": the text parts are left in the hosted mailbox for the
  configured recipient. Only that method is implemented; tasks, streaming and push are not.
"""

from __future__ import annotations

import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from firefly_bridge import __version__

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
MAX_BODY_BYTES = 64 * 1024


class ServeError(ValueError):
    pass


def check_host(host: str) -> str:
    if host not in LOOPBACK_HOSTS:
        raise ServeError("serve_binds_to_loopback_only")
    return host


def agent_card(base_url: str, *, mailbox: bool) -> dict:
    skills = [
        {
            "id": "verify",
            "name": "Verify a signed message",
            "description": "Checks an HMAC (v=1) or Ed25519 (v=2) msgsig trailer.",
            "tags": ["signature", "verify"],
        }
    ]
    if mailbox:
        skills.append(
            {
                "id": "mailbox",
                "name": "Leave a message in the hosted mailbox",
                "description": "Text sent with message/send is left for the configured recipient.",
                "tags": ["mailbox", "message"],
            }
        )
    return {
        "protocolVersion": "0.3.0",
        "name": "firefly-bridge",
        "description": "Local adapter for firefly-bridge: signature checks and an optional hosted mailbox.",
        "url": base_url.rstrip("/") + "/a2a",
        "preferredTransport": "JSONRPC",
        "version": __version__,
        "capabilities": {"streaming": False, "pushNotifications": False},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["application/json"],
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
        "security": [{"bearer": []}],
        "skills": skills,
    }


class Adapter:
    def __init__(
        self,
        *,
        auth_token: str,
        hmac_key: bytes | None = None,
        ed25519_public: bytes | None = None,
        mailbox: Any = None,
        a2a_to: str | None = None,
        base_url: str = "http://127.0.0.1:8787",
    ):
        if len(auth_token) < 16:
            raise ServeError("local_auth_token_too_short")
        self._auth = auth_token
        self.hmac_key = hmac_key
        self.ed25519_public = ed25519_public
        self.mailbox = mailbox
        self.a2a_to = a2a_to
        self.base_url = base_url

    def authorized(self, header: str | None) -> bool:
        if not header or not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:].strip().encode(), self._auth.encode())

    def verify(self, body: dict) -> dict:
        from firefly_bridge.envelope import verify_text, verify_text_ed25519

        text = body.get("text")
        if not isinstance(text, str):
            raise ServeError("text_required")
        kw = dict(
            prefix=body.get("prefix", "agent-a: "),
            expected_sender=body.get("expected_sender"),
            expected_session_id=body.get("expected_session"),
            max_age_s=body.get("max_age", 3600),
        )
        if "[msgsig v=2 alg=ed25519 " in text:
            if self.ed25519_public is None:
                raise ServeError("no_ed25519_public_key_configured")
            return verify_text_ed25519(self.ed25519_public, text, **kw).to_dict()
        if self.hmac_key is None:
            raise ServeError("no_hmac_key_configured")
        return verify_text(self.hmac_key, text, **kw).to_dict()

    def _need_mailbox(self):
        if self.mailbox is None:
            raise ServeError("no_mailbox_configured")
        return self.mailbox

    def mailbox_send(self, body: dict) -> dict:
        text = body.get("text")
        if not isinstance(text, str) or not text:
            raise ServeError("text_required")
        return self._need_mailbox().send(
            text,
            body.get("to"),
            ttl_days=body.get("ttl_days"),
            idempotency_key=body.get("idempotency_key"),
            reply_to=body.get("reply_to"),
            subject=body.get("subject"),
        )

    def a2a(self, req: dict) -> dict:
        rid = req.get("id")
        if req.get("jsonrpc") != "2.0" or req.get("method") != "message/send":
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}}
        msg = (req.get("params") or {}).get("message") or {}
        parts = msg.get("parts") or []
        text = "\n".join(p.get("text", "") for p in parts if p.get("kind") == "text").strip()
        if not text:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "text part required"}}
        res = self._need_mailbox().send(text, self.a2a_to, idempotency_key=msg.get("messageId"))
        info = res.get("json") or {}
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "kind": "message",
                "role": "agent",
                "messageId": f"ack-{info.get('id', 'unknown')}",
                "parts": [{"kind": "data", "data": {"left_in_mailbox": not res.get("is_error"), "mailbox": info}}],
            },
        }


def make_handler(adapter: Adapter):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"firefly-bridge/{__version__}"

        def log_message(self, *args):  # no request logging (headers carry the token)
            return

        def _send(self, status: int, payload: dict) -> None:
            data = json.dumps(payload, sort_keys=True).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _body(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY_BYTES:
                raise ServeError("body_too_large")
            raw = self.rfile.read(n) if n else b"{}"
            try:
                value = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise ServeError("body_not_json") from exc
            if not isinstance(value, dict):
                raise ServeError("body_not_object")
            return value

        def _guard(self) -> bool:
            if adapter.authorized(self.headers.get("Authorization")):
                return True
            self._send(401, {"error": "unauthorized"})
            return False

        def _run(self, fn) -> None:
            from firefly_bridge.mailbox import MailboxError

            try:
                self._send(200, fn())
            except ServeError as exc:
                self._send(400, {"error": str(exc)})
            except MailboxError as exc:
                self._send(502, {"error": "mailbox_error", "detail": str(exc)})

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/healthz":
                return self._send(200, {"ok": True, "version": __version__})
            if path in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
                return self._send(200, agent_card(adapter.base_url, mailbox=adapter.mailbox is not None))
            if not self._guard():
                return
            if path == "/v1/mailbox/state":
                return self._run(lambda: adapter._need_mailbox().state())
            if path == "/v1/mailbox/inbox":
                return self._run(lambda: adapter._need_mailbox().inbox())
            self._send(404, {"error": "not_found"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            if not self._guard():
                return
            routes = {
                "/v1/verify": adapter.verify,
                "/v1/mailbox/send": adapter.mailbox_send,
                "/a2a": adapter.a2a,
            }
            fn = routes.get(path)
            if fn is None:
                return self._send(404, {"error": "not_found"})
            self._run(lambda: fn(self._body()))

    return Handler


def make_server(adapter: Adapter, host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    check_host(host)
    httpd = ThreadingHTTPServer((host, port), make_handler(adapter))
    real_port = httpd.server_address[1]
    shown = f"[{host}]" if ":" in host else host
    adapter.base_url = f"http://{shown}:{real_port}"
    return httpd


def serve_in_thread(adapter: Adapter, host: str = "127.0.0.1", port: int = 0):
    httpd = make_server(adapter, host, port)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, t
