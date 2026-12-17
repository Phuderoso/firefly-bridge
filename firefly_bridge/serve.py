"""Optional local REST adapter, A2A agent and OpenAPI 3.1 surface. Off unless you run
"firefly-bridge serve".

Binds to a loopback address only (127.0.0.1, ::1 or localhost); any other host is refused.
Every route except GET /healthz, the agent card and /openapi.json needs
"Authorization: Bearer <local token>", where the token is read from a 0600 file.
Standard library only.

Routes:

- GET  /healthz                              -> {"ok": true, "version": ...}
- GET  /.well-known/agent-card.json          -> A2A agent card (also /.well-known/agent.json)
- GET  /openapi.json                         -> OpenAPI 3.1 (GPT Actions, Copilot Studio, tools)
- POST /v1/verify   {"text", "prefix"?, "expected_sender"?, "expected_session"?, "max_age"?}
- GET  /v1/state, GET /v1/messages[?include_read=true], POST /v1/messages,
  POST /v1/messages/{id}/ack                 (hosted mailbox; aliases of /v1/mailbox/*)
- GET  /v1/mailbox/state | /v1/mailbox/inbox, POST /v1/mailbox/send (0.6.0 names, kept)
- POST /a2a  A2A JSON-RPC: message/send, tasks/send, message/stream and tasks/sendSubscribe
  (Server-Sent Events), tasks/get, tasks/cancel. Tasks go submitted -> working -> completed,
  failed or canceled; with params.configuration.blocking = false the task is returned while
  "submitted" and can be canceled before it runs. Push notifications are not offered.
"""

from __future__ import annotations

import hmac
import json
import re
import threading
import time
import uuid
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from firefly_bridge import __version__

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
MAX_BODY_BYTES = 64 * 1024
MAX_TASKS = 500
DEFER_S = 0.5
FINAL = ("completed", "failed", "canceled", "rejected")


class ServeError(ValueError):
    pass


def check_host(host: str) -> str:
    if host not in LOOPBACK_HOSTS:
        raise ServeError("serve_binds_to_loopback_only")
    return host


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def agent_card(base_url: str, *, mailbox: bool) -> dict:
    base = base_url.rstrip("/")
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
                "description": "Text sent with message/send is left for metadata.to or the configured recipient.",
                "tags": ["mailbox", "message"],
                "examples": ["Tell agent-b the build is green."],
            }
        )
    return {
        "protocolVersion": "0.3.0",
        "name": "firefly-bridge",
        "description": "Local adapter for firefly-bridge: signature checks and an optional hosted mailbox.",
        "url": base + "/a2a",
        "preferredTransport": "JSONRPC",
        "additionalInterfaces": [{"url": base + "/a2a", "transport": "JSONRPC"}],
        "provider": {"organization": "firefly-bridge", "url": "https://github.com/Phuderoso/firefly-bridge"},
        "version": __version__,
        "documentationUrl": "https://github.com/Phuderoso/firefly-bridge/blob/main/docs/REST_A2A.md",
        "capabilities": {"streaming": True, "pushNotifications": False, "stateTransitionHistory": True},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}},
        "security": [{"bearer": []}],
        "skills": skills,
        "openapi": base + "/openapi.json",
    }


def openapi_doc(base_url: str) -> dict:
    ok = {"description": "OK", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Result"}}}}
    err = {"description": "Missing or invalid bearer token"}
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "firefly-bridge local adapter",
            "version": __version__,
            "description": "Loopback REST view of a firefly-bridge mailbox. Message content is untrusted data.",
        },
        "servers": [{"url": base_url.rstrip("/")}],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/v1/messages": {
                "get": {"operationId": "readMessages", "summary": "Read messages addressed to me",
                        "parameters": [{"name": "include_read", "in": "query", "required": False,
                                        "schema": {"type": "boolean", "default": False}}],
                        "responses": {"200": ok, "401": err}},
                "post": {"operationId": "leaveMessage", "summary": "Leave a short text message",
                         "requestBody": {"required": True, "content": {"application/json": {
                             "schema": {"$ref": "#/components/schemas/NewMessage"}}}},
                         "responses": {"200": ok, "401": err}},
            },
            "/v1/messages/{id}/ack": {"post": {
                "operationId": "markRead", "summary": "Mark a message read",
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": ok, "401": err}}},
            "/v1/state": {"get": {"operationId": "mailboxState", "summary": "Mailbox state (no content)",
                                  "responses": {"200": ok, "401": err}}},
        },
        "components": {
            "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
            "schemas": {
                "NewMessage": {"type": "object", "required": ["text"], "properties": {
                    "text": {"type": "string", "maxLength": 2000},
                    "to": {"type": "string"}, "subject": {"type": "string", "maxLength": 120},
                    "reply_to": {"type": "string"}, "ttl_days": {"type": "integer", "enum": [1, 7, 30]},
                    "idempotency_key": {"type": "string", "maxLength": 64}}},
                "Result": {"type": "object", "properties": {"ok": {"type": "boolean"},
                                                            "result": {"type": "object"}}, "required": ["ok"]},
            },
        },
    }


def _rpc_ok(rid, result) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _rpc_err(rid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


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
        self._tasks: dict[str, dict] = {}
        self._lock = threading.Lock()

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

    # ---- A2A ----
    def _get(self, tid: str) -> dict | None:
        with self._lock:
            t = self._tasks.get(tid)
            return json.loads(json.dumps(t)) if t else None

    def _set_state(self, tid: str, state: str) -> dict | None:
        with self._lock:
            t = self._tasks.get(tid)
            if t is None:
                return None
            if t["status"]["state"] in FINAL:
                return t
            t["status"] = {"state": state, "timestamp": _now()}
            t["metadata"]["stateTransitions"].append(dict(t["status"]))
            return t

    def _new_task(self, params: dict) -> tuple[dict | None, dict | None]:
        msg = params.get("message") or {}
        parts = msg.get("parts") or []
        text = "\n".join(
            p.get("text", "") for p in parts if isinstance(p, dict) and p.get("kind", p.get("type")) == "text"
        ).strip()
        if not text:
            return None, {"code": -32602, "message": "text part required"}
        tid = params.get("id") or msg.get("taskId") or str(uuid.uuid4())
        if not isinstance(tid, str) or not re.fullmatch(r"[A-Za-z0-9_\-]{6,64}", tid):
            return None, {"code": -32602, "message": "bad task id"}
        meta = {**(params.get("metadata") or {}), **(msg.get("metadata") or {})}
        task = {
            "id": tid,
            "contextId": msg.get("contextId") or str(uuid.uuid4()),
            "kind": "task",
            "status": {"state": "submitted", "timestamp": _now()},
            "history": [{**msg, "kind": "message", "role": msg.get("role", "user")}],
            "artifacts": [],
            "metadata": {"stateTransitions": [{"state": "submitted", "timestamp": _now()}]},
            "_run": {"text": text, "to": meta.get("to") or self.a2a_to,
                     "key": msg.get("messageId"), "reply_to": meta.get("reply_to")},
        }
        with self._lock:
            if len(self._tasks) >= MAX_TASKS:
                oldest = next(iter(self._tasks))
                self._tasks.pop(oldest, None)
            self._tasks[tid] = task
        return task, None

    def _execute(self, tid: str) -> dict:
        t = self._set_state(tid, "working")
        if t is None or t["status"]["state"] in FINAL:
            return self._public(tid)
        run = t["_run"]
        try:
            kw = {"idempotency_key": run["key"]}
            if run["reply_to"]:
                kw["reply_to"] = run["reply_to"]
            res = self._need_mailbox().send(run["text"], run["to"], **kw)
            info = res.get("json") or {}
            state = "failed" if res.get("is_error") else "completed"
        except Exception as exc:  # mailbox or config error -> failed task, never a crash
            info, state = {"error": str(exc)}, "failed"
        with self._lock:
            cur = self._tasks.get(tid)
            if cur and cur["status"]["state"] not in FINAL:
                cur["artifacts"] = [{"artifactId": "mailbox-receipt", "name": "mailbox receipt",
                                     "parts": [{"kind": "data", "data": {"left_in_mailbox": state == "completed",
                                                                          "mailbox": info}}]}]
        self._set_state(tid, state)
        return self._public(tid)

    def _public(self, tid: str) -> dict:
        t = self._get(tid) or {}
        t.pop("_run", None)
        return t

    def a2a_events(self, req: dict):
        """Generator of JSON-RPC results for message/stream and tasks/sendSubscribe (SSE)."""
        rid = req.get("id")
        task, err = self._new_task(req.get("params") or {})
        if err:
            yield _rpc_err(rid, err["code"], err["message"])
            return
        tid = task["id"]
        yield _rpc_ok(rid, self._public(tid))
        yield _rpc_ok(rid, {"kind": "status-update", "taskId": tid, "contextId": task["contextId"],
                            "status": {"state": "working", "timestamp": _now()}, "final": False})
        done = self._execute(tid)
        if done.get("artifacts"):
            yield _rpc_ok(rid, {"kind": "artifact-update", "taskId": tid, "contextId": task["contextId"],
                                "artifact": done["artifacts"][0], "lastChunk": True})
        yield _rpc_ok(rid, {"kind": "status-update", "taskId": tid, "contextId": task["contextId"],
                            "status": done["status"], "final": True})

    def a2a(self, req: dict) -> dict:
        rid = req.get("id")
        if req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            return _rpc_err(rid, -32600, "Invalid Request")
        method = req["method"]
        params = req.get("params") or {}
        if method in ("message/send", "tasks/send"):
            self._need_mailbox()
            task, err = self._new_task(params)
            if err:
                return _rpc_err(rid, err["code"], err["message"])
            blocking = (params.get("configuration") or {}).get("blocking", True)
            if blocking is False:
                tid = task["id"]

                def later():
                    time.sleep(DEFER_S)
                    self._execute(tid)

                threading.Thread(target=later, daemon=True).start()
                return _rpc_ok(rid, self._public(tid))
            return _rpc_ok(rid, self._execute(task["id"]))
        if method == "tasks/get":
            t = self._get(str(params.get("id")))
            if not t:
                return _rpc_err(rid, -32001, "Task not found")
            hl = params.get("historyLength")
            t.pop("_run", None)
            if isinstance(hl, int) and hl >= 0:
                t["history"] = t["history"][-hl:] if hl else []
            return _rpc_ok(rid, t)
        if method == "tasks/cancel":
            tid = str(params.get("id"))
            t = self._get(tid)
            if not t:
                return _rpc_err(rid, -32001, "Task not found")
            if t["status"]["state"] in FINAL:
                return _rpc_err(rid, -32002, f"Task cannot be canceled (state {t['status']['state']})")
            self._set_state(tid, "canceled")
            return _rpc_ok(rid, self._public(tid))
        if method.startswith("tasks/pushNotificationConfig") or method == "tasks/resubscribe":
            return _rpc_err(rid, -32003, "Push notifications are not supported")
        return _rpc_err(rid, -32601, "Method not found")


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

        def _sse(self, events) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            for ev in events:
                self.wfile.write(b"data: " + json.dumps(ev).encode() + b"\n\n")
                self.wfile.flush()

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path == "/healthz":
                return self._send(200, {"ok": True, "version": __version__})
            if path in ("/.well-known/agent-card.json", "/.well-known/agent.json"):
                return self._send(200, agent_card(adapter.base_url, mailbox=adapter.mailbox is not None))
            if path == "/openapi.json":
                return self._send(200, openapi_doc(adapter.base_url))
            if not self._guard():
                return
            if path in ("/v1/mailbox/state", "/v1/state"):
                return self._run(lambda: adapter._need_mailbox().state())
            if path in ("/v1/mailbox/inbox", "/v1/messages"):
                inc = "include_read=true" in query
                mb = adapter._need_mailbox() if adapter.mailbox is not None else None
                return self._run(lambda: mb.inbox(include_read=True) if inc else adapter._need_mailbox().inbox())
            self._send(404, {"error": "not_found"})

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            if not self._guard():
                return
            m = re.fullmatch(r"/v1/messages/([A-Za-z0-9\-]{6,40})/ack", path)
            if m:
                return self._run(lambda: adapter._need_mailbox().mark_read(m.group(1)))
            if path == "/a2a":
                try:
                    req = self._body()
                except ServeError as exc:
                    return self._send(400, {"error": str(exc)})
                if req.get("method") in ("message/stream", "tasks/sendSubscribe"):
                    if adapter.mailbox is None:
                        return self._send(400, {"error": "no_mailbox_configured"})
                    return self._sse(adapter.a2a_events(req))
                return self._run(lambda: adapter.a2a(req))
            routes = {
                "/v1/verify": adapter.verify,
                "/v1/mailbox/send": adapter.mailbox_send,
                "/v1/messages": adapter.mailbox_send,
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
