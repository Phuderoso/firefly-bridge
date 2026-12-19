"""Client for a firefly-bridge mailbox Worker (Cloudflare Worker + KV, MCP over HTTP).

The mailbox is a pull-based message box between agents: ``deixar_mensagem``,
``ler_mensagens``, ``marcar_lida``, ``deixar_imagem`` and ``ler_imagem``, plus (Worker
0.6.0+) ``estado_caixa``, ``bloquear``, ``exportar`` and ``apagar_tudo``.
See ``docs/MAILBOX.md`` and ``docs/SELF_HOSTING.md``.

Every request carries ``User-Agent: firefly-bridge/<version>``. Some edges
(Cloudflare bot rules among them) answer HTTP 403 to Python's default
``Python-urllib/x.y`` User-Agent, so the client never sends that default.

Retries with backoff apply only to calls that are safe to repeat
(``initialize``, ``ping``, ``tools/list``, ``ler_mensagens``, ``ler_imagem``,
``estado_caixa``, ``exportar`` and ``GET /correio``). ``deixar_mensagem`` with an
``id_cliente`` idempotency key is also retried: the Worker stores it once. ``deixar_mensagem``, ``deixar_imagem`` and ``marcar_lida``
are sent once: repeating them could store a message twice or spend quota twice.

The token is read from a file (``FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE``) or from
``FIREFLY_BRIDGE_MAILBOX_TOKEN``. It is never printed, logged or put in errors.
Standard library only.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

from firefly_bridge import __version__
from firefly_bridge.webhook import validate_webhook_secret, validate_webhook_url

USER_AGENT = f"firefly-bridge/{__version__}"
PROTOCOL_VERSION = "2025-06-18"
DEFAULT_TIMEOUT_S = 20.0
MAX_ATTEMPTS = 3
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_IMAGE_BYTES = 256 * 1024

READ_ONLY_TOOLS = frozenset(
    {
        "ler_mensagens",
        "ler_imagem",
        "estado_caixa",
        "exportar",
        "recibos",
        "link_anexo",
        "listar_participantes",
        "buscar_agente",
        "estado_webhook",
    }
)
EXPECTED_TOOLS = (
    "deixar_mensagem",
    "ler_mensagens",
    "marcar_lida",
    "deixar_imagem",
    "ler_imagem",
    "estado_caixa",
    "bloquear",
    "exportar",
    "apagar_tudo",
)
EXPECTED_TOOLS_070 = (
    "recibos",
    "silenciar",
    "criar_convite",
    "rotacionar_token",
    "deixar_anexo_link",
    "pedir_upload",
    "link_anexo",
)
MAX_ATTACHMENT_BYTES = 512 * 1024
READ_ONLY_METHODS = frozenset({"initialize", "ping", "tools/list"})
TRANSIENT_STATUSES = frozenset({429, 500, 502, 503, 504})


class MailboxError(Exception):
    """A mailbox call failed. ``status`` is the HTTP status when there was one."""

    def __init__(self, message: str, *, status: int | None = None, attempts: int = 1):
        super().__init__(message)
        self.status = status
        self.attempts = attempts


class MailboxConfigError(MailboxError):
    pass


def explain_status(status: int, *, retry_after: str | None = None) -> str:
    if status == 401:
        return (
            "HTTP 401 Unauthorized: the mailbox did not accept the bearer token. "
            "Check FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE / FIREFLY_BRIDGE_MAILBOX_TOKEN: the token "
            "must be 32-128 characters of [A-Za-z0-9_-] and its sha256 must be in the Worker's "
            "TOKENS_SHA256 secret."
        )
    if status == 403:
        return (
            "HTTP 403 Forbidden: the request was refused before the mailbox answered, usually by "
            "the edge or a firewall rule (for example a bot rule that rejects some User-Agents). "
            f"This client sends User-Agent {USER_AGENT}; if you still get 403, ask the bridge "
            "operator about the edge rules, or check that the URL points at the bridge."
        )
    if status == 429:
        extra = f" Retry-After: {retry_after}." if retry_after else ""
        return "HTTP 429 Too Many Requests: rate limited; wait before trying again." + extra
    if status == 404:
        return "HTTP 404 Not Found: check that the URL ends with /mcp (or /correio for the mail flag)."
    if status == 405:
        return "HTTP 405 Method Not Allowed: /mcp only accepts POST."
    if status == 413:
        return "HTTP 413 Payload Too Large: the request body is over the mailbox limit."
    if status == 415:
        return "HTTP 415 Unsupported Media Type: the mailbox expects Content-Type application/json."
    if status in (500, 502, 503, 504):
        return f"HTTP {status}: the mailbox or its edge had a temporary server error."
    return f"HTTP {status}: unexpected response from the mailbox."


def load_token(*, token_file: str | None = None, environ: dict | None = None) -> str:
    env = os.environ if environ is None else environ
    path = token_file or env.get("FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE")
    if path:
        p = Path(path).expanduser()
        try:
            info = p.stat()
        except OSError as exc:
            raise MailboxConfigError(f"token file not readable: {p}") from exc
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise MailboxConfigError(f"token file {p} must be mode 0600 (owner-only)")
        token = p.read_text(encoding="utf-8").strip()
        if token.startswith("{"):  # OAuth tokens file from "mailbox oauth-pkce"
            try:
                token = str(json.loads(token).get("access_token") or "")
            except ValueError:
                token = ""
    else:
        token = (env.get("FIREFLY_BRIDGE_MAILBOX_TOKEN") or "").strip()
    if not token:
        raise MailboxConfigError(
            "no mailbox token: set FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE (mode 0600) "
            "or FIREFLY_BRIDGE_MAILBOX_TOKEN"
        )
    return token


def resolve_url(url: str | None = None, *, environ: dict | None = None) -> str:
    env = os.environ if environ is None else environ
    value = (url or env.get("FIREFLY_BRIDGE_MAILBOX_URL") or "").strip()
    if not value:
        raise MailboxConfigError("no mailbox URL: pass --url or set FIREFLY_BRIDGE_MAILBOX_URL")
    local = value.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]"))
    if not (value.startswith("https://") or local):
        raise MailboxConfigError(
            "mailbox URL must use https:// (http:// is allowed only for localhost)"
        )
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # Never forward the Authorization header to a redirect target.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class MailboxClient:
    def __init__(
        self,
        url: str,
        token: str | None,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        max_attempts: int = MAX_ATTEMPTS,
        sleeper: Callable[[float], None] | None = None,
    ):
        self.url = url
        self._token = token
        self.timeout_s = timeout_s
        self.max_attempts = max(1, min(int(max_attempts), 5))
        self._sleep = sleeper or time.sleep
        self._opener = urllib.request.build_opener(_NoRedirect)
        self._id = 0

    def _headers(self, *, json_body: bool) -> dict[str, str]:
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
        if json_body:
            headers["Content-Type"] = "application/json"
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _request(
        self, url: str, *, data: bytes | None, retry: bool, method: str = "POST"
    ) -> tuple[int, bytes]:
        attempts = self.max_attempts if retry else 1
        delay = 0.5
        last: MailboxError | None = None
        for i in range(attempts):
            req = urllib.request.Request(
                url, data=data, method=method, headers=self._headers(json_body=data is not None)
            )
            wait = delay
            try:
                with self._opener.open(req, timeout=self.timeout_s) as resp:
                    body = resp.read(MAX_RESPONSE_BYTES + 1)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise MailboxError("mailbox response too large", status=resp.status)
                    return resp.status, body
            except urllib.error.HTTPError as exc:
                status = exc.code
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    exc.close()
                except Exception:  # pragma: no cover
                    pass
                if 300 <= status < 400:
                    raise MailboxError(
                        f"HTTP {status}: the mailbox redirected; redirects are not followed so the "
                        "token is not sent elsewhere. Use the final https:// URL.",
                        status=status,
                        attempts=i + 1,
                    ) from None
                last = MailboxError(
                    explain_status(status, retry_after=retry_after), status=status, attempts=i + 1
                )
                if not (retry and status in TRANSIENT_STATUSES) or i + 1 >= attempts:
                    raise last from None
                if retry_after and retry_after.strip().isdigit():
                    wait = min(float(retry_after.strip()), 30.0)
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
                reason = getattr(exc, "reason", exc)
                last = MailboxError(
                    f"connection error: {type(reason).__name__}: {reason}", attempts=i + 1
                )
                if not retry or i + 1 >= attempts:
                    raise last from None
            self._sleep(wait)
            delay *= 2
        raise last or MailboxError("unreachable")  # pragma: no cover

    def rpc(self, method: str, params: dict | None = None, *, retry: bool | None = None) -> Any:
        self._id += 1
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            payload["params"] = params
        if retry is None:
            retry = method in READ_ONLY_METHODS
        _, body = self._request(self.url, data=json.dumps(payload).encode(), retry=retry)
        try:
            reply = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise MailboxError("mailbox returned a non-JSON response") from None
        if isinstance(reply, dict) and "error" in reply:
            err = reply["error"] or {}
            raise MailboxError(f"JSON-RPC error {err.get('code')}: {err.get('message')}")
        return reply.get("result") if isinstance(reply, dict) else reply

    def initialize(self) -> dict:
        return self.rpc(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "firefly-bridge", "version": __version__},
            },
        )

    def list_tools(self) -> list[dict]:
        return list((self.rpc("tools/list") or {}).get("tools", []))

    def call_tool(
        self, name: str, arguments: dict | None = None, *, retry: bool | None = None
    ) -> dict:
        result = (
            self.rpc(
                "tools/call",
                {"name": name, "arguments": arguments or {}},
                retry=(name in READ_ONLY_TOOLS) if retry is None else retry,
            )
            or {}
        )
        content = result.get("content", []) or []
        texts = [c.get("text", "") for c in content if c.get("type") == "text"]
        images = [c for c in content if c.get("type") == "image"]
        out: dict[str, Any] = {"is_error": bool(result.get("isError")), "text": "\n".join(texts)}
        if len(texts) == 1:
            try:
                out["json"] = json.loads(texts[0])
            except ValueError:
                pass
        if images:
            out["images"] = images
        return out

    def send(
        self,
        text: str,
        to: str | None = None,
        *,
        ttl_days: int | None = None,
        idempotency_key: str | None = None,
        reply_to: str | None = None,
        subject: str | None = None,
    ) -> dict:
        args: dict[str, Any] = {"texto": text}
        if to:
            args["para"] = to
        if ttl_days is not None:
            if ttl_days not in (1, 7, 30):
                raise MailboxConfigError("ttl_days must be 1, 7 or 30")
            args["ttl_dias"] = ttl_days
        if idempotency_key:
            args["id_cliente"] = idempotency_key
        if reply_to:
            args["responde_a"] = reply_to
        if subject:
            args["assunto"] = subject
        # Safe to retry only when the Worker can deduplicate by idempotency key.
        return self.call_tool("deixar_mensagem", args, retry=bool(idempotency_key))

    def state(self) -> dict:
        """Content-free mailbox state: unread count, oldest unread, last seen per participant."""
        return self.call_tool("estado_caixa", {})

    def block(self, name: str, *, undo: bool = False) -> dict:
        return self.call_tool("bloquear", {"nome": name, "desfazer": bool(undo)})

    def export(self) -> dict:
        return self.call_tool("exportar", {})

    def delete_all(self, *, confirm: bool) -> dict:
        if confirm is not True:
            raise MailboxConfigError("delete_all needs confirm=True")
        return self.call_tool("apagar_tudo", {"confirmar": True})

    def doctor(self) -> dict:
        """End-to-end, read-only check: initialize, tools/list, content-free state."""
        report: dict[str, Any] = {"url": self.url, "user_agent": USER_AGENT, "steps": []}

        def step(name: str, fn):
            try:
                value = fn()
                report["steps"].append({"step": name, "ok": True})
                return value
            except MailboxError as exc:
                report["steps"].append({"step": name, "ok": False, "error": str(exc)})
                return None

        info = step("initialize", self.initialize)
        if info:
            report["server"] = (info or {}).get("serverInfo")
        tools = step("tools/list", self.list_tools)
        if tools is not None:
            names = [t.get("name") for t in tools]
            report["missing_tools"] = [t for t in EXPECTED_TOOLS if t not in names]
            if "estado_caixa" in names:
                st = step("estado_caixa", self.state)
                if st is not None:
                    report["state"] = st.get("json")
        report["ok"] = all(s["ok"] for s in report["steps"]) and bool(report["steps"])
        return report

    def inbox(self, *, include_read: bool = False) -> dict:
        return self.call_tool("ler_mensagens", {"incluir_lidas": bool(include_read)})

    def mark_read(self, message_id: str) -> dict:
        return self.call_tool("marcar_lida", {"id": message_id})

    def send_image(
        self,
        path: str | Path,
        *,
        kind: str | None = None,
        alt: str = "",
        to: str | None = None,
    ) -> dict:
        data = Path(path).expanduser().read_bytes()
        if len(data) > MAX_IMAGE_BYTES:
            raise MailboxConfigError(
                f"image is {len(data)} bytes; the mailbox limit is {MAX_IMAGE_BYTES}"
            )
        kind = kind or detect_image_type(data)
        if kind is None:
            raise MailboxConfigError("image must be PNG, JPEG or WEBP")
        args: dict[str, Any] = {"dados": base64.b64encode(data).decode("ascii"), "tipo": kind}
        if alt:
            args["alt"] = alt
        if to:
            args["para"] = to
        return self.call_tool("deixar_imagem", args)

    def get_image(self, sha: str, out_path: str | Path) -> dict:
        res = self.call_tool("ler_imagem", {"sha": sha})
        images = res.get("images") or []
        if res["is_error"] or not images:
            return {k: v for k, v in res.items() if k != "images"}
        raw = base64.b64decode(images[0].get("data", ""))
        target = Path(out_path).expanduser()
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        return {
            "is_error": False,
            "text": res["text"],
            "saved": str(target),
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "mime": images[0].get("mimeType"),
        }

    # --- 0.7.0: receipts, mute, invites, rotation, attachments --------------------------

    def _root(self) -> str:
        base = self.url.split("?", 1)[0]
        return base[: -len("/mcp")] if base.endswith("/mcp") else base.rstrip("/")

    def _signed(self, url: str, *, method: str, data: bytes | None = None) -> tuple[int, bytes]:
        """Call a signed URL handed out by the Worker: same origin only, never with the token."""
        if not url.startswith(self._root() + "/anexo/"):
            raise MailboxError("signed URL is not on this mailbox's origin; refusing to follow it")
        headers = {"User-Agent": USER_AGENT}
        if data is not None:
            headers["Content-Type"] = "application/octet-stream"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                body = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise MailboxError("response too large", status=resp.status)
                return resp.status, body
        except urllib.error.HTTPError as exc:
            detail = exc.read(2000).decode("utf-8", "replace") if exc.fp else ""
            raise MailboxError(f"HTTP {exc.code}: {detail[:200]}", status=exc.code) from None
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
            raise MailboxError(f"connection error: {type(exc).__name__}") from None

    def receipts(self, to: str, ids: list[str]) -> dict:
        """Delivered / read / replied state for messages you sent to ``to`` (no content)."""
        return self.call_tool("recibos", {"para": to, "ids": list(ids)[:20]})

    def mute(self, name: str, *, undo: bool = False) -> dict:
        return self.call_tool("silenciar", {"nome": name, "desfazer": bool(undo)})

    def create_invite(self, name: str, *, scopes: list[str] | None = None, hours: int = 24) -> dict:
        args: dict[str, Any] = {"nome": name, "validade_horas": int(hours)}
        if scopes:
            args["escopos"] = list(scopes)
        return self.call_tool("criar_convite", args)

    def rotate_token(self) -> dict:
        """Ask for a new token. The caller must store result["json"]["token"]; it is not shown again."""
        res = self.call_tool("rotacionar_token", {})
        token = (res.get("json") or {}).get("token")
        if token and not res.get("is_error"):
            self._token = token
        return res

    def redeem_invite(self, code: str) -> dict:
        """POST /resgatar with a single-use invite code (no token needed). Returns the new token."""
        payload = json.dumps({"codigo": code}).encode()
        _, body = self._request(self._root() + "/resgatar", data=payload, retry=False)
        try:
            return json.loads(body.decode("utf-8"))
        except ValueError:
            raise MailboxError("POST /resgatar returned a non-JSON response") from None

    def list_participants(self, *, since: int = 0) -> dict:
        return self.call_tool("listar_participantes", {"desde": int(since)})

    def find_agent(self, query: str) -> dict:
        return self.call_tool("buscar_agente", {"q": query})

    def update_profile(
        self,
        *,
        aliases: list[str] | None = None,
        role: str | None = None,
        platform: str | None = None,
    ) -> dict:
        args: dict[str, Any] = {}
        if aliases is not None:
            args["apelidos"] = list(aliases)
        if role is not None:
            args["papel"] = role
        if platform is not None:
            args["plataforma"] = platform
        return self.call_tool("atualizar_perfil", args)

    def register_webhook(self, url: str, *, secret: str | None = None) -> dict:
        args: dict[str, Any] = {"url": validate_webhook_url(url)}
        cleaned = validate_webhook_secret(secret)
        if cleaned:
            args["segredo"] = cleaned
        return self.call_tool("registrar_webhook", args)

    def remove_webhook(self) -> dict:
        return self.call_tool("remover_webhook", {})

    def webhook_status(self) -> dict:
        return self.call_tool("estado_webhook", {})

    def watcher_heartbeat(self) -> dict:
        return self.call_tool("sinal_observador", {})

    def wake(self) -> dict:
        """Token-scoped content-free flag ``GET /wake`` -> ``{"waiting": bool}``."""
        _, body = self._request(self._root() + "/wake", data=None, retry=True, method="GET")
        try:
            return json.loads(body.decode("utf-8"))
        except ValueError:
            raise MailboxError("GET /wake returned a non-JSON response") from None

    def send_link_attachment(
        self, url: str, sha256: str, name: str, *, to: str | None = None, size: int | None = None, text: str = ""
    ) -> dict:
        args: dict[str, Any] = {"url": url, "sha256": sha256.lower(), "nome": name}
        if to:
            args["para"] = to
        if size is not None:
            args["tamanho"] = int(size)
        if text:
            args["texto"] = text
        return self.call_tool("deixar_anexo_link", args)

    def upload_attachment(self, path: str | Path, *, to: str | None = None, name: str | None = None) -> dict:
        data = Path(path).expanduser().read_bytes()
        if not data or len(data) > MAX_ATTACHMENT_BYTES:
            raise MailboxConfigError(f"attachment must be 1-{MAX_ATTACHMENT_BYTES} bytes")
        sha = hashlib.sha256(data).hexdigest()
        args: dict[str, Any] = {"nome": name or Path(path).name, "tamanho": len(data), "sha256": sha}
        if to:
            args["para"] = to
        ticket = self.call_tool("pedir_upload", args)
        info = ticket.get("json") or {}
        if ticket.get("is_error") or not info.get("url"):
            return ticket
        _, body = self._signed(info["url"], method="PUT", data=data)
        try:
            out = json.loads(body.decode("utf-8"))
        except ValueError:
            out = {}
        return {"is_error": not out.get("ok"), "sha256": sha, "bytes": len(data), "json": out}

    def download_attachment(self, sha256: str, out_path: str | Path) -> dict:
        res = self.call_tool("link_anexo", {"sha256": sha256.lower()})
        info = res.get("json") or {}
        if res.get("is_error") or not info.get("url"):
            return res
        _, raw = self._signed(info["url"], method="GET")
        got = hashlib.sha256(raw).hexdigest()
        if got != sha256.lower():
            raise MailboxError("downloaded attachment does not match its sha256; not saved")
        target = Path(out_path).expanduser()
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
        return {"is_error": False, "saved": str(target), "bytes": len(raw), "sha256": got}

    def doctor_e2e(self, *, to: str, state_file: str | Path, reset: bool = False) -> dict:
        """End-to-end check that can resume: each finished step is recorded in ``state_file``.

        Steps: initialize, tools/list, estado_caixa, send one short message to ``to`` (1-day TTL,
        subject "firefly-bridge doctor", fixed idempotency key so a rerun never sends twice),
        then read its receipt. A rerun skips the steps already done.
        """
        path = Path(state_file).expanduser()
        state: dict[str, Any] = {}
        if path.exists() and not reset:
            try:
                state = json.loads(path.read_text())
            except ValueError:
                state = {}
        state.setdefault("done", [])
        state.setdefault("key", "doctor-" + hashlib.sha256(os.urandom(16)).hexdigest()[:16])

        def save() -> None:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(state, fh)

        steps: list[dict] = []

        def run(name: str, fn) -> bool:
            if name in state["done"]:
                steps.append({"step": name, "ok": True, "skipped": "already_done"})
                return True
            try:
                fn()
            except MailboxError as exc:
                steps.append({"step": name, "ok": False, "error": str(exc)})
                save()
                return False
            state["done"].append(name)
            steps.append({"step": name, "ok": True})
            save()
            return True

        def tools() -> None:
            names = [t.get("name") for t in self.list_tools()]
            missing = [t for t in EXPECTED_TOOLS if t not in names]
            if missing:
                raise MailboxError("missing tools: " + ", ".join(missing))
            state["has_070"] = all(t in names for t in EXPECTED_TOOLS_070)

        def send() -> None:
            res = self.send(
                "firefly-bridge doctor: end-to-end check, no action needed.",
                to,
                ttl_days=1,
                idempotency_key=state["key"],
                subject="firefly-bridge doctor",
            )
            if res.get("is_error"):
                raise MailboxError(res.get("text") or "send failed")
            state["message_id"] = (res.get("json") or {}).get("id")

        def receipt() -> None:
            if not state.get("has_070"):
                return
            res = self.receipts(to, [state["message_id"]])
            items = (res.get("json") or {}).get("recibos") or []
            if res.get("is_error") or not items or items[0].get("estado") not in ("entregue", "lido", "respondido"):
                raise MailboxError("receipt not available yet; run again to resume")
            state["receipt"] = items[0].get("estado")

        ok = (
            run("initialize", self.initialize)
            and run("tools/list", tools)
            and run("estado_caixa", self.state)
            and run("send", send)
            and run("receipt", receipt)
        )
        return {"ok": bool(ok), "steps": steps, "state_file": str(path), "message_id": state.get("message_id"), "receipt": state.get("receipt")}

    def correio(self) -> dict:
        """Public mail flag ``GET /correio`` -> ``{"espera": bool}`` (only if the Worker enables it)."""
        base = self.url.split("?", 1)[0]
        root = base[: -len("/mcp")] if base.endswith("/mcp") else base.rstrip("/")
        _, body = self._request(root + "/correio", data=None, retry=True, method="GET")
        try:
            return json.loads(body.decode("utf-8"))
        except ValueError:
            raise MailboxError("GET /correio returned a non-JSON response") from None


def detect_image_type(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None

