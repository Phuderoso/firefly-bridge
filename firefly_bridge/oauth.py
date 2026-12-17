"""OAuth 2.1 client helpers for a firefly-bridge mailbox Worker (0.8.0).

Covers the loop remote-MCP clients (Claude, ChatGPT connectors, Cursor, VS Code, Gemini CLI)
run against the Worker: RFC 9728 protected-resource discovery -> RFC 8414 authorization
server metadata -> RFC 7591 dynamic client registration -> authorization code with PKCE S256
-> token -> refresh with rotation -> RFC 7009 revocation. Standard library only.

Tokens are written to 0600 JSON files and never printed. The access token is an ordinary
mailbox bearer token, so "firefly-bridge mailbox --token-file tokens.json" works with it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from firefly_bridge.mailbox import USER_AGENT, MailboxError

DEFAULT_REDIRECT = "http://127.0.0.1:8976/callback"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _http(method: str, url: str, *, data: bytes | None = None, headers: dict | None = None,
          timeout: float = 20.0) -> tuple[int, dict, bytes]:
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with _opener.open(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, e.read() or b""
    except urllib.error.URLError as e:
        raise MailboxError(f"network error: {e.reason}") from e


def _json(method: str, url: str, body: Any = None, *, form: dict | None = None) -> tuple[int, Any]:
    data, headers = None, {}
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    status, _, raw = _http(method, url, data=data, headers=headers)
    try:
        return status, json.loads(raw.decode() or "null")
    except ValueError:
        return status, None


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def pkce_pair() -> tuple[str, str]:
    verifier = b64url(secrets.token_bytes(48))
    return verifier, b64url(hashlib.sha256(verifier.encode()).digest())


def parse_www_authenticate(header: str | None) -> dict:
    return dict(re.findall(r'(\w+)="([^"]*)"', header or ""))


def discover(mcp_url: str) -> dict:
    """RFC 9728 + RFC 8414 discovery, the way remote-MCP clients do it."""
    parts = urllib.parse.urlsplit(mcp_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    status, headers, _ = _http(
        "POST", mcp_url,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "firefly-bridge-oauth", "version": "1"}}}).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
    )
    wa = parse_www_authenticate(headers.get("www-authenticate"))
    prm_url = wa.get("resource_metadata") or origin + "/.well-known/oauth-protected-resource"
    st, prm = _json("GET", prm_url)
    if st != 200 or not isinstance(prm, dict):
        raise MailboxError(f"protected resource metadata not found ({st})", status=st)
    issuer = (prm.get("authorization_servers") or [origin])[0].rstrip("/")
    st, asm = _json("GET", issuer + "/.well-known/oauth-authorization-server")
    if st != 200 or not isinstance(asm, dict):
        raise MailboxError(f"authorization server metadata not found ({st})", status=st)
    if "S256" not in (asm.get("code_challenge_methods_supported") or []):
        raise MailboxError("authorization server does not advertise PKCE S256")
    return {"unauthenticated_status": status, "www_authenticate": wa, "resource": prm.get("resource"),
            "protected_resource": prm, "authorization_server": asm}


def register(asm: dict, redirect_uris: list[str], *, client_name: str = "firefly-bridge CLI") -> dict:
    st, reg = _json("POST", asm["registration_endpoint"], {
        "client_name": client_name, "redirect_uris": redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
        "token_endpoint_auth_method": "none"})
    if st != 201 or not isinstance(reg, dict) or "client_id" not in reg:
        raise MailboxError(f"registration failed: {reg}", status=st)
    return reg


def authorize_url(asm: dict, *, client_id: str, redirect_uri: str, challenge: str, state: str,
                  scope: str = "ler escrever", resource: str | None = None) -> str:
    q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
         "code_challenge": challenge, "code_challenge_method": "S256", "state": state, "scope": scope}
    if resource:
        q["resource"] = resource
    return asm["authorization_endpoint"] + "?" + urllib.parse.urlencode(q)


def _tokens(st: int, res: Any) -> dict:
    if st != 200 or not isinstance(res, dict) or "access_token" not in res:
        err = res.get("error") if isinstance(res, dict) else None
        raise MailboxError(f"token endpoint error: {err or st}", status=st)
    res["expires_at"] = int(time.time()) + int(res.get("expires_in") or 0)
    return res


def exchange_code(asm: dict, *, client_id: str, code: str, verifier: str, redirect_uri: str,
                  resource: str | None = None) -> dict:
    form = {"grant_type": "authorization_code", "code": code, "client_id": client_id,
            "code_verifier": verifier, "redirect_uri": redirect_uri}
    if resource:
        form["resource"] = resource
    return _tokens(*_json("POST", asm["token_endpoint"], form=form))


def refresh(asm: dict, *, client_id: str, refresh_token: str) -> dict:
    return _tokens(*_json("POST", asm["token_endpoint"], form={
        "grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": client_id}))


def revoke(asm: dict, token: str) -> int:
    st, _ = _json("POST", asm["revocation_endpoint"], form={"token": token})
    return st


def save_tokens(path: str | Path, tokens: dict, **extra: Any) -> dict:
    target = Path(path).expanduser()
    data = {**tokens, **extra}
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, json.dumps(data, indent=1).encode())
    finally:
        os.close(fd)
    return {"ok": True, "token_file": str(target), "token_printed": False,
            "scope": tokens.get("scope"), "expires_at": tokens.get("expires_at")}


def load_tokens(path: str | Path) -> dict:
    p = Path(path).expanduser()
    if os.stat(p).st_mode & 0o077:
        raise MailboxError(f"{p} must be mode 0600")
    return json.loads(p.read_text())


def catch_redirect(redirect_uri: str, *, timeout: float = 300.0) -> dict:
    """One-shot loopback listener for the authorization redirect (RFC 8252 section 7.3)."""
    u = urllib.parse.urlsplit(redirect_uri)
    if u.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise MailboxError("--listen needs a loopback redirect_uri")
    got: dict = {}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_GET(self):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            got.update({k: v[0] for k, v in q.items()})
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"firefly-bridge: authorization received. You can close this tab.\n")

    srv = HTTPServer((u.hostname, u.port or 80), H)
    srv.timeout = timeout
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    t.join(timeout + 1)
    srv.server_close()
    if not got:
        raise MailboxError("no authorization redirect received")
    return got
