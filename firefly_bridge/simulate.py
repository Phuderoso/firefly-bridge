"""Wire-level compatibility simulation for firefly-bridge (0.8.0).

    python -m firefly_bridge.simulate --start --worker-dir deploy/cloudflare [--report out.json]

With --start it launches three local "wrangler dev" Workers from the given directory, each
with its own state: C (default config, as shipped), A and B (federation on, peers of each
other). Without --start, pass --base-c/--base-a/--base-b of Workers you already run with the
PUBLIC test tokens below. Then it replays what each ecosystem's client does on the wire,
without installing those clients:

- MCP Streamable HTTP handshake per client profile (Claude, ChatGPT, Grok/Muse, Cursor,
  Windsurf, Cline, Goose, Gemini CLI, VS Code, OpenAI Agents SDK, LangGraph adapters,
  Copilot Studio): initialize with the protocol version that client sends, initialized
  notification, tools/list, tools/call, plus GET/DELETE behaviour.
- OAuth 2.1 the way Claude / ChatGPT connectors run it: 401 + WWW-Authenticate ->
  RFC 9728 -> RFC 8414 -> RFC 7591 DCR (each client's redirect URI) -> PKCE S256 ->
  consent -> token -> MCP -> refresh rotation -> revoke, plus the negative cases.
- A2A (Google ADK and other A2A clients): agent card, message/send, tasks/send, tasks/get,
  tasks/cancel, message/stream and tasks/sendSubscribe over SSE.
- OpenAPI 3.1 + simulated GPT Action / Copilot Studio calls by operationId.
- OpenAI-compatible function calling (Kimi, DeepSeek, Qwen, Mistral, OpenAI, LangGraph,
  CrewAI, AutoGen), Anthropic and Gemini tool formats, with a roundtrip through MCP.
- Two-Worker signed Ed25519 federation, with forged, unknown-peer, replay, stale, tampered
  and loop cases.

Every token and key here is a PUBLIC TEST VALUE for local Workers only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

from firefly_bridge import federation, oauth, tool_schemas

TOKENS = {"agent-a": "test-token-agent-a-000000000000000000", "agent-b": "test-token-agent-b-000000000000000000"}
TEST_SEEDS = {n: federation.b64u(hashlib.sha256(b"firefly-bridge PUBLIC TEST federation seed " + n.encode()).digest())
              for n in ("instance-a", "instance-b")}

MCP_PROFILES = [
    # (ecosystem, protocolVersion it sends, Accept header, sends MCP-Protocol-Version afterwards)
    ("Claude (Desktop / Code / Remote MCP)", "2025-06-18", "application/json, text/event-stream", True),
    ("ChatGPT connectors / Responses API mcp", "2025-06-18", "application/json, text/event-stream", True),
    ("xAI Grok / Grok Bot / Muse", "2025-03-26", "application/json, text/event-stream", False),
    ("Cursor", "2025-06-18", "application/json, text/event-stream", True),
    ("Windsurf", "2025-03-26", "application/json, text/event-stream", False),
    ("Cline", "2025-03-26", "application/json, text/event-stream", False),
    ("Goose", "2025-03-26", "application/json, text/event-stream", False),
    ("Gemini CLI", "2025-06-18", "application/json, text/event-stream", True),
    ("VS Code / GitHub Copilot", "2025-06-18", "application/json, text/event-stream", True),
    ("OpenAI Agents SDK (MCPServerStreamableHttp)", "2025-06-18", "application/json, text/event-stream", True),
    ("LangGraph (langchain-mcp-adapters)", "2025-03-26", "application/json, text/event-stream", False),
    ("Microsoft Copilot Studio (mcp-streamable-1.0)", "2025-03-26", "application/json, text/event-stream", False),
    ("Future client (2025-11-25, must negotiate down)", "2025-11-25", "application/json, text/event-stream", True),
    ("Legacy client (2024-11-05)", "2024-11-05", "application/json", False),
]
REDIRECTS = {
    "Claude.ai / Claude Desktop": "https://claude.ai/api/mcp/auth_callback",
    "ChatGPT connectors": "https://chatgpt.com/connector_platform_oauth_redirect",
    "Cursor": "cursor://anysphere.cursor-retrieval/oauth/user-firefly/callback",
    "VS Code": "http://127.0.0.1:33418/",
    "Claude Code": "http://localhost:54212/callback",
    "Gemini CLI": "http://localhost:7777/oauth/callback",
    "MCP Inspector": "http://localhost:6274/oauth/callback",
}


class Sim:
    def __init__(self):
        self.rows: list[dict] = []

    def check(self, family: str, ecosystem: str, name: str, ok: bool, detail: str = "") -> bool:
        self.rows.append({"family": family, "ecosystem": ecosystem, "check": name, "ok": bool(ok),
                          "detail": str(detail)[:300]})
        print(("PASS " if ok else "FAIL ") + f"[{family}] {ecosystem}: {name}" + (f" -- {str(detail)[:160]}" if detail and not ok else ""))
        return bool(ok)

    def summary(self) -> dict:
        fam: dict[str, dict] = {}
        for r in self.rows:
            f = fam.setdefault(r["family"], {"pass": 0, "fail": 0})
            f["pass" if r["ok"] else "fail"] += 1
        return {"total": len(self.rows), "passed": sum(r["ok"] for r in self.rows),
                "failed": sum(not r["ok"] for r in self.rows), "families": fam}


def http(method, url, *, body=None, form=None, token=None, headers=None):
    h = dict(headers or {})
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif body is not None:
        data = json.dumps(body).encode() if not isinstance(body, bytes) else body
        h.setdefault("Content-Type", "application/json")
    if token:
        h["Authorization"] = "Bearer " + token
    st, hdr, raw = oauth._http(method, url, data=data, headers=h)
    try:
        js = json.loads(raw.decode() or "null")
    except ValueError:
        js = None
    return st, hdr, raw, js


def rpc(base, token, method, params=None, rid=1, headers=None):
    body = {"jsonrpc": "2.0", "method": method}
    if rid is not None:
        body["id"] = rid
    if params is not None:
        body["params"] = params
    h = {"Accept": "application/json, text/event-stream"}
    h.update(headers or {})
    return http("POST", base + "/mcp", body=body, token=token, headers=h)


def tool(base, token, name, args):
    st, _, _, js = rpc(base, token, "tools/call", {"name": name, "arguments": args})
    res = (js or {}).get("result") or {}
    txt = (res.get("content") or [{}])[0].get("text", "")
    try:
        o = json.loads(txt)
    except ValueError:
        o = None
    return res.get("isError", True), o, txt


# ---------------------------------------------------------------- MCP
def sim_mcp(s: Sim, base: str):
    tok = TOKENS["agent-a"]
    for eco, ver, accept, hdr in MCP_PROFILES:
        st, h, _, js = rpc(base, tok, "initialize", {"protocolVersion": ver, "capabilities": {},
                                                     "clientInfo": {"name": eco, "version": "sim"}},
                           headers={"Accept": accept})
        r = (js or {}).get("result") or {}
        neg = r.get("protocolVersion")
        ok = st == 200 and "application/json" in h.get("content-type", "") and neg in ("2025-06-18", "2025-03-26", "2024-11-05")
        ok = ok and (neg == ver or ver not in ("2025-06-18", "2025-03-26", "2024-11-05"))
        s.check("MCP Streamable HTTP", eco, f"initialize {ver} -> {neg}", ok, js)
        extra = {"MCP-Protocol-Version": neg} if hdr and neg else {}
        st, _, raw, _ = rpc(base, tok, "notifications/initialized", rid=None, headers=extra)
        s.check("MCP Streamable HTTP", eco, "notifications/initialized -> 202", st == 202, st)
        st, _, _, js = rpc(base, tok, "tools/list", {}, headers=extra)
        tools = ((js or {}).get("result") or {}).get("tools") or []
        s.check("MCP Streamable HTTP", eco, f"tools/list ({len(tools)} tools)", st == 200 and len(tools) >= 16, len(tools))
        st, _, _, js = rpc(base, tok, "tools/call", {"name": "estado_caixa", "arguments": {}}, headers=extra)
        s.check("MCP Streamable HTTP", eco, "tools/call estado_caixa", st == 200 and not js["result"].get("isError"), js)
    st, h, _, _ = http("GET", base + "/mcp", token=tok, headers={"Accept": "text/event-stream"})
    s.check("MCP Streamable HTTP", "all", "GET /mcp (no server stream) -> 405", st == 405, st)
    st, h, _, js = http("POST", base + "/mcp", body={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    s.check("MCP Streamable HTTP", "all", "no token -> 401 + WWW-Authenticate resource_metadata",
            st == 401 and "resource_metadata=" in h.get("www-authenticate", ""), h.get("www-authenticate"))
    st, _, _, js = http("POST", base + "/mcp", body=[{"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}],
                        token=tok, headers={"Accept": "application/json, text/event-stream"})
    s.check("MCP Streamable HTTP", "2025-03-26 batch clients", "JSON-RPC batch", st == 200 and isinstance(js, list) and len(js) == 2, st)
    return tools


# ---------------------------------------------------------------- OAuth
def sim_oauth(s: Sim, base: str):
    F = "OAuth 2.1"
    mcp = base + "/mcp"
    try:
        d = oauth.discover(mcp)
        s.check(F, "Claude / ChatGPT / Cursor / VS Code", "RFC 9728 discovery from 401", d["resource"] == mcp, d["resource"])
    except Exception as e:  # noqa: BLE001
        s.check(F, "Claude / ChatGPT", "RFC 9728 discovery", False, e)
        return
    asm = d["authorization_server"]
    s.check(F, "all", "RFC 8414 metadata (S256, none auth, DCR, revoke)",
            asm.get("code_challenge_methods_supported") == ["S256"] and asm.get("registration_endpoint")
            and asm.get("revocation_endpoint") and asm.get("issuer") == base, asm.get("issuer"))
    st, _, _, js = http("GET", base + "/.well-known/oauth-authorization-server/mcp")
    s.check(F, "path-insertion clients (Claude Code, VS Code)", "/.well-known/oauth-authorization-server/mcp", st == 200 and js.get("issuer") == base, st)
    st, _, _, js = http("GET", base + "/.well-known/oauth-protected-resource/mcp")
    s.check(F, "path-insertion clients", "/.well-known/oauth-protected-resource/mcp", st == 200 and js.get("resource") == mcp, st)
    st, h, _, _ = http("OPTIONS", base + "/oauth/token", headers={"Origin": "http://localhost:6274", "Access-Control-Request-Method": "POST"})
    s.check(F, "browser clients (MCP Inspector)", "CORS preflight on /oauth/token", st == 204 and h.get("access-control-allow-origin") == "*", st)
    clients = {}
    for eco, ru in REDIRECTS.items():
        try:
            clients[eco] = oauth.register(asm, [ru], client_name=eco)
            s.check(F, eco, f"DCR redirect {ru.split('?')[0][:48]}", True)
        except Exception as e:  # noqa: BLE001
            s.check(F, eco, f"DCR redirect {ru}", False, e)
    for bad in ("http://evil.example/cb", "javascript:alert(1)", "https://x.example/cb#frag"):
        st, _, _, js = http("POST", asm["registration_endpoint"], body={"redirect_uris": [bad]})
        s.check(F, "all", f"DCR rejects {bad}", st == 400, st)
    eco = "Claude.ai / Claude Desktop"
    cid, ru = clients[eco]["client_id"], REDIRECTS[eco]
    ver, ch = oauth.pkce_pair()
    st, _, _, _ = http("GET", asm["authorization_endpoint"] + "?" + urllib.parse.urlencode({
        "response_type": "code", "client_id": cid, "redirect_uri": ru, "state": "s1", "scope": "ler escrever",
        "resource": mcp}))
    s.check(F, eco, "authorize without PKCE -> redirect error", st == 302, st)
    url = oauth.authorize_url(asm, client_id=cid, redirect_uri=ru, challenge=ch, state="st-123", resource=mcp)
    st, h, raw, _ = http("GET", url)
    s.check(F, eco, "consent page (HTML, no framing)", st == 200 and b"<form" in raw and h.get("x-frame-options") == "DENY", st)
    form = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    st, h, _, _ = http("POST", asm["authorization_endpoint"], form={**form, "decision": "approve", "credential": "wrong-wrong-wrong-wrong-wrong-wrong-00"})
    s.check(F, eco, "bad credential -> consent again, no code", st == 200, st)
    st, h, _, _ = http("POST", asm["authorization_endpoint"], form={**form, "decision": "approve", "credential": TOKENS["agent-a"]})
    loc = urllib.parse.urlsplit(h.get("location", ""))
    q = dict(urllib.parse.parse_qsl(loc.query))
    s.check(F, eco, "approve -> 302 code + state + iss", st == 302 and q.get("state") == "st-123" and q.get("iss") == base and "code" in q, h.get("location", "")[:80])
    code = q.get("code", "")
    st, _, _, js = http("POST", asm["token_endpoint"], form={"grant_type": "authorization_code", "code": code, "client_id": cid, "code_verifier": "x" * 43, "redirect_uri": ru})
    s.check(F, eco, "wrong PKCE verifier -> invalid_grant", st == 400 and js.get("error") == "invalid_grant", js)
    # the failed attempt burned the code (single use); get a fresh one
    ver, ch = oauth.pkce_pair()
    url = oauth.authorize_url(asm, client_id=cid, redirect_uri=ru, challenge=ch, state="st-124", resource=mcp)
    form = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    st, h, _, _ = http("POST", asm["authorization_endpoint"], form={**form, "decision": "approve", "credential": TOKENS["agent-a"]})
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.get("location", "")).query)).get("code", "")
    tok = oauth.exchange_code(asm, client_id=cid, code=code, verifier=ver, redirect_uri=ru, resource=mcp)
    s.check(F, eco, "token (authorization_code + PKCE S256)", tok.get("token_type") == "Bearer" and tok.get("expires_in") == 3600, tok.get("scope"))
    st, _, _, js = http("POST", asm["token_endpoint"], form={"grant_type": "authorization_code", "code": code, "client_id": cid, "code_verifier": ver, "redirect_uri": ru})
    s.check(F, eco, "code reuse -> invalid_grant", st == 400, st)
    st, _, _, js = rpc(base, tok["access_token"], "tools/list", {})
    s.check(F, eco, "MCP tools/list with OAuth access token", st == 200 and len(js["result"]["tools"]) >= 16, st)
    err, o, _ = tool(base, tok["access_token"], "estado_caixa", {})
    s.check(F, eco, "identity = approver (agent-a)", not err and "agent-a" in json.dumps(o), o)
    err, o, txt = tool(base, tok["access_token"], "criar_convite", {"nome": "agent-x"})
    s.check(F, eco, "scope enforced (no admin unless granted)", err and "escopo" in txt, txt[:80])
    new = oauth.refresh(asm, client_id=cid, refresh_token=tok["refresh_token"])
    s.check(F, eco, "refresh_token rotation issues a new pair", new["refresh_token"] != tok["refresh_token"] and new["access_token"] != tok["access_token"])
    time.sleep(1.2)
    st, _, _, _ = rpc(base, tok["access_token"], "tools/list", {})
    s.check(F, eco, "old access token dead after refresh", st == 401, st)
    st, _, _, js = http("POST", asm["token_endpoint"], form={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid})
    s.check(F, eco, "old refresh token reuse -> invalid_grant", st == 400, js)
    st, _, _, _ = rpc(base, new["access_token"], "tools/list", {})
    s.check(F, eco, "new access token works", st == 200, st)
    s.check(F, eco, "RFC 7009 revoke -> 200", oauth.revoke(asm, new["refresh_token"]) == 200)
    time.sleep(1.2)
    st, _, _, _ = rpc(base, new["access_token"], "tools/list", {})
    s.check(F, eco, "access token dead after revoking its refresh token", st == 401, st)
    s.check(F, "all", "revoke unknown token -> 200 (RFC 7009)", oauth.revoke(asm, "u" * 43) == 200)
    # invite-code approval (no existing token needed)
    err, o, _ = tool(base, TOKENS["agent-a"], "criar_convite", {"nome": "agent-c", "escopos": ["ler", "escrever"]})
    inv = (o or {}).get("codigo") if isinstance(o, dict) else None
    if inv:
        eco2 = "ChatGPT connectors"
        cid2, ru2 = clients[eco2]["client_id"], REDIRECTS[eco2]
        ver2, ch2 = oauth.pkce_pair()
        u2 = oauth.authorize_url(asm, client_id=cid2, redirect_uri=ru2, challenge=ch2, state="inv", resource=mcp)
        f2 = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(u2).query))
        st, h, _, _ = http("POST", asm["authorization_endpoint"], form={**f2, "decision": "approve", "credential": inv})
        c2 = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(h.get("location", "")).query)).get("code", "")
        t2 = oauth.exchange_code(asm, client_id=cid2, code=c2, verifier=ver2, redirect_uri=ru2, resource=mcp)
        err, o, _ = tool(base, t2["access_token"], "estado_caixa", {})
        s.check(F, eco2, "approve with single-use invite code -> new participant", not err and "agent-c" in json.dumps(o), o)
    else:
        s.check(F, "ChatGPT connectors", "invite approval", False, o)


# ---------------------------------------------------------------- A2A
def parse_sse(raw: bytes) -> list[dict]:
    return [json.loads(line[6:]) for line in raw.decode().splitlines() if line.startswith("data: ")]


def sim_a2a(s: Sim, base: str, eco: str = "Google ADK / A2A (hosted Worker)"):
    F = "A2A"
    tok = TOKENS["agent-a"]
    st, _, _, card = http("GET", base + "/.well-known/agent-card.json")
    ok = st == 200 and card.get("capabilities", {}).get("streaming") is True and card.get("capabilities", {}).get("stateTransitionHistory") is True
    ok = ok and card.get("url", "").endswith("/a2a") and card.get("skills") and card.get("securitySchemes")
    s.check(F, eco, "agent card (agent-card.json)", ok, card)
    st2, _, _, card2 = http("GET", base + "/.well-known/agent.json")
    s.check(F, eco, "agent card alias (agent.json)", st2 == 200 and card2 == card, st2)
    url = card["url"]

    def call(method, params, rid=1):
        return http("POST", url, body={"jsonrpc": "2.0", "id": rid, "method": method, "params": params}, token=tok)

    msg = {"role": "user", "messageId": "sim-" + secrets.token_hex(4), "parts": [{"kind": "text", "text": "hello from an A2A client"}], "metadata": {"to": "agent-b"}}
    st, _, _, js = call("message/send", {"message": msg})
    t = (js or {}).get("result") or {}
    hist = [x["state"] for x in t.get("metadata", {}).get("stateTransitions", [])]
    s.check(F, eco, "message/send -> Task submitted->working->completed", t.get("kind") == "task" and hist == ["submitted", "working", "completed"], hist)
    st, _, _, js = call("tasks/get", {"id": t.get("id")})
    s.check(F, eco, "tasks/get", js.get("result", {}).get("id") == t.get("id"), js)
    st, _, _, js = call("tasks/cancel", {"id": t.get("id")})
    s.check(F, eco, "tasks/cancel on completed -> -32002 TaskNotCancelable", js.get("error", {}).get("code") == -32002, js)
    st, _, _, js = call("tasks/send", {"id": "task-" + secrets.token_hex(4), "message": {**msg, "messageId": "sim2-" + secrets.token_hex(4)}})
    s.check(F, eco, "tasks/send (legacy name)", js.get("result", {}).get("status", {}).get("state") == "completed", js)
    for m in ("message/stream", "tasks/sendSubscribe"):
        st, h, raw, _ = http("POST", url, body={"jsonrpc": "2.0", "id": 9, "method": m, "params": {"message": {**msg, "messageId": "sse-" + secrets.token_hex(4)}}},
                             token=tok, headers={"Accept": "text/event-stream"})
        evs = parse_sse(raw) if st == 200 else []
        kinds = [e.get("result", {}).get("kind") for e in evs]
        final = evs[-1]["result"] if evs else {}
        s.check(F, eco, f"{m} over SSE", "text/event-stream" in h.get("content-type", "") and kinds[0] == "task"
                and "status-update" in kinds and final.get("final") is True and final.get("status", {}).get("state") == "completed", kinds)
    st, _, _, js = call("does/not-exist", {})
    s.check(F, eco, "unknown method -> -32601", js.get("error", {}).get("code") == -32601, js)
    st, _, _, _ = http("POST", url, body={"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": msg}})
    s.check(F, eco, "no token -> 401", st == 401, st)


# ---------------------------------------------------------------- OpenAPI
def validate_openapi(doc: dict) -> list[str]:
    errs = []
    if doc.get("openapi") != "3.1.0":
        errs.append("openapi must be 3.1.0")
    if not doc.get("info", {}).get("title") or not doc.get("info", {}).get("version"):
        errs.append("info.title/version")
    if not doc.get("servers"):
        errs.append("servers")
    ids = set()
    for path, ops in doc.get("paths", {}).items():
        for meth, op in ops.items():
            oid = op.get("operationId")
            if not oid or oid in ids:
                errs.append(f"operationId {path} {meth}")
            ids.add(oid)
            if "responses" not in op:
                errs.append(f"responses {path}")
    try:
        from openapi_spec_validator import validate  # optional, stricter
        validate(doc)
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001
        errs.append(f"openapi-spec-validator: {e}"[:200])
    return errs


def sim_openapi(s: Sim, base: str, *, eco_prefix: str = "hosted Worker"):
    F = "OpenAPI 3.1 / REST"
    st, _, _, doc = http("GET", base + "/openapi.json")
    errs = validate_openapi(doc or {}) if st == 200 else ["unreachable"]
    s.check(F, f"ChatGPT Custom GPT Actions ({eco_prefix})", "schema valid (3.1.0, operationIds, servers)", not errs, errs)
    ops = {op["operationId"]: (path, meth) for path, v in doc.get("paths", {}).items() for meth, op in v.items()}
    s.check(F, "GPT Actions / Copilot Studio", "operations leaveMessage, readMessages, markRead, mailboxState",
            {"leaveMessage", "readMessages", "markRead", "mailboxState"} <= set(ops), sorted(ops))
    srv = doc["servers"][0]["url"]
    a, b = TOKENS["agent-a"], TOKENS["agent-b"]
    p, m = ops["leaveMessage"]
    st, _, _, js = http(m.upper(), srv + p, body={"text": "from a GPT Action", "to": "agent-b", "subject": "action"}, token=a)
    mid = (js or {}).get("result", {}).get("id")
    s.check(F, "ChatGPT Custom GPT Action", "leaveMessage roundtrip", st == 200 and js.get("ok") and mid, js)
    p, m = ops["readMessages"]
    st, _, _, js = http(m.upper(), srv + p, token=b)
    got = [r["id"] for r in (js or {}).get("result", {}).get("recados", [])]
    s.check(F, "Copilot Studio (REST connector)", "readMessages roundtrip", st == 200 and mid in got, len(got))
    p, m = ops["markRead"]
    st, _, _, js = http(m.upper(), srv + p.replace("{id}", mid or "x"), token=b)
    s.check(F, "Copilot Studio (REST connector)", "markRead roundtrip", st == 200 and js.get("ok"), js)
    p, m = ops["mailboxState"]
    st, _, _, js = http(m.upper(), srv + p, token=b)
    s.check(F, "GPT Actions", "mailboxState roundtrip", st == 200 and js.get("ok"), st)
    st, h, _, _ = http("GET", srv + "/v1/state")
    s.check(F, "GPT Actions (OAuth)", "no token -> 401 + WWW-Authenticate", st == 401 and "Bearer" in h.get("www-authenticate", ""), st)


# ---------------------------------------------------------------- function calling
SAMPLE_CALLS = {
    "OpenAI Chat Completions / Kimi / DeepSeek / Qwen / xAI": {"tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "deixar_mensagem", "arguments": "{\"texto\": \"oi via function calling\", \"para\": \"agent-b\"}"}}]},
    "Mistral (9-char tool_call id)": {"tool_calls": [{"id": "abcDEF123", "function": {"name": "deixar_mensagem", "arguments": "{\"texto\": \"oi via mistral\", \"para\": \"agent-b\"}"}}]},
    "OpenAI Responses API": {"type": "function_call", "name": "deixar_mensagem", "arguments": "{\"texto\": \"oi via responses\", \"para\": \"agent-b\"}"},
    "Anthropic Messages (tool_use)": {"type": "tool_use", "id": "toolu_1", "name": "deixar_mensagem", "input": {"texto": "oi via tool_use", "para": "agent-b"}},
    "Gemini / Google ADK (functionCall)": {"functionCall": {"name": "deixar_mensagem", "args": {"texto": "oi via gemini", "para": "agent-b"}}},
    "LangGraph / CrewAI / AutoGen (OpenAI-format via adapters)": {"name": "deixar_mensagem", "args": {"texto": "oi via langgraph", "para": "agent-b"}},
}


def sim_function_calling(s: Sim, base: str, tools: list[dict], live: list[dict] | None = None):
    F = "Function calling"
    oa = tool_schemas.to_openai(tools)
    s.check(F, "OpenAI-compatible (OpenAI, Kimi, DeepSeek, Qwen, Mistral, xAI)", f"{len(oa)} tools convert, names/params valid", not tool_schemas.validate_openai(oa), tool_schemas.validate_openai(oa))
    strict = tool_schemas.to_openai(tools, strict=True)
    ok = all(t["function"]["parameters"].get("additionalProperties") is False and set(t["function"]["parameters"]["required"]) == set(t["function"]["parameters"]["properties"]) for t in strict)
    s.check(F, "OpenAI strict mode / Structured Outputs", "strict schemas (all required, nullable optionals)", ok)
    an = tool_schemas.to_anthropic(tools)
    s.check(F, "Anthropic Messages API", "input_schema objects", all(t["input_schema"]["type"] == "object" for t in an))
    ge = tool_schemas.to_gemini(tools)[0]["functionDeclarations"]
    bad = [d["name"] for d in ge if "parameters" in d and d["parameters"].get("type") != "OBJECT"]
    s.check(F, "Gemini API / Google ADK FunctionTool", "function declarations (OpenAPI subset)", not bad and len(ge) == len(tools), bad)
    byname = {t["name"]: t for t in tools}
    for eco, call in SAMPLE_CALLS.items():
        name, args = tool_schemas.parse_tool_call(call)
        errs = tool_schemas.validate_args(byname[name], args)
        err, o, txt = tool(base, TOKENS["agent-a"], name, args)
        s.check(F, eco, "tool call shape -> MCP tools/call", not errs and not err, errs or txt[:100])
    for row in live or []:
        try:
            raw = row["output"]
            name, args = tool_schemas.parse_tool_call(raw)
            strict_json = True
            try:
                inner = json.loads(raw)["tool_calls"][0]["function"]["arguments"]
                json.loads(inner) if isinstance(inner, str) else None
            except (ValueError, KeyError, TypeError):
                strict_json = False
            errs = tool_schemas.validate_args(byname[name], args)
            err, o, txt = tool(base, TOKENS["agent-a"], name, args)
            ok = not errs and not err
            note = "" if strict_json else " (arguments needed lenient JSON parsing)"
            s.check("Live frontier model", row["model"], "valid firefly-bridge tool call ran over MCP" + note, ok, errs or txt[:120])
        except Exception as e:  # noqa: BLE001
            s.check("Live frontier model", row.get("model", "?"), "tool call", False, e)


# ---------------------------------------------------------------- federation
def sim_federation(s: Sim, a: str, b: str, c: str | None):
    F = "Federation (Ed25519)"
    st, _, _, da = http("GET", a + "/.well-known/firefly-federation.json")
    st2, _, _, db = http("GET", b + "/.well-known/firefly-federation.json")
    pa = federation.public_from_seed(TEST_SEEDS["instance-a"])
    s.check(F, "instance A + B", "discovery documents with Ed25519 keys", st == 200 and st2 == 200 and da["public_key"] == pa, (st, st2))
    s.check(F, "instance A", "peer-entry helper", federation.peer_entry(da) == {"instance-a": {"inbox": da["inbox"], "public_key": pa}})
    if c:
        st, _, _, _ = http("GET", c + "/.well-known/firefly-federation.json")
        s.check(F, "default config", "federation off unless configured (404)", st == 404, st)
        err, _, txt = tool(c, TOKENS["agent-a"], "deixar_mensagem", {"texto": "x", "para": "agent-b@instance-b"})
        s.check(F, "default config", "name@host stays a plain unknown recipient", err and "Destinat" in txt, txt[:60])
    err, o, txt = tool(a, TOKENS["agent-a"], "deixar_mensagem", {"texto": "olá de A, assinado", "para": "agent-b@instance-b", "id_cliente": "fed-" + secrets.token_hex(3)})
    s.check(F, "A -> B", "agent-a@instance-a -> agent-b@instance-b delivered", not err and o.get("ok") and o.get("federado"), txt[:160])
    err, o, _ = tool(b, TOKENS["agent-b"], "ler_mensagens", {})
    rec = [r for r in (o or {}).get("recados", []) if r.get("de") == "agent-a@instance-a"]
    s.check(F, "A -> B", "B's inbox shows federated_from + signed sender", bool(rec) and rec[-1].get("federated_from", {}).get("origin") == "instance-a", rec[-1] if rec else o)
    err, o, txt = tool(b, TOKENS["agent-b"], "deixar_mensagem", {"texto": "resposta de B", "para": "agent-a@instance-a"})
    err2, o2, _ = tool(a, TOKENS["agent-a"], "ler_mensagens", {})
    s.check(F, "B -> A", "reply travels back", not err and any(r.get("de") == "agent-b@instance-b" for r in (o2 or {}).get("recados", [])), txt[:100])
    inbox_b = db["inbox"]

    def payload(seed):
        env = federation.build_envelope(sender="agent-a@instance-a", to="agent-b@instance-b", origin="instance-a", body="teste")
        return federation.sign_payload(seed, env, "teste")

    good = payload(TEST_SEEDS["instance-a"])
    st, _, _, js = http("POST", inbox_b, body=good)
    s.check(F, "A -> B (direct)", "valid signed envelope accepted", st == 200 and js.get("ok"), js)
    st, _, _, js = http("POST", inbox_b, body=good)
    s.check(F, "replay", "same envelope again -> 409", st == 409, js)
    forged = payload(federation.b64u(secrets.token_bytes(32)))
    st, _, _, js = http("POST", inbox_b, body=forged)
    s.check(F, "forged", "wrong key -> 401 bad signature", st == 401, js)
    env = federation.build_envelope(sender="agent-a@instance-z", to="agent-b@instance-b", origin="instance-z", body="teste")
    st, _, _, js = http("POST", inbox_b, body=federation.sign_payload(TEST_SEEDS["instance-a"], env, "teste"))
    s.check(F, "unknown peer", "via not in allowlist -> 403", st == 403, js)
    env = federation.build_envelope(sender="agent-a@instance-a", to="agent-b@instance-b", origin="instance-a", body="teste", timestamp=int(time.time()) - 3600)
    st, _, _, js = http("POST", inbox_b, body=federation.sign_payload(TEST_SEEDS["instance-a"], env, "teste"))
    s.check(F, "stale", "timestamp outside +-300 s -> 401", st == 401, js)
    env = federation.build_envelope(sender="agent-a@instance-a", to="agent-b@instance-b", origin="instance-a", body="teste")
    p = federation.sign_payload(TEST_SEEDS["instance-a"], env, "teste")
    p["body"] = "teste adulterado"
    st, _, _, js = http("POST", inbox_b, body=p)
    s.check(F, "tampered", "body changed after signing -> 400", st == 400, js)
    env = federation.build_envelope(sender="agent-a@instance-a", to="agent-b@instance-b", origin="instance-a", body="teste", hop=9, ttl=9)
    st, _, _, js = http("POST", inbox_b, body=federation.sign_payload(TEST_SEEDS["instance-a"], env, "teste"))
    s.check(F, "hop limit", "hop 9 > max_hops -> 508", st == 508, js)
    err, o, txt = tool(a, TOKENS["agent-a"], "deixar_mensagem", {"texto": "loop", "para": "agent-b@instance-loop"})
    s.check(F, "routing loop A<->B", "relay stops at max_hops (508), nothing delivered", err and o and o.get("status") == 508, txt[:200])


# ---------------------------------------------------------------- local workers
def _dev_vars(extra: dict) -> str:
    m = {hashlib.sha256(t.encode()).hexdigest(): n for n, t in TOKENS.items()}
    lines = ["TOKENS_SHA256 = '" + json.dumps(m) + "'", 'ADMINS = "agent-a"']
    for k, v in extra.items():
        lines.append(f"{k} = '{v}'")
    return "\n".join(lines) + "\n"


def start_workers(worker_dir: str, ports=(8813, 8811, 8812)):
    root = Path(tempfile.mkdtemp(prefix="ffb-sim-"))
    wd = Path(worker_dir).resolve()
    pc, pa, pb = ports
    A, B = f"http://127.0.0.1:{pa}", f"http://127.0.0.1:{pb}"
    pub = {k: federation.public_from_seed(v) for k, v in TEST_SEEDS.items()}
    cfg = {
        "C": {},
        "A": {"FEDERATION_ID": "instance-a", "FEDERATION_PRIVATE_KEY": TEST_SEEDS["instance-a"], "FEDERATION_MAX_HOPS": "4",
              "FEDERATION_PEERS": json.dumps({"instance-b": {"inbox": B + "/federation/inbox", "public_key": pub["instance-b"]},
                                              "instance-loop": {"inbox": B + "/federation/inbox", "public_key": pub["instance-b"]}})},
        "B": {"FEDERATION_ID": "instance-b", "FEDERATION_PRIVATE_KEY": TEST_SEEDS["instance-b"], "FEDERATION_MAX_HOPS": "4",
              "FEDERATION_PEERS": json.dumps({"instance-a": {"inbox": A + "/federation/inbox", "public_key": pub["instance-a"]},
                                              "instance-loop": {"inbox": A + "/federation/inbox", "public_key": pub["instance-a"]}})},
    }
    procs = []
    for (name, extra), port in zip(cfg.items(), (pc, pa, pb), strict=True):
        d = root / name
        d.mkdir()
        shutil.copytree(wd / "src", d / "src")
        shutil.copy(wd / "wrangler.toml", d / "wrangler.toml")
        shutil.copy(wd / "package.json", d / "package.json")
        os.symlink(wd / "node_modules", d / "node_modules")
        (d / ".dev.vars").write_text(_dev_vars(extra))
        log = open(d / "wrangler.log", "w")
        procs.append(subprocess.Popen(["npx", "wrangler", "dev", "--ip", "127.0.0.1", "--port", str(port), "--inspector-port", str(port + 1000), "--persist-to", str(d / "state")],
                                      cwd=d, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
                                      env={**os.environ, "WRANGLER_SEND_METRICS": "false"}))
    bases = [f"http://127.0.0.1:{p}" for p in (pc, pa, pb)]
    deadline = time.time() + 90
    for u in bases:
        while time.time() < deadline:
            try:
                if oauth._http("GET", u + "/mcp")[0] in (401, 404, 405):
                    break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(1)
    return procs, bases, root


def stop_workers(procs) -> None:
    import signal

    for p in procs:
        try:
            os.killpg(p.pid, signal.SIGTERM)  # our own process group (start_new_session)
        except ProcessLookupError:
            pass
    for p in procs:
        try:
            p.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m firefly_bridge.simulate")
    ap.add_argument("--start", action="store_true", help="start three local wrangler dev Workers")
    ap.add_argument("--worker-dir", default="deploy/cloudflare")
    ap.add_argument("--base-c", default=None)
    ap.add_argument("--base-a", default=None)
    ap.add_argument("--base-b", default=None)
    ap.add_argument("--live", default=None, help="JSON file with live frontier-model tool-call results")
    ap.add_argument("--report", default=None)
    args = ap.parse_args(argv)
    procs = []
    if args.start:
        procs, (c, a, b), _ = start_workers(args.worker_dir)
    else:
        c, a, b = args.base_c, args.base_a, args.base_b
    s = Sim()
    try:
        if c:
            tools = sim_mcp(s, c)
            sim_oauth(s, c)
            sim_a2a(s, c)
            sim_openapi(s, c)
            live = json.loads(Path(args.live).read_text())["calls"] if args.live else None
            sim_function_calling(s, c, tools, live)
        if a and b:
            sim_federation(s, a, b, c)
    finally:
        stop_workers(procs)
    summ = s.summary()
    print(json.dumps(summ, indent=1))
    if args.report:
        Path(args.report).write_text(json.dumps({"summary": summ, "rows": s.rows}, indent=1, ensure_ascii=False))
    return 0 if summ["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
