"""0.8.0: offline checks for the ecosystem layer (A2A lifecycle, SSE, OpenAPI, tool formats,
federation envelopes, OAuth client helpers). The Worker-level wire simulation runs with
"python -m firefly_bridge.simulate --start" (needs Node + wrangler); set FFB_SIM_WORKERS=1 to
run it from pytest too."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
import urllib.error
import urllib.request

import pytest

from firefly_bridge import federation, oauth, tool_schemas
from firefly_bridge.serve import Adapter, openapi_doc, serve_in_thread
from firefly_bridge.simulate import SAMPLE_CALLS, parse_sse, validate_openapi

TOKEN = "local-token-0123456789abcdef"
TOOLS = [
    {"name": "deixar_mensagem", "description": "Leave a message",
     "inputSchema": {"type": "object", "properties": {
         "texto": {"type": "string", "maxLength": 2000}, "para": {"type": "string"},
         "ttl_dias": {"type": "integer", "enum": [1, 7, 30]}}, "required": ["texto"]}},
    {"name": "ler_mensagens", "description": "Read",
     "inputSchema": {"type": "object", "properties": {"incluir_lidas": {"type": "boolean", "default": False}}}},
    {"name": "estado_caixa", "description": "State", "inputSchema": {"type": "object", "properties": {}}},
]


class FakeMailbox:
    def __init__(self, fail=False):
        self.sent = []
        self.fail = fail

    def send(self, text, to=None, **kw):
        self.sent.append((text, to, kw))
        return {"is_error": self.fail, "json": {"id": f"m{len(self.sent)}"}}

    def state(self):
        return {"is_error": False, "json": {"nao_lidas": 0}}

    def inbox(self, include_read=False):
        return {"is_error": False, "json": {"recados": [], "include_read": include_read}}

    def mark_read(self, mid):
        return {"is_error": False, "json": {"ok": True, "id": mid}}


def _req(url, *, method="GET", body=None, token=None, raw=False):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            b = r.read()
            return r.status, (b if raw else json.loads(b)), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null"), dict(e.headers)


@pytest.fixture
def served():
    mb = FakeMailbox()
    ad = Adapter(auth_token=TOKEN, mailbox=mb, a2a_to="agent-b")
    httpd, _ = serve_in_thread(ad)
    yield ad, mb, ad.base_url
    httpd.shutdown()
    httpd.server_close()


def _rpc(base, method, params, rid=1):
    return _req(base + "/a2a", method="POST", token=TOKEN, body={"jsonrpc": "2.0", "id": rid, "method": method, "params": params})


def _msg(text="olá", **meta):
    return {"role": "user", "messageId": "m-" + str(time.time_ns()), "parts": [{"kind": "text", "text": text}], "metadata": meta}


def test_agent_card_capabilities(served):
    _, _, base = served
    st, card, _ = _req(base + "/.well-known/agent.json")
    assert st == 200 and card["capabilities"] == {"streaming": True, "pushNotifications": False, "stateTransitionHistory": True}
    assert card["openapi"] == base + "/openapi.json" and card["preferredTransport"] == "JSONRPC"


def test_a2a_lifecycle_send_get_cancel(served):
    _, mb, base = served
    st, res, _ = _rpc(base, "message/send", {"message": _msg("oi", to="agent-c")})
    t = res["result"]
    assert t["kind"] == "task" and t["status"]["state"] == "completed"
    assert [x["state"] for x in t["metadata"]["stateTransitions"]] == ["submitted", "working", "completed"]
    assert mb.sent[-1][1] == "agent-c"
    st, res, _ = _rpc(base, "tasks/get", {"id": t["id"], "historyLength": 0})
    assert res["result"]["id"] == t["id"] and res["result"]["history"] == [] and "_run" not in res["result"]
    st, res, _ = _rpc(base, "tasks/cancel", {"id": t["id"]})
    assert res["error"]["code"] == -32002


def test_a2a_nonblocking_cancel_before_run(served):
    _, mb, base = served
    n = len(mb.sent)
    st, res, _ = _rpc(base, "tasks/send", {"id": "task-cancel-1", "message": _msg("não envie"), "configuration": {"blocking": False}})
    assert res["result"]["status"]["state"] == "submitted"
    st, res, _ = _rpc(base, "tasks/cancel", {"id": "task-cancel-1"})
    assert res["result"]["status"]["state"] == "canceled"
    time.sleep(0.8)
    st, res, _ = _rpc(base, "tasks/get", {"id": "task-cancel-1"})
    assert res["result"]["status"]["state"] == "canceled" and len(mb.sent) == n


def test_a2a_nonblocking_completes(served):
    _, _, base = served
    _rpc(base, "message/send", {"id": "task-later-1", "message": _msg("depois"), "configuration": {"blocking": False}})
    time.sleep(0.9)
    st, res, _ = _rpc(base, "tasks/get", {"id": "task-later-1"})
    assert res["result"]["status"]["state"] == "completed"


def test_a2a_failed_send_is_failed_task():
    ad = Adapter(auth_token=TOKEN, mailbox=FakeMailbox(fail=True), a2a_to="agent-b")
    res = ad.a2a({"jsonrpc": "2.0", "id": 1, "method": "message/send", "params": {"message": _msg()}})
    assert res["result"]["status"]["state"] == "failed"


@pytest.mark.parametrize("method", ["message/stream", "tasks/sendSubscribe"])
def test_a2a_sse(served, method):
    _, _, base = served
    st, raw, hdr = _req(base + "/a2a", method="POST", token=TOKEN, raw=True,
                        body={"jsonrpc": "2.0", "id": 7, "method": method, "params": {"message": _msg()}})
    evs = parse_sse(raw)
    assert hdr["Content-Type"] == "text/event-stream"
    kinds = [e["result"]["kind"] for e in evs]
    assert kinds[0] == "task" and kinds[-1] == "status-update" and "artifact-update" in kinds
    assert evs[-1]["result"]["final"] is True and evs[-1]["result"]["status"]["state"] == "completed"


def test_a2a_errors(served):
    _, _, base = served
    assert _rpc(base, "nope", {})[1]["error"]["code"] == -32601
    assert _rpc(base, "message/send", {"message": {"parts": []}})[1]["error"]["code"] == -32602
    assert _rpc(base, "tasks/pushNotificationConfig/set", {})[1]["error"]["code"] == -32003
    assert _req(base + "/a2a", method="POST", body={"jsonrpc": "2.0", "id": 1, "method": "tasks/get"})[0] == 401


def test_rest_aliases_and_openapi(served):
    _, mb, base = served
    st, doc, _ = _req(base + "/openapi.json")
    assert st == 200 and validate_openapi(doc) == []
    assert _req(base + "/v1/messages", method="POST", token=TOKEN, body={"text": "x", "to": "agent-b"})[0] == 200
    st, res, _ = _req(base + "/v1/messages?include_read=true", token=TOKEN)
    assert st == 200 and res["json"]["include_read"] is True
    st, res, _ = _req(base + "/v1/messages/abc123-0000ffff/ack", method="POST", token=TOKEN)
    assert st == 200 and res["json"]["id"] == "abc123-0000ffff"
    assert _req(base + "/v1/state")[0] == 401


def test_openapi_validator_catches_errors():
    doc = openapi_doc("http://127.0.0.1:1")
    doc["openapi"] = "3.0.0"
    assert validate_openapi(doc)


def test_tool_formats():
    oa = tool_schemas.to_openai(TOOLS)
    assert tool_schemas.validate_openai(oa) == []
    st = tool_schemas.to_openai(TOOLS, strict=True)[0]["function"]
    assert st["strict"] and st["parameters"]["additionalProperties"] is False
    assert st["parameters"]["properties"]["para"]["type"] == ["string", "null"]
    assert set(st["parameters"]["required"]) == {"texto", "para", "ttl_dias"}
    g = tool_schemas.to_gemini(TOOLS)[0]["functionDeclarations"]
    assert g[0]["parameters"]["type"] == "OBJECT" and g[0]["parameters"]["properties"]["ttl_dias"]["enum"] == ["1", "7", "30"]
    assert "parameters" not in g[2]
    assert tool_schemas.to_anthropic(TOOLS)[0]["input_schema"]["required"] == ["texto"]
    assert tool_schemas.to_responses(TOOLS)[0]["type"] == "function"
    assert tool_schemas.validate_openai([{"type": "function", "function": {"name": "bad name", "parameters": {"type": "object"}}}])


@pytest.mark.parametrize("eco", list(SAMPLE_CALLS))
def test_parse_tool_calls(eco):
    name, args = tool_schemas.parse_tool_call(SAMPLE_CALLS[eco])
    # SAMPLE_CALLS use the Worker's EN-first canonical name and argument names (PT stays a silent alias).
    send = {"name": "send_message", "inputSchema": {"type": "object", "properties": {"body": {"type": "string"}, "to": {"type": "string"}}, "required": ["body"]}}
    assert name == "send_message" and tool_schemas.validate_args(send, args) == []


def test_parse_tool_call_lenient_and_validation():
    raw = '{"tool_calls":[{"function":{"name":"deixar_mensagem","arguments":"{\\"texto\\": \\"oi\\", \\"ttl_dias\\": 1}}"}}]}'
    assert tool_schemas.parse_tool_call(raw) == ("deixar_mensagem", {"texto": "oi", "ttl_dias": 1})
    assert tool_schemas.validate_args(TOOLS[0], {"ttl_dias": 2, "x": 1}) == ["missing texto", "ttl_dias: not in enum", "unknown argument x"]


SEED_A = federation.b64u(hashlib.sha256(b"test a").digest())
SEED_B = federation.b64u(hashlib.sha256(b"test b").digest())


def test_federation_envelope_roundtrip_and_rejections():
    pub = federation.public_from_seed(SEED_A)
    env = federation.build_envelope(sender="agent-a@a", to="agent-b@b", origin="a", body="olá")
    p = federation.sign_payload(SEED_A, env, "olá")
    assert federation.verify_payload(pub, p) == (True, "ok")
    assert federation.verify_payload(federation.public_from_seed(SEED_B), p)[1] == "bad_signature"
    assert federation.verify_payload(pub, {**p, "body": "outro"})[1] == "body_hash_mismatch"
    assert federation.verify_payload(pub, p, now=env["timestamp"] + 301)[1] == "timestamp_outside_window"
    loop = federation.build_envelope(sender="x@a", to="y@b", origin="a", body="z", hop=5, ttl=8)
    assert federation.verify_payload(pub, federation.sign_payload(SEED_A, loop, "z"))[1] == "hop_limit"
    assert federation.canonical({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()


def test_federation_matches_worker_vector():
    # Same canonical bytes as the Worker's JSON.stringify over sorted keys.
    env = {"v": 1, "from": "Aura@casa", "to": "agent-b@b", "origin": "casa", "via": "casa", "id": "x",
           "timestamp": 1, "hop": 1, "ttl": 4, "body_sha256": "00"}
    assert federation.signing_bytes(env).startswith(b"firefly-federation-v1\n{\"body_sha256\":\"00\",\"from\":\"Aura@casa\"")


def test_federation_keygen_never_prints(tmp_path):
    out = federation.keygen(tmp_path / "fed.key")
    assert "seed" not in out and oct((tmp_path / "fed.key").stat().st_mode & 0o777) == "0o600"
    assert federation.public_from_seed((tmp_path / "fed.key").read_text().strip()) == out["public_key"]
    assert federation.peer_entry({"enabled": True, "alg": "Ed25519", "instance_id": "b", "inbox": "https://b/federation/inbox", "public_key": "k"}) == {"b": {"inbox": "https://b/federation/inbox", "public_key": "k"}}


def test_oauth_helpers(tmp_path):
    v, c = oauth.pkce_pair()
    assert 43 <= len(v) <= 128 and c == oauth.b64url(hashlib.sha256(v.encode()).digest())
    wa = oauth.parse_www_authenticate('Bearer realm="x", resource_metadata="https://h/.well-known/oauth-protected-resource"')
    assert wa["resource_metadata"].endswith("oauth-protected-resource")
    asm = {"authorization_endpoint": "https://h/oauth/authorize"}
    u = oauth.authorize_url(asm, client_id="ffc_x", redirect_uri="http://127.0.0.1:8976/callback", challenge=c, state="s", resource="https://h/mcp")
    assert "code_challenge_method=S256" in u and "resource=https%3A%2F%2Fh%2Fmcp" in u
    info = oauth.save_tokens(tmp_path / "t.json", {"access_token": "a" * 43, "refresh_token": "r" * 43})
    assert info["token_printed"] is False and oct((tmp_path / "t.json").stat().st_mode & 0o777) == "0o600"
    from firefly_bridge.mailbox import load_token
    assert load_token(token_file=str(tmp_path / "t.json")) == "a" * 43


@pytest.mark.skipif(os.environ.get("FFB_SIM_WORKERS") != "1" or not shutil.which("npx"), reason="needs wrangler; set FFB_SIM_WORKERS=1")
def test_worker_wire_simulation(tmp_path):
    from firefly_bridge.simulate import main

    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert main(["--start", "--worker-dir", os.path.join(here, "deploy", "cloudflare"), "--report", str(tmp_path / "r.json")]) == 0
