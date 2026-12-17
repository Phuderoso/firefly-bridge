"""0.6.0: Ed25519 envelopes, hosted mailbox client, local REST/A2A adapter."""

from __future__ import annotations

import json
import os
import stat
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from firefly_bridge import __version__, ed25519
from firefly_bridge.cli import main
from firefly_bridge.envelope import (
    generate_ed25519_key_files,
    key_id,
    load_ed25519_public,
    load_ed25519_seed,
    sign_for_mode,
    sign_text_ed25519,
    verify_text,
    verify_text_ed25519,
)

RFC8032 = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


def test_version_060():
    assert __version__.startswith("0.")


@pytest.mark.parametrize("sk,pk,msg,sig", RFC8032)
def test_rfc8032_vectors_pure_python(sk, pk, msg, sig):
    sk, pk, msg, sig = map(bytes.fromhex, (sk, pk, msg, sig))
    assert ed25519._pure_public_key(sk) == pk
    assert ed25519._pure_sign(sk, msg) == sig
    assert ed25519._pure_verify(pk, msg, sig)
    assert not ed25519._pure_verify(pk, msg + b"x", sig)
    bad = bytearray(sig)
    bad[0] ^= 1
    assert not ed25519._pure_verify(pk, msg, bytes(bad))


@pytest.mark.parametrize("sk,pk,msg,sig", RFC8032)
def test_rfc8032_vectors_active_backend(sk, pk, msg, sig):
    sk, pk, msg, sig = map(bytes.fromhex, (sk, pk, msg, sig))
    assert ed25519.public_key(sk) == pk
    assert ed25519.sign(sk, msg) == sig
    assert ed25519.verify(pk, msg, sig)


def test_pure_verify_rejects_noncanonical_s():
    sk, pk, msg, sig = map(bytes.fromhex, RFC8032[0])
    s = int.from_bytes(sig[32:], "little") + ed25519._L
    assert not ed25519._pure_verify(pk, msg, sig[:32] + s.to_bytes(32, "little"))


@pytest.fixture
def edkeys(tmp_path):
    priv, pub = generate_ed25519_key_files(tmp_path / "keys" / "agent-a.ed25519")
    return priv, pub


def test_keygen_files_modes_and_load(edkeys):
    priv, pub = edkeys
    assert stat.S_IMODE(os.stat(priv).st_mode) == 0o600
    assert pub.name.endswith(".pub")
    assert pub.read_text().startswith("ed25519 ")
    seed = load_ed25519_seed(priv)
    assert ed25519.public_key(seed) == load_ed25519_public(pub)


def test_envelope_roundtrip_and_failures(edkeys):
    priv, pub = edkeys
    seed, public = load_ed25519_seed(priv), load_ed25519_public(pub)
    text = sign_text_ed25519(
        seed, prefix="agent-a: ", sender="agent-a", session_id="sess-1", message_id="id_1", body="olá"
    )
    assert "[msgsig v=2 alg=ed25519 from=agent-a kid=" + key_id(public) in text
    ok = verify_text_ed25519(public, text)
    assert ok.valid and ok.body == "olá"
    assert verify_text_ed25519(public, text.replace("olá", "ola")).reason == "bad_signature"
    other = ed25519.public_key(b"\x01" * 32)
    assert verify_text_ed25519(other, text).reason == "key_id_mismatch"
    assert verify_text_ed25519(public, text, expected_sender="agent-b").reason == "sender_mismatch"
    seen: set = set()
    assert verify_text_ed25519(public, text, seen_nonces=seen).valid
    assert verify_text_ed25519(public, text, seen_nonces=seen).reason == "replayed_nonce"
    assert verify_text_ed25519(public, text, now=0).reason == "outside_time_window"
    # v=1 verifier does not accept a v=2 trailer and vice versa
    assert verify_text(b"k" * 32, text).reason == "no_signature_trailer"


def test_sign_for_mode(edkeys):
    priv, _ = edkeys
    kw = dict(prefix="agent-a: ", sender="agent-a", session_id="s", message_id="m", body="b")
    assert sign_for_mode("prefix", None, **kw) == "agent-a: b"
    assert "alg=ed25519" in sign_for_mode("ed25519", load_ed25519_seed(priv), **kw)
    assert "mac=" in sign_for_mode("hmac", b"k" * 32, **kw)


def test_cli_keygen_and_verify_ed25519(tmp_path, capsys):
    path = tmp_path / "a.ed25519"
    assert main(["keygen", "--type", "ed25519", "--path", str(path)]) == 0
    out = json.loads(capsys.readouterr().out)
    seed_hex = path.read_text().strip()
    assert out["type"] == "ed25519" and out["key_material_printed"] is False
    assert seed_hex not in json.dumps(out)
    text = sign_text_ed25519(
        bytes.fromhex(seed_hex), prefix="agent-a: ", sender="agent-a", session_id="s", message_id="m", body="x"
    )
    assert main(["verify", "--pubkey", out["public_key_path"], "--text", text]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True
    assert main(["verify", "--pubkey", out["public_key_path"], "--text", text + "z"]) == 1


def test_config_requires_ed25519_key_file():
    from firefly_bridge.config import BridgeConfig, ConfigError

    with pytest.raises(ConfigError, match="ed25519_key_file_required"):
        BridgeConfig(auth_mode="ed25519").validate(require_target=False)


# --- hosted mailbox client against a local fake Worker -------------------------------------


class FakeWorker:
    def __init__(self):
        self.requests: list[dict] = []
        self.fail_next: list[int] = []
        self.idem: dict[str, str] = {}

    def handle(self, headers, payload):
        self.requests.append({"ua": headers.get("User-Agent"), "payload": payload})
        if self.fail_next:
            return self.fail_next.pop(0), {}
        m = payload.get("method")
        if m == "initialize":
            return 200, {"jsonrpc": "2.0", "id": payload["id"], "result": {"serverInfo": {"name": "fake", "version": "0.6.0"}}}
        if m == "tools/list":
            from firefly_bridge.mailbox import EXPECTED_TOOLS

            return 200, {"jsonrpc": "2.0", "id": payload["id"], "result": {"tools": [{"name": n} for n in EXPECTED_TOOLS]}}
        name = payload["params"]["name"]
        args = payload["params"]["arguments"]
        if name == "deixar_mensagem" and args.get("id_cliente") in self.idem:
            body = {"id": self.idem[args["id_cliente"]], "duplicado": True}
        elif name == "deixar_mensagem":
            body = {"id": f"m{len(self.requests)}"}
            if args.get("id_cliente"):
                self.idem[args["id_cliente"]] = body["id"]
        elif name == "estado_caixa":
            body = {"nao_lidas": 0, "visto_por_ultimo": {}}
        else:
            body = {"ok": True, "args": args}
        return 200, {"jsonrpc": "2.0", "id": payload["id"], "result": {"content": [{"type": "text", "text": json.dumps(body)}]}}


@pytest.fixture
def fake_worker():
    worker = FakeWorker()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            status, body = worker.handle(self.headers, json.loads(self.rfile.read(n)))
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    worker.url = f"http://127.0.0.1:{httpd.server_address[1]}/mcp"
    yield worker
    httpd.shutdown()
    httpd.server_close()


def _client(worker):
    from firefly_bridge.mailbox import MailboxClient

    return MailboxClient(worker.url, "t" * 40, sleeper=lambda s: None)


def test_mailbox_user_agent_and_doctor(fake_worker):
    report = _client(fake_worker).doctor()
    assert report["ok"] and report["missing_tools"] == []
    assert all(r["ua"] == f"firefly-bridge/{__version__}" for r in fake_worker.requests)


def test_mailbox_send_without_key_is_not_retried(fake_worker):
    from firefly_bridge.mailbox import MailboxError

    fake_worker.fail_next = [503]
    with pytest.raises(MailboxError):
        _client(fake_worker).send("oi")
    assert len(fake_worker.requests) == 1


def test_mailbox_send_with_idempotency_key_retries_once_stored(fake_worker):
    fake_worker.fail_next = [503]
    c = _client(fake_worker)
    first = c.send("oi", idempotency_key="k-1", ttl_days=1, reply_to="m0", subject="s")
    again = c.send("oi", idempotency_key="k-1")
    assert len(fake_worker.requests) == 3
    assert again["json"]["duplicado"] is True and again["json"]["id"] == first["json"]["id"]
    sent = fake_worker.requests[1]["payload"]["params"]["arguments"]
    assert sent == {"texto": "oi", "ttl_dias": 1, "id_cliente": "k-1", "responde_a": "m0", "assunto": "s"}


def test_mailbox_guards():
    from firefly_bridge.mailbox import MailboxClient, MailboxConfigError, resolve_url

    c = MailboxClient("http://127.0.0.1:9/mcp", "t" * 40)
    with pytest.raises(MailboxConfigError):
        c.delete_all(confirm=False)
    with pytest.raises(MailboxConfigError):
        c.send("x", ttl_days=3)
    with pytest.raises(MailboxConfigError):
        resolve_url("http://example.com/mcp", environ={})


# --- local REST adapter + A2A ----------------------------------------------------------------


def test_serve_refuses_non_loopback():
    from firefly_bridge.serve import ServeError, check_host

    for host in ("0.0.0.0", "192.168.1.5", "::"):
        with pytest.raises(ServeError):
            check_host(host)
    assert check_host("127.0.0.1") == "127.0.0.1"


class _FakeMailbox:
    def __init__(self):
        self.sent = []

    def send(self, text, to=None, **kw):
        self.sent.append((text, to, kw))
        return {"is_error": False, "json": {"id": "m9"}}

    def state(self):
        return {"is_error": False, "json": {"nao_lidas": 0}}

    def inbox(self):
        return {"is_error": False, "json": {"recados": []}}


def _req(url, *, method="GET", body=None, token=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_serve_routes(edkeys):
    from firefly_bridge.serve import Adapter, serve_in_thread

    priv, pub = edkeys
    token = "local-token-0123456789abcdef"
    mb = _FakeMailbox()
    adapter = Adapter(auth_token=token, ed25519_public=load_ed25519_public(pub), mailbox=mb, a2a_to="agent-b")
    httpd, _ = serve_in_thread(adapter)
    base = adapter.base_url
    try:
        assert _req(base + "/healthz") == (200, {"ok": True, "version": __version__})
        st, card = _req(base + "/.well-known/agent-card.json")
        assert st == 200 and card["url"] == base + "/a2a" and {s["id"] for s in card["skills"]} == {"verify", "mailbox"}
        assert _req(base + "/v1/mailbox/state")[0] == 401
        assert _req(base + "/v1/verify", method="POST", body={"text": "x"}, token="wrong-token-000000")[0] == 401
        text = sign_text_ed25519(
            load_ed25519_seed(priv), prefix="agent-a: ", sender="agent-a", session_id="s", message_id="m", body="hi"
        )
        st, res = _req(base + "/v1/verify", method="POST", body={"text": text}, token=token)
        assert st == 200 and res["valid"] is True
        st, res = _req(base + "/v1/verify", method="POST", body={"text": "agent-a: x"}, token=token)
        assert st == 400 and res["error"] == "no_hmac_key_configured"
        st, res = _req(
            base + "/a2a",
            method="POST",
            token=token,
            body={"jsonrpc": "2.0", "id": 1, "method": "message/send",
                  "params": {"message": {"messageId": "a2a-1", "role": "user", "parts": [{"kind": "text", "text": "olá"}]}}},
        )
        # 0.8.0: message/send returns an A2A Task with its lifecycle (was a Message in 0.6.0)
        assert st == 200 and res["result"]["kind"] == "task" and res["result"]["status"]["state"] == "completed"
        assert res["result"]["artifacts"][0]["parts"][0]["data"]["left_in_mailbox"] is True
        assert mb.sent[-1] == ("olá", "agent-b", {"idempotency_key": "a2a-1"})
        st, res = _req(base + "/a2a", method="POST", token=token, body={"jsonrpc": "2.0", "id": 2, "method": "tasks/get"})
        assert res["error"]["code"] == -32001  # 0.8.0: tasks/get exists; no id -> Task not found
        assert _req(base + "/v1/mailbox/send", method="POST", token=token, body={"text": "x", "to": "agent-b"})[0] == 200
    finally:
        httpd.shutdown()
        httpd.server_close()
