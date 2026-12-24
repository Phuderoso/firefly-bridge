"""0.7.0: receipts, mute, invites, token rotation, attachments, resumable doctor, setup recipe."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from firefly_bridge import __version__
from firefly_bridge.cli import main
from firefly_bridge.mailbox import (
    EXPECTED_TOOLS,
    EXPECTED_TOOLS_070,
    MailboxClient,
    MailboxError,
)


def test_version_070():
    assert __version__ == "0.11.0"


class Fake:
    def __init__(self):
        self.calls: list[tuple[str, dict]] = []
        self.auth: list[str | None] = []
        self.fail_tool: dict[str, int] = {}
        self.blobs: dict[str, bytes] = {}
        self.sent: dict[str, dict] = {}
        self.idem: dict[str, str] = {}
        self.root = ""

    def tool(self, name, args):
        self.calls.append((name, args))
        if self.fail_tool.get(name):
            self.fail_tool[name] -= 1
            return {"error": "boom"}, True
        if name == "deixar_mensagem":
            key = args.get("id_cliente")
            if key and key in self.idem:
                return {"ok": True, "duplicado": True, "id": self.idem[key]}, False
            mid = f"abc{len(self.sent):03d}-0000000{len(self.sent)}"
            self.sent[mid] = args
            if key:
                self.idem[key] = mid
            return {"ok": True, "id": mid}, False
        if name == "recibos":
            return {"para": args["para"], "recibos": [{"id": i, "estado": "entregue" if i in self.sent else "nao_encontrado_ou_expirado"} for i in args["ids"]]}, False
        if name == "rotacionar_token":
            return {"ok": True, "token": "N" * 43}, False
        if name == "criar_convite":
            return {"ok": True, "codigo": "C" * 43, "nome": args["nome"]}, False
        if name == "pedir_upload":
            return {"ok": True, "url": f"{self.root}/anexo/put?sha={args['sha256']}&tam={args['tamanho']}"}, False
        if name == "link_anexo":
            return {"ok": True, "url": f"{self.root}/anexo/get?sha={args['sha256']}"}, False
        if name == "estado_caixa":
            return {"nao_lidas": 0}, False
        return {"ok": True, "args": args}, False


@pytest.fixture
def fake():
    f = Fake()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def _out(self, status, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            f.auth.append(self.headers.get("Authorization"))
            if self.path == "/resgatar":
                if body.get("codigo") == "GOOD" * 8:
                    return self._out(200, {"ok": True, "nome": "Invitee", "escopos": ["ler"], "token": "T" * 43})
                return self._out(400, {"erro": "código inválido ou já usado"})
            m = body.get("method")
            if m == "initialize":
                return self._out(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"serverInfo": {"version": "0.7.0"}}})
            if m == "tools/list":
                tools = [{"name": n} for n in EXPECTED_TOOLS + EXPECTED_TOOLS_070]
                return self._out(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": tools}})
            res, err = f.tool(body["params"]["name"], body["params"]["arguments"])
            self._out(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"isError": err, "content": [{"type": "text", "text": json.dumps(res)}]}})

        def do_PUT(self):
            f.auth.append(self.headers.get("Authorization"))
            q = parse_qs(urlparse(self.path).query)
            data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if hashlib.sha256(data).hexdigest() != q["sha"][0]:
                return self._out(400, {"erro": "sha256"})
            f.blobs[q["sha"][0]] = data
            self._out(200, {"ok": True})

        def do_GET(self):
            f.auth.append(self.headers.get("Authorization"))
            q = parse_qs(urlparse(self.path).query)
            self._out(200, f.blobs.get(q["sha"][0], b"tampered"), "application/octet-stream")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    f.root = f"http://127.0.0.1:{httpd.server_address[1]}"
    f.url = f.root + "/mcp"
    yield f
    httpd.shutdown()
    httpd.server_close()


def client(f, token="t" * 40):
    return MailboxClient(f.url, token, sleeper=lambda s: None)


def test_tool_argument_mapping(fake):
    c = client(fake)
    c.receipts("agent-b", ["a", "b"])
    c.mute("agent-b")
    c.mute("agent-b", undo=True)
    c.create_invite("Invitee", scopes=["ler"], hours=2)
    c.send_link_attachment("https://x.example/a.pdf", "A" * 64, "a.pdf", to="agent-b", size=3)
    assert fake.calls == [
        ("recibos", {"para": "agent-b", "ids": ["a", "b"]}),
        ("silenciar", {"nome": "agent-b", "desfazer": False}),
        ("silenciar", {"nome": "agent-b", "desfazer": True}),
        ("criar_convite", {"nome": "Invitee", "validade_horas": 2, "escopos": ["ler"]}),
        ("deixar_anexo_link", {"url": "https://x.example/a.pdf", "sha256": "a" * 64, "nome": "a.pdf", "para": "agent-b", "tamanho": 3}),
    ]


def test_rotate_updates_client_token(fake):
    c = client(fake)
    c.rotate_token()
    c.state()
    assert fake.auth[-1] == "Bearer " + "N" * 43


def test_upload_and_download_never_send_the_token(fake, tmp_path):
    src = tmp_path / "nota.txt"
    src.write_bytes(b"attachment bytes")
    c = client(fake)
    up = c.upload_attachment(src, to="agent-b")
    assert up["is_error"] is False and up["sha256"] == hashlib.sha256(b"attachment bytes").hexdigest()
    out = tmp_path / "got.bin"
    got = c.download_attachment(up["sha256"], out)
    assert out.read_bytes() == b"attachment bytes" and stat.S_IMODE(os.stat(out).st_mode) == 0o600
    assert got["sha256"] == up["sha256"]
    # signed-URL requests (PUT and GET) carry no Authorization header
    assert [a for a in fake.auth if a is None] and len([a for a in fake.auth if a is None]) == 2
    with pytest.raises(MailboxError, match="does not match"):
        c.download_attachment("f" * 64, tmp_path / "bad.bin")
    assert not (tmp_path / "bad.bin").exists()


def test_signed_url_must_be_same_origin(fake):
    with pytest.raises(MailboxError, match="origin"):
        client(fake)._signed("https://evil.example/anexo/get?sha=x", method="GET")


def test_upload_size_limit(fake, tmp_path):
    from firefly_bridge.mailbox import MailboxConfigError

    big = tmp_path / "big"
    big.write_bytes(b"x" * (512 * 1024 + 1))
    with pytest.raises(MailboxConfigError):
        client(fake).upload_attachment(big)


def test_doctor_e2e_resumes_without_resending(fake, tmp_path):
    state = tmp_path / "doctor.json"
    fake.fail_tool["deixar_mensagem"] = 1
    first = client(fake).doctor_e2e(to="agent-b", state_file=state)
    assert first["ok"] is False and [s["step"] for s in first["steps"]][-1] == "send"
    second = client(fake).doctor_e2e(to="agent-b", state_file=state)
    assert second["ok"] is True and second["receipt"] == "entregue"
    skipped = [s["step"] for s in second["steps"] if s.get("skipped")]
    assert skipped == ["initialize", "tools/list", "estado_caixa"]
    third = client(fake).doctor_e2e(to="agent-b", state_file=state)
    assert all(s.get("skipped") for s in third["steps"])
    assert len(fake.sent) == 1
    assert stat.S_IMODE(os.stat(state).st_mode) == 0o600


def test_cli_redeem_and_rotate_write_tokens_not_stdout(fake, tmp_path, capsys):
    out = tmp_path / "new.token"
    rc = main(["mailbox", "redeem", "--url", fake.url, "--code", "GOOD" * 8, "--token-out", str(out)])
    printed = capsys.readouterr().out
    assert rc == 0 and out.read_text().strip() == "T" * 43 and "T" * 43 not in printed
    assert stat.S_IMODE(os.stat(out).st_mode) == 0o600
    tok = tmp_path / "cur.token"
    tok.write_text("t" * 40)
    os.chmod(tok, 0o600)
    out2 = tmp_path / "rot.token"
    rc = main(["mailbox", "rotate", "--url", fake.url, "--token-file", str(tok), "--token-out", str(out2)])
    printed = capsys.readouterr().out
    assert rc == 0 and out2.read_text().strip() == "N" * 43 and "N" * 43 not in printed
    assert main(["mailbox", "rotate", "--url", fake.url, "--token-file", str(tok)]) == 1
    assert main(["mailbox", "redeem", "--url", fake.url, "--code", "BAD" * 11, "--token-out", str(tmp_path / "x")]) == 1


def test_setup_mailbox_dry_run_then_idempotent(fake, tmp_path):
    from firefly_bridge.setup_mailbox import setup_mailbox

    cfg = tmp_path / "cfg"
    plan = setup_mailbox(url=fake.url, config_dir=cfg, invite_code="GOOD" * 8, with_ed25519=True, dry_run=True)
    assert plan["ok"] and not cfg.exists() and fake.auth == []
    assert [s["status"] for s in plan["steps"]] == ["would_create", "would_redeem_invite", "would_write", "would_create", "would_run"]
    first = setup_mailbox(url=fake.url, config_dir=cfg, invite_code="GOOD" * 8, with_ed25519=True)
    assert first["ok"], first
    assert [s["status"] for s in first["steps"]] == ["created", "redeemed", "written", "created", "ok"]
    assert stat.S_IMODE(os.stat(cfg / "mailbox.token").st_mode) == 0o600
    again = setup_mailbox(url=fake.url, config_dir=cfg, invite_code="GOOD" * 8, with_ed25519=True)
    assert [s["status"] for s in again["steps"]] == ["ok", "ok", "ok", "ok", "ok"]
    os.chmod(cfg / "mailbox.token", 0o644)
    fixed = setup_mailbox(url=fake.url, config_dir=cfg)
    assert fixed["steps"][1]["status"] == "fixed_mode"
    assert stat.S_IMODE(os.stat(cfg / "mailbox.token").st_mode) == 0o600


def test_setup_mailbox_without_token_reports_missing(fake, tmp_path):
    from firefly_bridge.setup_mailbox import setup_mailbox

    res = setup_mailbox(url=fake.url, config_dir=tmp_path / "c")
    assert res["ok"] is False and res["steps"][1]["status"] == "missing"
    assert res["steps"][-1]["status"] == "skipped"
