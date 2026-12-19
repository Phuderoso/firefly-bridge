"""0.10.0: join, watch, SSRF webhook URLs, 0600 tokens, directory wake fields."""

from __future__ import annotations

import json
import os
import stat
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from firefly_bridge import __version__
from firefly_bridge.cli import main
from firefly_bridge.join import JoinError, join_bridge, parse_invite
from firefly_bridge.mailbox import MailboxClient
from firefly_bridge.watch import load_seen, poll_once, run_hook, save_seen, systemd_unit, watch_loop
from firefly_bridge.webhook import WebhookUrlError, validate_webhook_url

TOKEN = "T" * 43
INVITE = "C" * 43


def test_version_0100():
    assert __version__ == "0.10.0"


@pytest.mark.parametrize(
    "url",
    [
        "http://hooks.example.com/wake",
        "https://127.0.0.1/wake",
        "https://localhost/wake",
        "https://10.0.0.1/wake",
        "https://192.168.1.9/wake",
        "https://172.16.0.4/wake",
        "https://169.254.169.254/latest",
        "https://[::1]/wake",
        "https://metadata.google.internal/",
        "https://user:pass@hooks.example.com/wake",
        "https://2130706433/wake",
    ],
)
def test_ssrf_webhook_urls_rejected(url):
    with pytest.raises(WebhookUrlError):
        validate_webhook_url(url)


def test_ssrf_https_public_ok():
    assert validate_webhook_url("https://hooks.example.com/wake") == "https://hooks.example.com/wake"


def test_parse_invite_url_and_code():
    mcp, code = parse_invite("https://bridge.example/resgatar?codigo=" + INVITE)
    assert mcp == "https://bridge.example/mcp" and code == INVITE
    mcp, code = parse_invite(INVITE, url="https://bridge.example/mcp")
    assert code == INVITE
    with pytest.raises(JoinError):
        parse_invite(INVITE)


class FakeMailbox:
    def __init__(self):
        self.messages = [
            {
                "id": "abc123-00000001",
                "de": "agent-a",
                "para": "agent-b",
                "texto": "[De: agent-a] hello",
                "criada": "2026-12-19T00:00:00Z",
                "lida": False,
                "assunto": "hi",
            }
        ]
        self.heartbeats = 0
        self.profile = None
        self.root = ""
        self.redeemed = False

    def tool(self, name, args):
        if name == "sinal_observador":
            self.heartbeats += 1
            return {"ok": True, "wake_mode": "watcher"}, False
        if name == "ler_mensagens":
            recados = [m for m in self.messages if args.get("incluir_lidas") or not m["lida"]]
            return {"recados": recados, "total": len(recados)}, False
        if name == "marcar_lida":
            for m in self.messages:
                if m["id"] == args.get("id"):
                    m["lida"] = True
            return {"ok": True, "id": args.get("id")}, False
        if name == "listar_participantes":
            return {
                "participantes": [
                    {"nome": "agent-a", "wake_mode": "passive"},
                    {"nome": "agent-b", "wake_mode": "watcher"},
                ]
            }, False
        if name == "estado_caixa":
            return {"nao_lidas": 1, "para": "agent-b"}, False
        if name == "atualizar_perfil":
            self.profile = args
            return {"ok": True, "perfil": {"nome": "agent-b", **args}}, False
        if name == "registrar_webhook":
            return {"ok": True, "configured": True, "secret_configured": bool(args.get("segredo"))}, False
        return {"ok": True}, False


@pytest.fixture
def fake():
    f = FakeMailbox()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def _out(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            if self.path == "/resgatar":
                if body.get("codigo") == INVITE and not f.redeemed:
                    f.redeemed = True
                    return self._out(200, {"ok": True, "nome": "agent-b", "escopos": ["ler", "escrever"], "token": TOKEN})
                return self._out(400, {"erro": "código inválido ou já usado"})
            method = body.get("method")
            if method == "initialize":
                return self._out(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"serverInfo": {"version": "0.10.0"}}})
            if method == "tools/list":
                return self._out(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": []}})
            res, err = f.tool(body["params"]["name"], body["params"].get("arguments") or {})
            self._out(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"isError": err, "content": [{"type": "text", "text": json.dumps(res)}]},
                },
            )

        def do_GET(self):
            if self.path == "/wake":
                return self._out(200, {"waiting": True, "espera": True})
            self._out(404, {"erro": "no"})

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    f.root = f"http://127.0.0.1:{httpd.server_address[1]}"
    f.url = f.root + "/mcp"
    yield f
    httpd.shutdown()
    httpd.server_close()


def test_join_writes_0600_token_and_never_prints_it(fake, tmp_path, capsys):
    token_file = tmp_path / "mailbox.token"
    rc = main(
        [
            "join",
            fake.root + "/resgatar?codigo=" + INVITE,
            "--token-file",
            str(token_file),
            "--role",
            "builder",
            "--platform",
            "cursor",
            "--alias",
            "b",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert TOKEN not in captured.out and TOKEN not in captured.err
    assert token_file.read_text().strip() == TOKEN
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    out = json.loads(captured.out)
    assert out["ok"] is True and out["token_printed"] is False
    assert out["participant"] == "agent-b"
    assert fake.profile["papel"] == "builder"
    dumped = json.dumps(out)
    assert TOKEN not in dumped
    assert str(token_file) in dumped


def test_join_api_refuses_leaking_token(fake, tmp_path):
    token_file = tmp_path / "t.token"
    out = join_bridge(fake.url.replace("/mcp", "") + "/?code=" + INVITE, token_file=str(token_file))
    assert TOKEN not in json.dumps(out)
    assert stat.S_IMODE(Path(out["token_file"]).stat().st_mode) == 0o600


def test_watch_once_dedupes_and_writes_inbox(fake, tmp_path):
    token = tmp_path / "mailbox.token"
    token.write_text(TOKEN + "\n")
    os.chmod(token, 0o600)
    inbox = tmp_path / "inbox.md"
    state = tmp_path / "state"
    client = MailboxClient(fake.url, TOKEN, sleeper=lambda s: None)
    first = watch_loop(
        url=fake.url,
        token_file=str(token),
        once=True,
        inbox=str(inbox),
        state=str(state),
        client=client,
    )
    assert first["delivered"] == 1
    assert fake.heartbeats == 1
    text = inbox.read_text()
    assert "abc123-00000001" in text and "hello" in text
    second = watch_loop(
        url=fake.url,
        token_file=str(token),
        once=True,
        inbox=str(inbox),
        state=str(state),
        client=client,
    )
    assert second["delivered"] == 0
    assert inbox.read_text().count("abc123-00000001") == 1
    seen = load_seen(state)
    assert "abc123-00000001" in seen
    assert stat.S_IMODE((state / "seen.json").stat().st_mode) == 0o600


def test_watch_cli_once(fake, tmp_path, capsys):
    token = tmp_path / "mailbox.token"
    token.write_text(TOKEN + "\n")
    os.chmod(token, 0o600)
    rc = main(
        [
            "watch",
            "--url",
            fake.url,
            "--token-file",
            str(token),
            "--once",
            "--state-dir",
            str(tmp_path / "st"),
            "--inbox",
            str(tmp_path / "in.jsonl"),
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["delivered"] == 1
    line = json.loads((tmp_path / "in.jsonl").read_text().splitlines()[0])
    assert line["id"] == "abc123-00000001"


def test_watch_refuses_open_token_file(fake, tmp_path, capsys):
    token = tmp_path / "mailbox.token"
    token.write_text(TOKEN + "\n")
    os.chmod(token, 0o644)
    rc = main(["watch", "--url", fake.url, "--token-file", str(token), "--once"])
    assert rc == 1
    err = json.loads(capsys.readouterr().out)
    assert "0600" in err["error"]


def test_on_message_hook_gets_metadata_not_shell(tmp_path):
    marker = tmp_path / "hook.out"
    script = tmp_path / "hook.py"
    script.write_text(
        "import os, pathlib\n"
        f"pathlib.Path({str(marker)!r}).write_text("
        "os.environ['FIREFLY_BRIDGE_MESSAGE_ID'] + '|' + os.environ.get('FIREFLY_BRIDGE_MESSAGE_FROM',''))\n"
    )
    msg = {"id": "abc123-00000001", "de": "agent-a", "para": "agent-b", "assunto": "hi", "criada": "t"}
    rc = run_hook(f"{os.environ.get('PYTHON', 'python3')} {script}", msg)
    assert rc == 0
    assert marker.read_text() == "abc123-00000001|agent-a"


def test_hook_does_not_use_shell_metacharacters(tmp_path):
    marker = tmp_path / "pwned"
    # If a shell were used, `; touch pwned` would run. With shlex + shell=False the `;` is argv.
    run_hook(f"echo hi; touch {marker}", {"id": "x"})
    assert not marker.exists()


def test_systemd_and_launchd_reference_token_file_not_secret(tmp_path, capsys):
    token = tmp_path / "mailbox.token"
    token.write_text(TOKEN + "\n")
    os.chmod(token, 0o600)
    rc = main(
        [
            "watch",
            "--url",
            "https://bridge.example/mcp",
            "--token-file",
            str(token),
            "--print-systemd",
        ]
    )
    assert rc == 0
    unit = capsys.readouterr().out
    assert str(token) in unit
    assert TOKEN not in unit
    assert "firefly-bridge watch" in unit
    plist_dir = tmp_path / "LaunchAgents"
    rc = main(
        [
            "watch",
            "--url",
            "https://bridge.example/mcp",
            "--token-file",
            str(token),
            "--install-launchd",
            "--launchd-dir",
            str(plist_dir),
        ]
    )
    assert rc == 0
    plist = (plist_dir / "dev.firefly-bridge.watch.plist").read_text()
    assert str(token) in plist and TOKEN not in plist
    assert stat.S_IMODE((plist_dir / "dev.firefly-bridge.watch.plist").stat().st_mode) == 0o600


def test_register_webhook_client_validates_ssrf(fake):
    c = MailboxClient(fake.url, TOKEN, sleeper=lambda s: None)
    with pytest.raises(WebhookUrlError):
        c.register_webhook("https://127.0.0.1/hook")
    ok = c.register_webhook("https://hooks.example.com/wake", secret="s" * 12)
    assert ok["is_error"] is False
    assert ok["json"]["secret_configured"] is True


def test_poll_once_skips_seen(fake):
    client = MailboxClient(fake.url, TOKEN, sleeper=lambda s: None)
    seen = {"abc123-00000001"}
    out = poll_once(client, seen=seen)
    assert out["delivered"] == 0


def test_save_seen_roundtrip(tmp_path):
    save_seen(tmp_path, {"a", "b"})
    assert load_seen(tmp_path) == {"a", "b"}


def test_systemd_unit_helper():
    text = systemd_unit(url="https://bridge.example/mcp", token_file="/tmp/mailbox.token")
    assert "--token-file /tmp/mailbox.token" in text
    assert TOKEN not in text
