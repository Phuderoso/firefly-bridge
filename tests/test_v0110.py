"""0.11.0: public send/who/inbox CLI, alias normalization, contact cards."""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from firefly_bridge import __version__
from firefly_bridge.cli import main
from firefly_bridge.contacts import export_contacts, snippet_text
from firefly_bridge.directory import closest_handles, normalize_handle, resolve_recipient
from firefly_bridge.hello import hello
from firefly_bridge.local_mcp import LocalMCP

TOKEN = "T" * 43


def test_version_0110():
    assert __version__ == "0.11.0"


def test_normalize_handle_rules():
    assert normalize_handle("  Agent-A ") == normalize_handle("agent_a")
    assert normalize_handle("Agent[Tag]") == normalize_handle("agent")
    assert normalize_handle("Lead[1]") == "lead"


def test_resolve_alias_and_ambiguity():
    parts = {
        "agent-a": {"aliases": ["Coordinator"]},
        "agent-b": {"aliases": ["Planner"]},
        "agent-c": {"aliases": ["Coord"]},
    }
    hit = resolve_recipient("COORDINATOR", parts)
    assert hit["ok"] and hit["canonical"] == "agent-a"
    tagged = resolve_recipient("agent-a[desk]", parts)
    assert tagged["ok"] and tagged["canonical"] == "agent-a"
    spaced = resolve_recipient("agent_a", parts)
    assert spaced["ok"] and spaced["canonical"] == "agent-a"
    parts["agent-d"] = {"aliases": ["Coordinator"]}
    amb = resolve_recipient("coordinator", parts)
    assert amb["ok"] is False and amb["ambiguous"] is True
    assert set(amb["candidates"]) == {"agent-a", "agent-d"}
    miss = resolve_recipient("coordinatr", parts)
    assert miss["ok"] is False
    assert miss["suggestions"]
    assert closest_handles("plannr", parts)


def test_local_send_resolves_alias_and_receipt(tmp_path):
    d = tmp_path / "mb"
    hello("agent-a", directory=str(d), aliases=["Coordinator"], role="lead")
    hello("agent-b", directory=str(d), aliases=["Planner"], role="plans")
    alice = LocalMCP(d, "agent-a")
    sent = alice.send_message({"to": "planner", "body": "hello from alias"})
    assert sent["ok"] and sent["to"] == "agent-b"
    assert sent["delivery_id"] == sent["id"]
    assert sent["wake_mode"] == "passive"
    tagged = alice.send_message({"to": "Planner[desk]", "body": "second"})
    assert tagged["to"] == "agent-b"


def test_local_ambiguous_and_unknown(tmp_path):
    d = tmp_path / "mb"
    hello("agent-a", directory=str(d))
    hello("peer-x", directory=str(d))
    hello("peer_x", directory=str(d))
    hello("agent-b", directory=str(d), aliases=["Planner"])
    alice = LocalMCP(d, "agent-a")
    with pytest.raises(Exception) as amb:
        alice.send_message({"to": "peer x", "body": "x"})
    assert "ambiguous" in str(amb.value).lower()
    with pytest.raises(Exception) as unk:
        alice.send_message({"to": "plannr", "body": "x"})
    assert "unknown" in str(unk.value).lower()
    assert "Planner" in str(unk.value) or "agent-b" in str(unk.value) or "closest" in str(unk.value).lower()


def test_cli_send_who_inbox_local(tmp_path, capsys, monkeypatch):
    d = str(tmp_path / "mb")
    hello("agent-a", directory=d, aliases=["Coordinator"])
    hello("agent-b", directory=d, aliases=["Planner"], role="plans", platform="cli")
    monkeypatch.delenv("FIREFLY_BRIDGE_MAILBOX_URL", raising=False)
    rc = main(["who", "--local", "--as", "agent-a", "--dir", d, "--json"])
    assert rc == 0
    listed = json.loads(capsys.readouterr().out)
    names = {p["name"] for p in listed["participants"]}
    assert {"agent-a", "agent-b"} <= names
    assert all("wake_mode" in p for p in listed["participants"])

    rc = main(["send", "planner", "hello there", "--from", "agent-a", "--local", "--dir", d, "--json"])
    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["recipient"] == "agent-b"
    assert receipt["delivery_id"]
    assert receipt["wake_mode"] == "passive"
    assert "inbox" in receipt["check_reply_cmd"]
    assert "--unread" in receipt["check_reply_cmd"]

    rc = main(["inbox", "--as", "agent-b", "--dir", d, "--json"])
    assert rc == 0
    box = json.loads(capsys.readouterr().out)
    assert box["total"] >= 1


def test_cli_send_body_file_and_stdin(tmp_path, capsys, monkeypatch):
    d = str(tmp_path / "mb")
    hello("agent-a", directory=d)
    hello("agent-b", directory=d)
    body = tmp_path / "msg.txt"
    body.write_text("line one\nline two\n", encoding="utf-8")
    rc = main(["send", "agent-b", "--body-file", str(body), "--from", "agent-a", "--local", "--dir", d])
    assert rc == 0
    out = capsys.readouterr().out
    assert "delivery_id=" in out and "check_reply_cmd=" in out
    monkeypatch.setattr("sys.stdin", type("S", (), {"read": staticmethod(lambda: "from stdin")})())
    rc = main(["send", "agent-b", "-", "--from", "agent-a", "--local", "--dir", d, "--json"])
    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["ok"] is True


def test_cli_unknown_recipient_suggests(tmp_path, capsys):
    d = str(tmp_path / "mb")
    hello("agent-a", directory=d)
    hello("agent-b", directory=d, aliases=["Planner"])
    rc = main(["send", "plannr", "hi", "--from", "agent-a", "--local", "--dir", d])
    assert rc == 2
    err = capsys.readouterr().err
    assert "Unknown recipient" in err
    assert "Planner" in err or "agent-b" in err or "Closest" in err


def test_legacy_send_still_works(capsys):
    rc = main(["send", "--transport", "mock", "--session-id", "sess-example-0001", "--text", "ping"])
    assert rc in (0, 4, 5)
    payload = json.loads(capsys.readouterr().out)
    assert "outcome" in payload or "error" in payload or "message_id" in payload


def test_export_contacts_secret_free(tmp_path):
    out_dir = tmp_path / "out"
    rows = [
        {
            "name": "agent-a",
            "aliases": ["Coordinator"],
            "role": "lead",
            "platform": "cli",
            "wake_mode": "passive",
            "token": TOKEN,
            "webhook": "https://hooks.example/secret",
        }
    ]
    result = export_contacts(rows, out_dir=str(out_dir), snippet="generic")
    contacts = Path(result["contacts"]).read_text(encoding="utf-8")
    directory = Path(result["directory"]).read_text(encoding="utf-8")
    blob = contacts + directory + Path(result["snippets"]["generic"]).read_text(encoding="utf-8")
    assert TOKEN not in blob
    assert "hooks.example" not in blob
    assert "mailbox.token" not in blob
    assert "firefly-bridge send agent-a" in contacts
    assert json.loads(directory)["participants"][0]["name"] == "agent-a"
    assert "direct messaging channel" in snippet_text("gemini-agent")
    assert result["secrets_written"] is False


def test_cli_export_contacts_default_dir(tmp_path, monkeypatch, capsys):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    d = str(tmp_path / "mb")
    hello("agent-a", directory=d)
    hello("agent-b", directory=d, aliases=["Planner"])
    rc = main(["export-contacts", "--local", "--as", "agent-a", "--dir", d, "--out-dir", str(home / ".firefly-bridge")])
    assert rc == 0
    contacts = home / ".firefly-bridge" / "CONTACTS.md"
    directory = home / ".firefly-bridge" / "directory.json"
    assert contacts.is_file() and directory.is_file()
    text = contacts.read_text(encoding="utf-8") + directory.read_text(encoding="utf-8")
    assert "token" not in text.lower() or "never" in text.lower()
    assert "Planner" in text or "agent-b" in text
    capsys.readouterr()


class FakeMailbox:
    def __init__(self):
        self.participants = [
            {"name": "agent-a", "aliases": ["Coordinator"], "role": "lead", "wake_mode": "passive"},
            {"name": "agent-b", "aliases": ["Planner"], "role": "plans", "wake_mode": "watcher"},
        ]
        self.messages = []
        self.root = ""

    def tool(self, name, args):
        if name in ("listar_participantes", "list_participants"):
            return {"participants": self.participants, "participantes": self.participants}, False
        if name in ("deixar_mensagem", "send_message"):
            to = args.get("para") or args.get("to")
            mid = "msg-0001"
            self.messages.append({"id": mid, "de": "agent-a", "para": to, "texto": args.get("texto") or args.get("body")})
            return {
                "ok": True,
                "id": mid,
                "delivery_id": mid,
                "para": to,
                "recipient": to,
                "wake_mode": "watcher",
            }, False
        if name in ("ler_mensagens", "read_messages"):
            return {"recados": self.messages, "total": len(self.messages)}, False
        if name in ("marcar_lida", "mark_read"):
            return {"ok": True, "id": args.get("id")}, False
        return {"ok": True}, False


@pytest.fixture
def fake_hosted():
    fake = FakeMailbox()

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
            method = body.get("method")
            if method == "initialize":
                return self._out(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"serverInfo": {"version": "0.11.0"}}})
            if method == "tools/list":
                return self._out(200, {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": []}})
            res, err = fake.tool(body["params"]["name"], body["params"].get("arguments") or {})
            self._out(
                200,
                {
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"isError": err, "content": [{"type": "text", "text": json.dumps(res)}]},
                },
            )

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    fake.root = f"http://127.0.0.1:{httpd.server_address[1]}"
    fake.url = fake.root + "/mcp"
    yield fake
    httpd.shutdown()


def test_cli_hosted_send_who_inbox(fake_hosted, tmp_path, capsys, monkeypatch):
    token_file = tmp_path / "mailbox.token"
    token_file.write_text(TOKEN + "\n", encoding="utf-8")
    os.chmod(token_file, 0o600)
    monkeypatch.setenv("FIREFLY_BRIDGE_MAILBOX_URL", fake_hosted.url)
    monkeypatch.setenv("FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE", str(token_file))
    rc = main(["who", "--json"])
    assert rc == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["source"] == "hosted"
    rc = main(["send", "planner", "hosted hello", "--json"])
    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    dumped = json.dumps(receipt)
    assert TOKEN not in dumped
    assert receipt["recipient"] == "agent-b"
    assert receipt["wake_mode"] == "watcher"
    assert receipt["check_reply_cmd"].startswith("firefly-bridge inbox --unread")
    rc = main(["inbox", "--unread", "--json"])
    assert rc == 0
    box = json.loads(capsys.readouterr().out)
    assert box["source"] == "hosted"


def test_mcp_instructions_are_intent_oriented(tmp_path):
    srv = LocalMCP(tmp_path / "mb", "agent-a")
    init = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    text = init["result"]["instructions"]
    assert "direct messaging channel" in text
    assert "list_participants" in text and "find_agent" in text
    tools = {t["name"]: t["description"] for t in srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})["result"]["tools"]}
    assert "notify, call, or message" in tools["find_agent"]
    assert "direct message" in tools["send_message"]
