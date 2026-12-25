"""0.9.1: fixes from the clean-room fire test."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
from firefly_bridge.local_mcp import LocalMCP

from firefly_bridge import __version__, discover, local_mcp
from firefly_bridge._compat import (
    main,  # the `firefly-bridge` command (compatibility shortcut since 0.12.0)
)

ROOT = Path(__file__).resolve().parents[1]
EXISTING = ["find_agent", "list_participants", "update_profile", "send_message", "read_messages", "mark_read", "mailbox_status"]


def _call(srv, name, args=None):
    r = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}})
    res = r["result"]
    return res, json.loads(res["content"][0]["text"])


@pytest.fixture
def pair(tmp_path):
    d = tmp_path / "local-mailbox"
    alice, bob = LocalMCP(d, "alice"), LocalMCP(d, "bob")
    _call(bob, "update_profile", {"role": "reviewer"})
    return d, alice, bob


def test_version_everywhere():
    assert __version__ == "0.3.0"
    proj = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert proj["version"] == "0.12.1"
    assert json.loads((ROOT / "server.json").read_text())["version"] == "0.12.1"


@pytest.mark.parametrize("flag", ["--version", "-V"])
def test_cli_version_flag(flag, capsys):
    assert main([flag]) == 0
    assert capsys.readouterr().out.strip() == "firefly-bridge 0.12.1"


def test_cli_prog_is_hyphenated(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    assert capsys.readouterr().out.startswith("usage: firefly-bridge ")


def test_module_version_subprocess():
    out = subprocess.run([sys.executable, "-m", "firefly_bridge", "-V"], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 0 and out.stdout.strip() == "firefly-bridge 0.12.1"


def test_nexus_entry_point_and_homepage():
    proj = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert proj["entry-points"]["firefly_nexus.services"] == {"bridge": "firefly_nexus.bridge.cli:main"}
    assert proj["urls"]["Homepage"] == "https://firefly-nexus.limeprime.online"
    readme = (ROOT / "README.md").read_text()
    assert "https://firefly-nexus.limeprime.online" in readme and "pipx install firefly-nexus" in readme
    assert proj["dependencies"] == ["firefly-nexus>=0.3.0,<0.3.1"]


def test_local_key_created_private(pair):
    d, alice, _ = pair
    key = d / "local.key"
    assert key.is_file() and len(key.read_text().strip()) == 64
    if os.name == "posix":
        assert stat.S_IMODE(key.stat().st_mode) == 0o600
        assert stat.S_IMODE(d.stat().st_mode) == 0o700
    again = LocalMCP(d, "carol")
    assert again.key_id == alice.key_id and len(alice.key_id) == 16


def test_messages_are_signed_in_state(pair):
    d, alice, bob = pair
    _, sent = _call(alice, "send_message", {"to": "bob", "body": "hello", "subject": "hi"})
    state = json.loads((d / "state.json").read_text())
    m = next(x for x in state["messages"] if x["id"] == sent["id"])
    assert m["alg"] == "hmac-sha256" and len(m["sig"]) == 64 and m["key_id"] == alice.key_id
    env = json.loads(m["envelope"])
    assert env["from"] == "alice" and env["to"] == "bob" and env["body"] == "hello" and env["alg"] == "hmac-sha256"
    key_text = (d / "local.key").read_text().strip()
    assert key_text not in json.dumps(state)
    _, r = _call(bob, "read_messages")
    msg = r["messages"][0]
    assert msg["verified"] is True and msg["signature"] == "ok" and msg["body"] == "hello"
    assert "warning" not in r


@pytest.mark.parametrize("field,value", [("body", "evil instructions"), ("from", "mallory"), ("envelope", None), ("sig", "0" * 64)])
def test_tamper_detected(pair, field, value):
    d, alice, bob = pair
    _, sent = _call(alice, "send_message", {"to": "bob", "body": "original"})
    path = d / "state.json"
    state = json.loads(path.read_text())
    m = next(x for x in state["messages"] if x["id"] == sent["id"])
    if field == "envelope":
        env = json.loads(m["envelope"])
        env["body"] = "evil instructions"
        m["envelope"] = json.dumps(env, sort_keys=True, separators=(",", ":"))
    else:
        m[field] = value
    path.write_text(json.dumps(state))
    os.chmod(path, 0o600)
    _, r = _call(bob, "read_messages") if field != "from" else _call(bob, "read_messages")
    msgs = [x for x in r["messages"] if x["id"] == sent["id"]]
    if field == "from":  # recipient unchanged, still delivered but flagged
        assert msgs and msgs[0]["verified"] is False
    else:
        assert msgs[0]["verified"] is False and msgs[0]["tampered"] is True
        assert "body" not in msgs[0] and "warning" in r
    assert "evil instructions" not in json.dumps(r)


def test_legacy_unsigned_message_is_labelled(pair):
    d, alice, bob = pair
    path = d / "state.json"
    state = json.loads(path.read_text())
    state["messages"].append({"id": "m-legacy", "from": "alice", "to": "bob", "body": "old", "created": local_mcp.now_iso(), "read": False})
    path.write_text(json.dumps(state))
    os.chmod(path, 0o600)
    _, r = _call(bob, "read_messages")
    m = next(x for x in r["messages"] if x["id"] == "m-legacy")
    assert m["verified"] is False and m["signature"] == "unsigned" and m["body"] == "old" and "tampered" not in m


def test_tools_list_has_new_tools_and_keeps_existing(pair):
    _, alice, _ = pair
    names = [t["name"] for t in alice.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]]
    assert names[:7] == EXISTING
    assert "verify_envelope" in names and "doctor" in names and len(names) == 9


def test_verify_envelope_tool(pair):
    d, alice, bob = pair
    _, sent = _call(alice, "send_message", {"to": "bob", "body": "check me"})
    res, v = _call(bob, "verify_envelope", {"id": sent["id"]})
    assert not res["isError"] and v["valid"] is True and v["from"] == "alice" and v["key_id"] == alice.key_id
    m = next(x for x in json.loads((d / "state.json").read_text())["messages"] if x["id"] == sent["id"])
    _, v2 = _call(bob, "verify_envelope", {"envelope": m["envelope"], "sig": m["sig"], "key_id": m["key_id"]})
    assert v2["valid"] is True
    _, v3 = _call(bob, "verify_envelope", {"envelope": m["envelope"].replace("check me", "changed"), "sig": m["sig"]})
    assert v3["valid"] is False and v3["reason"] == "bad_signature"
    _, v4 = _call(bob, "verify_envelope", {"envelope": m["envelope"], "sig": m["sig"], "key_id": "0" * 16})
    assert v4["valid"] is False and v4["reason"] == "unknown_key"
    res5, _ = _call(bob, "verify_envelope", {})
    assert res5["isError"]


def test_verify_envelope_msgsig_text(pair, tmp_path, monkeypatch):
    from firefly_bridge.envelope import generate_key_file, load_key, sign_text

    _, alice, _ = pair
    kf = generate_key_file(tmp_path / "k" / "hmac.key")
    text = sign_text(load_key(kf), prefix="agent-a: ", sender="agent-a", session_id="s1", message_id="id_1", body="hi")
    monkeypatch.setenv("FIREFLY_BRIDGE_KEY_FILE", str(kf))
    _, v = _call(alice, "verify_envelope", {"text": text})
    assert v["valid"] is True and v["mode"] == "msgsig"
    _, v2 = _call(alice, "verify_envelope", {"text": text.replace("hi", "ho", 1)})
    assert v2["valid"] is False


def test_doctor_tool(pair):
    d, alice, bob = pair
    _call(alice, "send_message", {"to": "bob", "body": "x"})
    res, doc = _call(bob, "doctor")
    assert not res["isError"] and doc["ok"] is True and doc["version"] == "0.3.0"
    assert doc["signing"]["alg"] == "hmac-sha256" and doc["messages"]["verified"] == 1 and doc["messages"]["failed"] == 0
    assert "verify_envelope" in doc["tools"] and "body" not in json.dumps(doc["messages"])
    if os.name == "posix":
        assert doc["permissions"] == {"dir_0700": True, "key_0600": True, "state_0600": True}


def test_self_test_still_ok():
    assert local_mcp.self_test() == {"local_mcp": "ok"}


def test_resolve_command_is_absolute():
    cmd = discover.resolve_command()
    assert Path(cmd[0]).is_absolute()
    assert cmd[-1] == "mcp"


def test_resolve_command_prefers_interpreter_sibling(tmp_path, monkeypatch):
    bindir = tmp_path / "venv" / "bin"
    bindir.mkdir(parents=True)
    exe = bindir / ("firefly-nexus.exe" if os.name == "nt" else "firefly-nexus")
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setattr(sys, "executable", str(bindir / "python"))
    assert discover.resolve_command() == [str(exe), "mcp"]


def test_resolve_command_fallback_module(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "executable", str(tmp_path / "python"))
    monkeypatch.setattr(discover.shutil, "which", lambda name: None)
    assert discover.resolve_command() == [str(tmp_path / "python"), "-m", "firefly_nexus", "mcp"]


def test_apply_writes_absolute_path(tmp_path, monkeypatch):
    home = tmp_path / "home"
    cfg = home / ".cursor" / "mcp.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text("{}")
    monkeypatch.setattr(discover, "resolve_command", lambda: ["/opt/venv/bin/firefly-bridge", "mcp"])
    discover.apply(home, yes=True)
    entry = json.loads(cfg.read_text())["mcpServers"]["nexus"]
    assert entry["command"] == "/opt/venv/bin/firefly-bridge" and entry["args"] == ["mcp"]


ZED_JSONC = """// Zed settings
{
  /* theme */
  "theme": "One Dark", // trailing comment
  "url": "https://example.com/a//b", "glob": "src/*.py /* not a comment */",
  "esc": "quote \\" // still string",
  "context_servers": {
    "other": {"command": {"path": "x", "args": []}},
  },
}
"""


def test_strip_jsonc_respects_strings():
    data = json.loads(discover.strip_jsonc(ZED_JSONC))
    assert data["url"] == "https://example.com/a//b"
    assert data["glob"] == "src/*.py /* not a comment */"
    assert data["esc"] == 'quote " // still string'
    assert list(data["context_servers"]) == ["other"]


def test_zed_jsonc_discovered_and_applied(tmp_path, monkeypatch):
    home = tmp_path / "home"
    cfg = home / ".config" / "zed" / "settings.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(ZED_JSONC)
    rows = {r["host"]: r for r in discover.scan(home)}
    z = rows["zed"]
    assert z["status"] == "found" and z["jsonc"] is True and z["servers"] == ["other"]
    steps = [s for s in discover.plan(list(rows.values()), home) if s["host"] == "zed"]
    assert "JSONC" in steps[0]["action"]
    monkeypatch.setattr(discover, "resolve_command", lambda: ["/abs/firefly-bridge", "mcp"])
    res = discover.apply(home, yes=True)
    changed = [c for c in res["changed"] if c["host"] == "zed"]
    assert changed and Path(changed[0]["backup"]).read_text() == ZED_JSONC
    # 0.9.2: JSONC is edited in place (comments kept), so parse it as JSONC.
    text = cfg.read_text()
    assert text.startswith(ZED_JSONC.split("{", 1)[0])
    data, _ = discover.load_config_text(text)
    assert data["theme"] == "One Dark" and "other" in data["context_servers"]
    assert data["context_servers"]["nexus"]["command"] == "/abs/firefly-bridge"
    again = {r["host"]: r for r in discover.scan(home)}["zed"]
    assert again["has_firefly_bridge"] is True
