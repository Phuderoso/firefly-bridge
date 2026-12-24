"""0.9.2: discover wires terminal harnesses (Grok-TUI, Codex CLI, Gemini CLI, OpenCode).

Schemas checked against upstream docs and a real install (see docs/ECOSYSTEMS.md):
- Grok-TUI  ~/.grok/config.toml          [mcp_servers.<name>] command, args, env (TOML)
- Codex CLI ~/.codex/config.toml          [mcp_servers.<name>] command, args, env (TOML; $CODEX_HOME)
- Gemini    ~/.gemini/settings.json       mcpServers.<name> command, args, env (JSON)
- OpenCode  ~/.config/opencode/opencode.json(c)  mcp.<name> {type: local, command: [..], enabled, environment}
            (V2 docs: mcp.servers.<name> without enabled, used only when the file already has it)
"""

from __future__ import annotations

import builtins
import io
import json
import os
import tomllib
from pathlib import Path

import pytest

from firefly_bridge import discover

EXE = "/abs/venv/bin/firefly-bridge"
SECRET = "sk-super-secret-value-do-not-print-0092"

GROK_TOML = """# Grok TUI config
[ui]
theme = "dark"   # keep me

[mcp_servers.organism-memory]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-memory"]
enabled = true
startup_timeout_sec = 30

[mcp_servers.organism-memory.env]
MEMORY_FILE_PATH = "/tmp/m.json"

[mcp_servers.ani]
url = "https://example.invalid/mcp"
enabled = true

[privacy]
telemetry = false
"""

CODEX_TOML = """model = "gpt-5"
approval_policy = "on-request"

# servers
[mcp_servers.docs]
command = "docs-server"
args = ["--port", "4000"]
env = { API_KEY = "SECRET_PLACEHOLDER" }

[profiles.fast]
model = "gpt-5-mini"
""".replace("SECRET_PLACEHOLDER", SECRET)

GEMINI_JSON = json.dumps({"theme": "Default", "mcpServers": {"other": {"command": "x", "env": {"API_KEY": SECRET}}},
                          "mcp": {"allowed": ["other"]}}, indent=2)

OPENCODE_JSONC = """{
  "$schema": "https://opencode.ai/config.json",
  // default model
  "model": "openrouter/some-model",
  "provider": {
    "openrouter": { "options": { "apiKey": "{env:OPENROUTER_API_KEY}" } }, // keep
  },
}
"""


def make_home(tmp_path: Path) -> Path:
    h = tmp_path / "home"
    for rel, text in ((".grok/config.toml", GROK_TOML), (".codex/config.toml", CODEX_TOML),
                      (".gemini/settings.json", GEMINI_JSON), (".config/opencode/opencode.jsonc", OPENCODE_JSONC)):
        p = h / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    (h / ".grok" / "worktrees.db").write_bytes(b"SQLite format 3\x00" + bytes(32))
    return h


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    monkeypatch.delenv("CODEX_HOME", raising=False)
    return make_home(tmp_path)


def rows_by_host(home):
    return {r["host"]: r for r in discover.scan(home)}


def test_allowlist_has_thirteen_hosts_and_new_terminal_harnesses():
    hosts = [h["host"] for h in discover.HOSTS]
    assert len(hosts) == len(set(hosts)) == 13
    for h in ("grok-tui", "codex", "gemini-cli", "opencode"):
        assert h in hosts
    by = {h["host"]: h for h in discover.HOSTS}
    assert by["grok-tui"]["paths"] == [".grok/config.toml"] and by["grok-tui"]["fmt"] == "toml"
    assert by["codex"]["paths"] == [".codex/config.toml"] and by["codex"]["fmt"] == "toml"
    assert by["gemini-cli"]["paths"] == [".gemini/settings.json"]
    assert by["opencode"]["paths"] == [".config/opencode/opencode.json", ".config/opencode/opencode.jsonc"]


def test_detection_reads_only_server_names(home, capsys):
    r = rows_by_host(home)
    assert r["grok-tui"]["status"] == "found" and r["grok-tui"]["toml"] is True
    assert r["grok-tui"]["servers"] == ["ani", "organism-memory"]
    assert r["codex"]["servers"] == ["docs"]
    assert r["gemini-cli"]["servers"] == ["other"]
    assert r["opencode"]["status"] == "found" and r["opencode"]["jsonc"] is True
    assert r["opencode"]["mcp_section"] is False and r["opencode"]["servers"] == []
    assert all(not v.get("has_firefly_bridge") for k, v in r.items() if k in ("grok-tui", "codex", "gemini-cli", "opencode"))
    code = discover.cli(type("A", (), {"home": str(home), "apply": False, "json": True})())
    out = capsys.readouterr().out
    assert code == 0 and SECRET not in out and "MEMORY_FILE_PATH" not in out


def test_dry_run_changes_nothing(home, capsys):
    before = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
    from firefly_bridge.cli import main
    assert main(["discover", "--home", str(home)]) == 0
    assert main(["discover", "--home", str(home), "--json"]) == 0
    out = capsys.readouterr().out
    assert "grok-tui" in out and "codex" in out and "opencode" in out and "TOML" in out
    assert {p: p.read_bytes() for p in home.rglob("*") if p.is_file()} == before


def test_apply_requires_yes(home):
    with pytest.raises(discover.DiscoverError):
        discover.apply(home)


def test_apply_writes_exact_shapes_and_backups(home):
    res = discover.apply(home, yes=True)
    changed = {c["host"]: c for c in res["changed"]}
    assert set(changed) >= {"grok-tui", "codex", "gemini-cli", "opencode"}
    originals = {"grok-tui": GROK_TOML, "codex": CODEX_TOML, "gemini-cli": GEMINI_JSON, "opencode": OPENCODE_JSONC}
    for host, orig in originals.items():
        assert Path(changed[host]["backup"]).read_text() == orig

    grok_text = (home / ".grok/config.toml").read_text()
    assert grok_text.startswith(GROK_TOML)  # existing bytes and comments untouched
    g = tomllib.loads(grok_text)
    assert g["mcp_servers"]["firefly-bridge"] == {"command": EXE, "args": ["mcp"], "env": {"FIREFLY_BRIDGE_AGENT": "grok-tui"}}
    assert g["mcp_servers"]["organism-memory"]["env"]["MEMORY_FILE_PATH"] == "/tmp/m.json"
    assert g["ui"]["theme"] == "dark" and g["privacy"]["telemetry"] is False

    codex_text = (home / ".codex/config.toml").read_text()
    assert codex_text.startswith(CODEX_TOML)
    c = tomllib.loads(codex_text)
    assert c["mcp_servers"]["firefly-bridge"] == {"command": EXE, "args": ["mcp"], "env": {"FIREFLY_BRIDGE_AGENT": "codex"}}
    assert c["mcp_servers"]["docs"]["env"]["API_KEY"] == SECRET and c["profiles"]["fast"]["model"] == "gpt-5-mini"

    gm = json.loads((home / ".gemini/settings.json").read_text())
    assert gm["mcpServers"]["firefly-bridge"] == {"command": EXE, "args": ["mcp"], "env": {"FIREFLY_BRIDGE_AGENT": "gemini-cli"}}
    assert gm["mcpServers"]["other"]["env"]["API_KEY"] == SECRET and gm["mcp"] == {"allowed": ["other"]}

    oc_text = (home / ".config/opencode/opencode.jsonc").read_text()
    assert "// default model" in oc_text and "// keep" in oc_text  # comments kept
    oc, jsonc = discover.load_config_text(oc_text)
    assert jsonc is True
    assert oc["mcp"]["firefly-bridge"] == {"type": "local", "command": [EXE, "mcp"], "enabled": True,
                                           "environment": {"FIREFLY_BRIDGE_AGENT": "opencode"}}
    assert oc["provider"]["openrouter"]["options"]["apiKey"] == "{env:OPENROUTER_API_KEY}"
    assert (home / ".grok" / "worktrees.db").read_bytes().startswith(b"SQLite format 3")
    reg = json.loads((home / ".firefly-bridge/registry.json").read_text())
    assert SECRET not in json.dumps(reg)


def test_apply_is_idempotent(home):
    discover.apply(home, yes=True)
    snap = {p: p.read_bytes() for p in home.rglob("*") if p.is_file() and ".bak-" not in p.name and "registry" not in p.name}
    res = discover.apply(home, yes=True)
    assert res["changed"] == []
    after = {p: p.read_bytes() for p in home.rglob("*") if p.is_file() and ".bak-" not in p.name and "registry" not in p.name}
    assert after == snap
    r = rows_by_host(home)
    for h in ("grok-tui", "codex", "gemini-cli", "opencode"):
        assert r[h]["has_firefly_bridge"] is True
    steps = {s["host"]: s["action"] for s in discover.plan(list(r.values()), home)}
    assert steps["codex"].startswith("none")


def test_toml_text_appended_exactly_once(home):
    discover.apply(home, yes=True)
    discover.apply(home, yes=True)
    t = (home / ".codex/config.toml").read_text()
    assert t.count("[mcp_servers.firefly-bridge]") == 1 and t.count("[mcp_servers.firefly-bridge.env]") == 1


def test_toml_without_trailing_newline_and_empty_file(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    (h / ".codex").mkdir(parents=True)
    (h / ".codex/config.toml").write_text('model = "x"')
    (h / ".grok").mkdir()
    (h / ".grok/config.toml").write_text("")
    discover.apply(h, yes=True)
    assert tomllib.loads((h / ".codex/config.toml").read_text())["model"] == "x"
    assert tomllib.loads((h / ".grok/config.toml").read_text())["mcp_servers"]["firefly-bridge"]["command"] == EXE


def test_toml_crlf_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    (h / ".codex").mkdir(parents=True)
    p = h / ".codex/config.toml"
    p.write_bytes(b'model = "x"\r\n[mcp_servers.a]\r\ncommand = "a"\r\n')
    discover.apply(h, yes=True)
    raw = p.read_bytes()
    assert raw.startswith(b'model = "x"\r\n[mcp_servers.a]\r\ncommand = "a"\r\n') and b"\r\n[mcp_servers.firefly-bridge]\r\n" in raw
    assert set(tomllib.loads(raw.decode())["mcp_servers"]) == {"a", "firefly-bridge"}


def test_toml_path_with_quotes_and_backslashes(tmp_path, monkeypatch):
    weird = 'C:\\Users\\A "B"\\venv\\Scripts\\firefly-bridge.exe'
    monkeypatch.setattr(discover, "resolve_command", lambda: [weird, "mcp"])
    h = tmp_path / "h"
    (h / ".codex").mkdir(parents=True)
    (h / ".codex/config.toml").write_text("")
    discover.apply(h, yes=True)
    assert tomllib.loads((h / ".codex/config.toml").read_text())["mcp_servers"]["firefly-bridge"]["command"] == weird


def test_toml_mailbox_env(home):
    discover.apply(home, yes=True, mailbox_url="https://bridge.example.workers.dev")
    c = tomllib.loads((home / ".codex/config.toml").read_text())
    assert c["mcp_servers"]["firefly-bridge"]["env"] == {"FIREFLY_BRIDGE_MAILBOX_URL": "https://bridge.example.workers.dev",
                                                       "FIREFLY_BRIDGE_AGENT": "codex"}


def test_inline_mcp_servers_table_is_left_untouched(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    (h / ".codex").mkdir(parents=True)
    p = h / ".codex/config.toml"
    original = 'mcp_servers = { a = { command = "a" } }\n'
    p.write_text(original)
    res = discover.apply(h, yes=True)
    assert p.read_text() == original
    assert [s["host"] for s in res["skipped"]] == ["codex"]
    assert not list(p.parent.glob("config.toml.bak-*"))


def test_mcp_servers_not_a_table_is_left_untouched(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    (h / ".grok").mkdir(parents=True)
    p = h / ".grok/config.toml"
    p.write_text('mcp_servers = "nope"\n')
    res = discover.apply(h, yes=True)
    assert p.read_text() == 'mcp_servers = "nope"\n' and res["skipped"][0]["host"] == "grok-tui"


@pytest.mark.parametrize("rel,text,word", [
    (".codex/config.toml", "[mcp_servers\nbroken", "TOML"),
    (".grok/config.toml", "a = = 1", "TOML"),
    (".gemini/settings.json", "{not json", "JSON"),
    (".config/opencode/opencode.jsonc", "{ /* unterminated", "JSON"),
])
def test_invalid_syntax_reported_and_untouched(tmp_path, monkeypatch, rel, text, word):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    p = h / rel
    p.parent.mkdir(parents=True)
    p.write_text(text)
    row = [r for r in discover.scan(h) if r["config"] == str(p)][0]
    assert row["status"] == "found (not valid " + word + "; left untouched)"
    discover.apply(h, yes=True)
    assert p.read_text() == text and not list(p.parent.glob(p.name + ".bak-*"))


@pytest.mark.parametrize("rel,text", [
    (".codex/config.toml", CODEX_TOML),
    (".grok/config.toml", GROK_TOML),
    (".gemini/settings.json", GEMINI_JSON),
    (".config/opencode/opencode.jsonc", OPENCODE_JSONC),
])
def test_symlinked_config_is_never_written(tmp_path, monkeypatch, rel, text):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    real = tmp_path / "dotfiles" / Path(rel).name
    real.parent.mkdir(parents=True)
    real.write_text(text)
    link = h / rel
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    row = [r for r in discover.scan(h) if r["config"] == str(link)][0]
    assert row["symlink"] is True and row["apply_supported"] is False
    step = [s for s in discover.plan([row], h) if s["config"] == str(link)][0]
    assert "symlink" in step["action"]
    res = discover.apply(h, yes=True)
    assert link.is_symlink() and real.read_text() == text
    assert not list(link.parent.glob("*.bak-*"))
    # a symlink seen at scan time is reported as skipped, like one that appears later
    assert {"host": row["host"], "config": str(link), "reason": "symlink"} in res["skipped"]


def test_symlink_created_after_scan_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = make_home(tmp_path)
    real_scan = discover.scan
    target = tmp_path / "elsewhere.toml"
    target.write_text(CODEX_TOML)

    def racing_scan(home=None):
        rows = real_scan(home)
        p = h / ".codex/config.toml"
        p.unlink()
        p.symlink_to(target)
        return rows

    monkeypatch.setattr(discover, "scan", racing_scan)
    res = discover.apply(h, yes=True)
    assert {"host": "codex", "config": str(h / ".codex/config.toml"), "reason": "symlink"} in res["skipped"]
    assert target.read_text() == CODEX_TOML


def test_database_never_opened(home, monkeypatch):
    real_open, real_io_open, real_os_open = builtins.open, io.open, os.open

    def check(p):
        try:
            name = os.fspath(p)
        except TypeError:
            return
        if str(name).lower().endswith((".db", "-wal", "-shm", ".sqlite")):
            raise AssertionError("opened db " + str(name))

    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: (check(p), real_open(p, *a, **k))[1])
    monkeypatch.setattr(io, "open", lambda p, *a, **k: (check(p), real_io_open(p, *a, **k))[1])
    monkeypatch.setattr(os, "open", lambda p, *a, **k: (check(p), real_os_open(p, *a, **k))[1])
    discover.scan(home)
    discover.apply(home, yes=True)


def test_opencode_plain_json_and_existing_v1_servers(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    p = h / ".config/opencode/opencode.json"
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"mcp": {"x": {"type": "local", "command": ["x"], "enabled": True}}}))
    r = rows_by_host(h)["opencode"]
    assert r["servers"] == ["x"] and "schema" not in r
    discover.apply(h, yes=True)
    d = json.loads(p.read_text())
    assert d["mcp"]["firefly-bridge"]["enabled"] is True and d["mcp"]["x"]["command"] == ["x"]


def test_opencode_v2_layout_kept(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    p = h / ".config/opencode/opencode.jsonc"
    p.parent.mkdir(parents=True)
    p.write_text('{\n  // v2\n  "mcp": {\n    "servers": {\n      "y": { "type": "local", "command": ["y"] },\n    },\n  },\n}\n')
    r = rows_by_host(h)["opencode"]
    assert r["schema"] == "v2" and r["servers"] == ["y"]
    discover.apply(h, yes=True)
    d, _ = discover.load_config_text(p.read_text())
    assert d["mcp"]["servers"]["firefly-bridge"] == {"type": "local", "command": [EXE, "mcp"],
                                                     "environment": {"FIREFLY_BRIDGE_AGENT": "opencode"}}
    assert "firefly-bridge" not in d["mcp"] and "// v2" in p.read_text()
    assert rows_by_host(h)["opencode"]["has_firefly_bridge"] is True


def test_opencode_json_preferred_over_jsonc(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    d = h / ".config/opencode"
    d.mkdir(parents=True)
    (d / "opencode.json").write_text("{}")
    (d / "opencode.jsonc").write_text("{}")
    assert rows_by_host(h)["opencode"]["config"] == str(d / "opencode.json")


def test_codex_home_env_honoured_only_for_real_user(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    fake_home = tmp_path / "realhome"
    fake_home.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    ch = tmp_path / "codexhome"
    ch.mkdir()
    (ch / "config.toml").write_text('model = "m"\n')
    monkeypatch.setenv("CODEX_HOME", str(ch))
    row = {r["host"]: r for r in discover.scan(None)}["codex"]
    assert row["config"] == str(ch / "config.toml")
    res = discover.apply(None, yes=True)
    assert any(c["host"] == "codex" and c["config"] == str(ch / "config.toml") for c in res["changed"])
    # with an explicit --home the env var is ignored
    other = tmp_path / "other"
    other.mkdir()
    assert {r["host"]: r for r in discover.scan(other)}["codex"]["status"] == "not found"


def test_backup_keeps_file_mode(home):
    p = home / ".codex/config.toml"
    os.chmod(p, 0o600)
    res = discover.apply(home, yes=True)
    b = Path([c for c in res["changed"] if c["host"] == "codex"][0]["backup"])
    assert (p.stat().st_mode & 0o777) == 0o600 and (b.stat().st_mode & 0o777) == 0o600


# --- JSONC text insertion unit tests -------------------------------------------------------

@pytest.mark.parametrize("raw", [
    "{}",
    "{\n}\n",
    '{"a": 1}',
    '{\n  "a": 1,\n}\n',
    '// c\n{\n\t"a": {"b": [1, 2, {"c": "}"}]}, /* x */\n\t"d": "//no"\n}\n',
    '{\n  "mcp": {\n    "z": {"type": "local", "command": ["z"], "enabled": true} // z\n  }\n}',
])
def test_jsonc_insert_roundtrip(raw):
    data, _ = discover.load_config_text(raw)
    expected = json.loads(json.dumps(data))
    expected.setdefault("mcp", {})["firefly-bridge"] = {"type": "local", "command": ["e"]}
    new = discover.jsonc_insert(raw, ["mcp", "firefly-bridge"], {"type": "local", "command": ["e"]}, expected)
    assert new is not None
    assert discover.load_config_text(new)[0] == expected
    for frag in ("// c", "/* x */", "// z"):
        if frag in raw:
            assert frag in new


def test_jsonc_insert_refuses_non_object_parent():
    raw = '{"mcp": [1]}'
    assert discover.jsonc_insert(raw, ["mcp", "firefly-bridge"], {}, {"mcp": {"firefly-bridge": {}}}) is None


def test_version_is_092():
    from firefly_bridge import __version__
    assert __version__ == "0.11.0"

# FIR-150 review follow-up: symlinks already wired or not valid are reported as skipped too.

def _link(tmp_path, h, rel, text):
    real = tmp_path / "dotfiles" / Path(rel).name
    real.parent.mkdir(parents=True, exist_ok=True)
    real.write_text(text)
    link = h / rel
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(real)
    return link, real


def _wired(text):
    return text.rstrip("\n") + '\n\n[mcp_servers.firefly-bridge]\ncommand = "firefly-bridge"\nargs = ["mcp"]\n'


def test_symlinked_config_already_wired_is_reported_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    text = _wired(CODEX_TOML)
    link, real = _link(tmp_path, h, ".codex/config.toml", text)
    row = [r for r in discover.scan(h) if r["config"] == str(link)][0]
    assert row["has_firefly_bridge"] is True and row["symlink"] is True
    res = discover.apply(h, yes=True)
    assert {"host": "codex", "config": str(link), "reason": "symlink"} in res["skipped"]
    assert link.is_symlink() and real.read_text() == text
    assert not list(link.parent.glob("*.bak-*"))


@pytest.mark.parametrize("rel,text,word,host", [
    (".codex/config.toml", "[mcp_servers\nbroken", "TOML", "codex"),
    (".gemini/settings.json", "{not json", "JSON", "gemini-cli"),
])
def test_symlinked_config_not_valid_is_flagged_and_reported(tmp_path, monkeypatch, rel, text, word, host):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    link, real = _link(tmp_path, h, rel, text)
    row = [r for r in discover.scan(h) if r["config"] == str(link)][0]
    assert row["status"] == "found (not valid " + word + "; left untouched)"
    assert row["symlink"] is True and row["apply_supported"] is False
    res = discover.apply(h, yes=True)
    assert {"host": host, "config": str(link), "reason": "symlink"} in res["skipped"]
    assert link.is_symlink() and real.read_text() == text


def test_only_reports_symlink_only_for_that_host(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = make_home(tmp_path)
    codex = h / ".codex/config.toml"
    codex_text = codex.read_text()
    real = tmp_path / "dotfiles-codex.toml"
    codex.rename(real)
    codex.symlink_to(real)
    grok = h / ".grok/config.toml"
    grok_text = grok.read_text()
    greal = tmp_path / "dotfiles-grok.toml"
    grok.rename(greal)
    grok.symlink_to(greal)
    res = discover.apply(h, yes=True, only="codex")
    assert {"host": "codex", "config": str(codex), "reason": "symlink"} in res["skipped"]
    assert not [s for s in res["skipped"] if s["host"] != "codex"]
    assert res["changed"] == []
    assert codex.is_symlink() and real.read_text() == codex_text
    assert grok.is_symlink() and greal.read_text() == grok_text
    # the other way round: --only grok-tui reports the grok symlink, not codex
    res = discover.apply(h, yes=True, only="grok-tui")
    assert {"host": "grok-tui", "config": str(grok), "reason": "symlink"} in res["skipped"]
    assert not [s for s in res["skipped"] if s["host"] != "grok-tui"]


def test_continue_list_style_is_manual_not_skipped(tmp_path, monkeypatch):
    monkeypatch.setattr(discover, "resolve_command", lambda: [EXE, "mcp"])
    h = tmp_path / "h"
    p = h / ".continue/config.json"
    p.parent.mkdir(parents=True)
    text = json.dumps({"models": [], "mcpServers": [{"name": "other", "command": "x"}]}, indent=2) + "\n"
    p.write_text(text)
    row = [r for r in discover.scan(h) if r["config"] == str(p)][0]
    assert row["apply_supported"] is False and not row.get("symlink")
    res = discover.apply(h, yes=True)
    assert not [s for s in res["skipped"] if s["host"] == "continue"]
    assert not [c for c in res["changed"] if c["host"] == "continue"]
    assert p.read_text() == text
