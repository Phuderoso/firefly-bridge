"""0.9.3: discover --only <host> (scoped apply), --as, OpenBot on macOS, hello / inbox."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from types import SimpleNamespace

import pytest

from firefly_bridge import cli, discover, hello

EXE = "/abs/venv/bin/firefly-bridge"


def _home(tmp_path: Path) -> Path:
    (tmp_path / ".grok").mkdir()
    (tmp_path / ".grok" / "config.toml").write_text('[ui]\ntheme = "dark"\n', encoding="utf-8")
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".cursor" / "mcp.json").write_text('{"mcpServers": {"x": {"command": "x"}}}\n', encoding="utf-8")
    (tmp_path / ".gemini").mkdir()
    (tmp_path / ".gemini" / "settings.json").write_text("{}\n", encoding="utf-8")
    return tmp_path


def test_only_writes_just_that_host(tmp_path):
    home = _home(tmp_path)
    cursor_before = (home / ".cursor" / "mcp.json").read_bytes()
    gemini_before = (home / ".gemini" / "settings.json").read_bytes()
    res = discover.apply(home, yes=True, command=[EXE, "mcp"], only="grok-tui")
    assert [c["host"] for c in res["changed"]] == ["grok-tui"]
    doc = tomllib.loads((home / ".grok" / "config.toml").read_text(encoding="utf-8"))
    entry = doc["mcp_servers"]["firefly-bridge"]
    assert entry["command"] == EXE and entry["env"]["FIREFLY_BRIDGE_AGENT"] == "grok-tui"
    assert (home / ".cursor" / "mcp.json").read_bytes() == cursor_before
    assert (home / ".gemini" / "settings.json").read_bytes() == gemini_before
    assert not list((home / ".cursor").glob("*.bak-*"))
    reg = json.loads((home / ".firefly-bridge" / "registry.json").read_text())
    assert reg["only"] == "grok-tui"


def test_only_with_agent_name(tmp_path):
    home = _home(tmp_path)
    discover.apply(home, yes=True, command=[EXE, "mcp"], only="grok-tui", agent="Nova")
    doc = tomllib.loads((home / ".grok" / "config.toml").read_text(encoding="utf-8"))
    assert doc["mcp_servers"]["firefly-bridge"]["env"]["FIREFLY_BRIDGE_AGENT"] == "Nova"


def test_as_needs_only_and_valid_name(tmp_path):
    home = _home(tmp_path)
    with pytest.raises(discover.DiscoverError):
        discover.apply(home, yes=True, command=[EXE, "mcp"], agent="Nova")
    with pytest.raises(discover.DiscoverError):
        discover.apply(home, yes=True, command=[EXE, "mcp"], only="grok-tui", agent="/etc/passwd")


def test_only_unknown_and_openbot_refused(tmp_path):
    home = _home(tmp_path)
    with pytest.raises(discover.DiscoverError):
        discover.apply(home, yes=True, command=[EXE, "mcp"], only="nope")
    with pytest.raises(discover.DiscoverError) as e:
        discover.apply(home, yes=True, command=[EXE, "mcp"], only="openbot")
    assert "grok-tui" in str(e.value)
    assert not list((home / ".grok").glob("*.bak-*"))


def test_only_all_13_hosts_known():
    assert len(discover.HOST_NAMES) == 13
    for h in discover.HOST_NAMES:
        if h != "openbot":
            assert discover._check_only(h.upper()) == h


def test_plan_only_and_missing_host(tmp_path):
    home = _home(tmp_path)
    rows = discover.scan(home)
    steps = discover.plan(rows, home, "grok-tui")
    assert [s["host"] for s in steps] == ["grok-tui", "registry"]
    steps = discover.plan(rows, home, "codex")
    assert steps[0]["host"] == "codex" and steps[0]["action"].startswith("none (not found")


def test_openbot_macos_path_detected_never_opened(tmp_path, monkeypatch):
    db = tmp_path / "Library" / "Application Support" / "OpenBot" / "openbot.db"
    db.parent.mkdir(parents=True)
    db.write_bytes(b"SQLite format 3\x00 not really")
    opened = []
    real_open = open

    def spy(path, *a, **k):
        if str(path).endswith(".db"):
            opened.append(path)
        return real_open(path, *a, **k)

    monkeypatch.setattr("builtins.open", spy)
    rows = {r["host"]: r for r in discover.scan(tmp_path)}
    assert rows["openbot"]["status"].startswith("detected")
    assert "--only grok-tui" in rows["openbot"]["note"] and "--only opencode" in rows["openbot"]["note"]
    assert opened == []
    text = discover.render_text(list(rows.values()), discover.plan(list(rows.values()), tmp_path))
    assert "--only grok-tui" in text and "hello --as" in text


def test_cli_discover_only_preview(tmp_path, capsys):
    home = _home(tmp_path)
    rc = cli.main(["discover", "--only", "grok-tui", "--home", str(home)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "plan for --only grok-tui" in out and "cursor: add" not in out
    assert not (home / ".firefly-bridge" / "registry.json").exists()
    rc = cli.main(["discover", "--only", "bogus", "--home", str(home)])
    assert rc == 2


def test_cli_discover_only_apply(tmp_path, capsys):
    home = _home(tmp_path)
    rc = cli.main(["discover", "--apply", "--yes", "--only", "grok-tui", "--as", "Nova", "--home", str(home)])
    assert rc == 0
    out = capsys.readouterr().out
    assert '"only": "grok-tui"' in out and "hello --as" in out
    assert "firefly-bridge" in (home / ".grok" / "config.toml").read_text()
    assert "firefly-bridge" not in (home / ".cursor" / "mcp.json").read_text()


def test_hello_registers_lists_and_sends(tmp_path):
    d = str(tmp_path / "mb")
    first = hello.hello("firefly", directory=d, role="Lead developer", platform="grok")
    assert first["participants"] == [] and "nobody else" in first["next"][0]
    out = hello.hello("Nova", directory=d, platform="grok-tui", to="firefly", message="oi Firefly")
    assert out["sent"]["to"] == "firefly"
    assert [p["name"] for p in out["participants"]] == ["firefly"]
    assert any("--to \"firefly\"" in n for n in out["next"])
    box = hello.inbox("firefly", directory=d)
    assert box["total"] == 1 and box["messages"][0]["from"] == "Nova"
    assert box["messages"][0]["verified"] is True and box["messages"][0]["body"] == "oi Firefly"
    hello.inbox("firefly", directory=d, mark_read=True)
    assert hello.inbox("firefly", directory=d)["total"] == 0
    assert hello.inbox("firefly", directory=d, include_read=True)["total"] == 1


def test_hello_cli_errors(tmp_path, capsys):
    d = str(tmp_path / "mb")
    assert cli.main(["hello", "--as", "x/../../etc", "--dir", d]) == 2
    assert cli.main(["hello", "--as", "Nova", "--to", "firefly", "--dir", d]) == 2
    assert cli.main(["hello", "--as", "Nova", "--to", "ghost", "--message", "oi", "--dir", d]) == 2
    assert cli.main(["hello", "--as", "Nova", "--dir", d, "--json"]) == 0
    assert cli.main(["inbox", "--as", "Nova", "--dir", d]) == 0
    assert "hello" in cli._SUBCOMMANDS and "inbox" in cli._SUBCOMMANDS


def test_hello_cli_args_namespace(tmp_path, capsys):
    ns = SimpleNamespace(cmd="hello", agent_as="Nova", dir=str(tmp_path), role=None, platform=None,
                         alias=["N"], to=None, message=None, json=False)
    assert hello.cli(ns) == 0
    assert "Hello, Nova" in capsys.readouterr().out
