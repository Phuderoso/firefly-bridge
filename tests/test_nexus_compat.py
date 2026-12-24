"""Compatibility tests for firefly-bridge 0.12.0 (now a compatibility package for Firefly Nexus).

Covers old code that imports firefly_bridge, the old firefly-bridge command, and an old config.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

BIN = Path(sys.executable).parent


def run(exe: str, *args: str, env: dict | None = None):
    e = dict(os.environ)
    if env:
        e.update(env)
    return subprocess.run([str(BIN / exe), *args], capture_output=True, text=True, env=e, timeout=120)


# ------------------------------------------------------------------ old imports


def test_old_import_resolves_to_engine_modules():
    import firefly_bridge.envelope as old_env
    import firefly_nexus.bridge as engine
    import firefly_nexus.bridge.envelope as new_env

    import firefly_bridge

    assert old_env is new_env
    assert firefly_bridge.Bridge is engine.Bridge
    assert firefly_bridge.__version__ == engine.__version__
    assert firefly_bridge.__dist_version__ == "0.12.0"
    from firefly_bridge.messages import Receipt  # noqa: F401

    from firefly_bridge import envelope  # noqa: F401


def test_old_import_emits_deprecation_warning():
    code = "import warnings; warnings.simplefilter('always'); import firefly_bridge"
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0
    assert "DeprecationWarning" in p.stderr and "firefly_nexus.bridge" in p.stderr


def test_patching_old_module_path_affects_engine():
    from unittest.mock import patch

    import firefly_nexus.bridge.privacy as privacy

    with patch("firefly_bridge.privacy.redact_text", return_value="patched"):
        assert privacy.redact_text("x") == "patched"


def test_python_dash_m_old_names():
    p = subprocess.run([sys.executable, "-m", "firefly_bridge", "-V"], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0 and p.stdout.strip() == "firefly-bridge 0.12.0"
    p = subprocess.run([sys.executable, "-m", "firefly_bridge.demo"], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr


# ------------------------------------------------------------------ old CLI


def test_old_cli_warns_on_stderr_and_forwards():
    p = run("firefly-bridge", "--help")
    assert p.returncode == 0
    assert p.stdout.startswith("usage: firefly-bridge ")
    assert "now" in p.stderr and "firefly-nexus" in p.stderr
    assert len([ln for ln in p.stderr.splitlines() if ln.strip()]) == 1


def test_old_cli_notice_can_be_silenced():
    p = run("firefly-bridge", "--help", env={"FIREFLY_BRIDGE_NO_NOTICE": "1"})
    assert p.returncode == 0 and p.stderr == ""


def test_old_cli_keeps_exit_codes_and_json_stdout(tmp_path):
    p = run("firefly-bridge", "no-such-command")
    assert p.returncode == 2
    p = run("firefly-bridge", "discover", "--home", str(tmp_path), "--json", env={"HOME": str(tmp_path)})
    assert p.returncode == 0, p.stderr
    json.loads(p.stdout)  # stdout stays pure JSON


def test_old_cli_version():
    p = run("firefly-bridge", "--version")
    assert p.returncode == 0 and p.stdout.strip() == "firefly-bridge 0.12.0"


def test_channel_scripts_still_installed():
    for name in ("channel", "channel-gh", "channel-keygen", "channel-knock"):
        assert (BIN / name).exists(), name
    p = run("channel-keygen", "--help")
    assert p.returncode == 0, p.stderr


# ------------------------------------------------------------------ three command names


def test_firefly_nexus_is_main_command_and_nexus_is_optional_shortcut():
    a = run("firefly-nexus", "--version")
    b = run("nexus", "--version")
    assert a.returncode == 0 and a.stdout.strip() == "firefly-nexus 0.3.0"
    assert b.returncode == 0 and b.stdout == a.stdout and b.stderr == a.stderr
    for cmd in ("send", "who", "inbox"):
        x = run("firefly-nexus", cmd, "--help")
        y = run("nexus", cmd, "--help")
        assert x.returncode == 0, x.stderr
        assert y.stdout == x.stdout
        assert x.stdout.startswith("usage: firefly-nexus " + cmd)


def test_help_documents_firefly_nexus():
    p = run("firefly-nexus", "--help")
    assert "usage: firefly-nexus" in p.stdout
    assert "nexus is an optional shortcut" in p.stdout


# ------------------------------------------------------------------ old config and data paths


OLD_CONFIG = """# config written for firefly-bridge 0.11.0
[channel_roster]
owner = "Chefe"
"""


def test_old_config_file_still_read(tmp_path):
    from firefly_bridge import speaker

    cfg = tmp_path / "config.toml"
    cfg.write_text(OLD_CONFIG, encoding="utf-8")
    names = [n for n in dir(speaker) if n.startswith("load_") and "config" in n]
    if not names:
        pytest.skip("no config loader found")
    loaded = getattr(speaker, names[0])(cfg)
    assert "Chefe" in json.dumps(loaded, default=str)


def test_old_default_config_location_unchanged(tmp_path, monkeypatch):
    from firefly_bridge import config

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    paths = [str(getattr(config, n)()) for n in dir(config)
             if n.endswith("config_path") and callable(getattr(config, n))
             and getattr(config, n).__code__.co_argcount == 0]
    assert paths and all("firefly-bridge" in p for p in paths), paths


def test_old_host_config_entry_is_left_alone(tmp_path):
    from firefly_bridge import discover

    (tmp_path / ".cursor").mkdir()
    old = {"mcpServers": {"firefly-bridge": {"command": "/old/venv/bin/firefly-bridge", "args": ["mcp"]}}}
    cfg = tmp_path / ".cursor" / "mcp.json"
    cfg.write_text(json.dumps(old), encoding="utf-8")
    discover.apply(str(tmp_path), yes=True)
    assert json.loads(cfg.read_text(encoding="utf-8")) == old


def test_new_host_config_entry_is_named_nexus_with_absolute_firefly_nexus(tmp_path):
    from firefly_bridge import discover

    (tmp_path / ".cursor").mkdir()
    cfg = tmp_path / ".cursor" / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
    discover.apply(str(tmp_path), yes=True)
    servers = json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]
    assert "nexus" in servers and "firefly-bridge" not in servers
    cmd = servers["nexus"]["command"]
    assert Path(cmd).is_absolute() and Path(cmd).name.startswith("firefly-nexus"), cmd


def test_local_mailbox_dir_unchanged(tmp_path):
    p = run("firefly-bridge", "hello", "--as", "compat-test", env={"HOME": str(tmp_path)})
    assert p.returncode == 0, p.stderr
    assert (tmp_path / ".firefly-bridge" / "local-mailbox").exists()
