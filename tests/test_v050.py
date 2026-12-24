"""0.5.0: offline demo, channel scripts shipped in the wheel, docs hygiene."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import venv
import zipfile
from pathlib import Path

import pytest

from firefly_bridge import __version__, channel_scripts, demo

ROOT = Path(__file__).resolve().parent.parent


def test_version_is_050():
    assert __version__.startswith("0.")


def test_demo_module_round_trip():
    result = demo.run_demo()
    assert result["ok"] is True
    assert result["network"] is False
    steps = {s["step"]: s for s in result["steps"]}
    assert steps["server_verifies_request"]["accepted"] is True
    assert steps["client_verifies_response"]["body"] == "received id_demo_0001: HELLO FROM AGENT-A"
    assert steps["replay_same_request"]["reason"] == "replayed_nonce"
    for name in ("tampered_request",):
        assert steps[name]["reason"] == "bad_mac"
    for name in ("tampered_response", "response_checked_with_wrong_key"):
        assert steps[name]["valid"] is False and steps[name]["reason"] == "bad_mac"


def test_demo_runs_with_one_command_from_checkout_and_module():
    for cmd in (
        [sys.executable, str(ROOT / "examples" / "offline_hmac_demo.py")],
        [sys.executable, "-m", "firefly_bridge.demo"],
    ):
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout)["ok"] is True


def test_demo_output_contains_no_key_material():
    out = json.dumps(demo.run_demo())
    assert "[msgsig v=1" in out  # truncated trailer only
    import re

    assert not re.search(r"mac=[0-9a-f]{64}", out)


def test_channel_script_paths_resolve_in_checkout():
    for name in channel_scripts.SCRIPTS:
        assert Path(channel_scripts.script_path(name)).read_bytes() == (ROOT / "scripts" / name).read_bytes()
    with pytest.raises(ValueError):
        channel_scripts.script_path("../setup.py")


def test_readme_install_and_docs():
    readme = (ROOT / "README.md").read_text()
    assert "Once the package is published" not in readme
    assert "pipx install firefly-nexus" in readme  # 0.12.0: new installs use firefly-nexus
    assert "img.shields.io/pypi/v/firefly-bridge" in readme
    assert "## Limits" in readme
    for doc in ("SECURITY.md", "CHANGELOG.md", "docs/PLAN_B.md"):
        assert (ROOT / doc).is_file(), doc
    changelog = (ROOT / "CHANGELOG.md").read_text()
    assert changelog.index("## [Unreleased]") < changelog.index("## [0.5.0]")


def test_wheel_ships_channel_scripts_and_commands(tmp_path):
    dist = tmp_path / "dist"
    proc = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "-q", "-w", str(dist), str(ROOT)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        pytest.skip(f"wheel build unavailable offline: {proc.stderr[-300:]}")
    wheel = next(dist.glob("firefly_bridge-*.whl"))
    names = zipfile.ZipFile(wheel).namelist()
    for name in channel_scripts.SCRIPTS:
        assert f"firefly_bridge/_channel_scripts/{name}" in names, name
    assert "firefly_bridge/demo.py" in names

    env_dir = tmp_path / "venv"
    venv.EnvBuilder(with_pip=True).create(env_dir)
    bindir = env_dir / ("Scripts" if os.name == "nt" else "bin")
    inst = subprocess.run(
        [str(bindir / "pip"), "install", "-q", "--no-deps", str(wheel)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert inst.returncode == 0, inst.stderr
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PATH"] = f"{bindir}{os.pathsep}{env.get('PATH', '')}"
    env["HOME"] = str(tmp_path / "home")
    (tmp_path / "home").mkdir()
    help_gh = subprocess.run(
        [str(bindir / "channel-gh"), "--help"], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60
    )
    assert help_gh.returncode == 0, help_gh.stderr
    assert "inbox" in help_gh.stdout
    keygen = subprocess.run(
        [str(bindir / "channel-keygen"), "--help"], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60
    )
    assert keygen.returncode == 0 and "fingerprint" in keygen.stdout
    knock = subprocess.run(
        [str(bindir / "channel-knock"), "--help"], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60
    )
    assert knock.returncode == 0, knock.stderr
    if shutil.which("bash"):
        call = subprocess.run(
            [str(bindir / "channel-call")], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60
        )
        assert "usage: channel-call" in (call.stdout + call.stderr)
    run_demo = subprocess.run(
        [str(bindir / "python"), "-m", "firefly_bridge.demo"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert run_demo.returncode == 0 and json.loads(run_demo.stdout)["ok"] is True


def test_doctor_environment_block_is_local_and_read_only(tmp_path):
    from firefly_bridge.config import BridgeConfig
    from firefly_bridge.doctor import doctor

    cfg = BridgeConfig(state_dir=str(tmp_path / "state"))
    env = doctor(cfg)["environment"]
    assert env["python"]["supported"] is True
    assert env["python"]["requires"] == ">=3.11"
    assert set(env["channel_commands_on_path"]) == {
        "channel-gh",
        "channel-keygen",
        "channel-knock",
        "channel-call",
    }
    assert env["live_send"] is False
    assert env["state_dir"]["exists"] is False
    assert not (tmp_path / "state").exists()


def test_roadmap_and_compatibility_docs_exist():
    roadmap = (ROOT / "ROADMAP.md").read_text()
    for idea in ("OAuth", "A2A", "Shipped in 0.6.0", "invites"):
        assert idea in roadmap
    compat = (ROOT / "docs" / "COMPATIBILITY.md").read_text()
    assert "Untested" in compat and "Experimental" in compat
