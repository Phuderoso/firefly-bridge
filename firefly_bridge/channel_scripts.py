"""Launchers so the GitHub comment channel scripts install with the wheel.

The scripts under ``scripts/`` are shipped as package data in
``firefly_bridge/_channel_scripts/`` (see ``pyproject.toml``). Each console
entry point runs the matching script with the current interpreter, so
``pip install firefly-bridge`` also gives ``channel-gh``, ``channel-keygen``,
``channel-knock`` and ``channel-call`` on PATH. The files in ``scripts/`` stay
the source of truth; the build copies them.
"""

from __future__ import annotations

import os
import shutil
import sys
from importlib import resources
from pathlib import Path

SCRIPTS = ("channel-gh", "channel-keygen", "channel-knock", "channel-call", "channel-keygen-smoke")


def script_path(name: str) -> str:
    if name not in SCRIPTS:
        raise ValueError(f"unknown channel script: {name}")
    packaged = resources.files("firefly_bridge").joinpath("_channel_scripts", name)
    if packaged.is_file():
        return str(packaged)
    # Editable install or source checkout: use scripts/ next to the package.
    checkout = Path(__file__).resolve().parent.parent / "scripts" / name
    if checkout.is_file():
        return str(checkout)
    raise SystemExit(f"channel_script_missing: {name}")


def _run(name: str) -> int:
    path = script_path(name)
    argv = sys.argv[1:]
    if name == "channel-call":
        bash = shutil.which("bash")
        if not bash:
            sys.stderr.write('{"error": "bash_not_found"}\n')
            return 2
        os.execv(bash, [bash, path, *argv])
    os.execv(sys.executable, [sys.executable, path, *argv])
    return 0  # pragma: no cover


def channel_gh() -> int:
    return _run("channel-gh")


def channel_keygen() -> int:
    return _run("channel-keygen")


def channel_knock() -> int:
    return _run("channel-knock")


def channel_call() -> int:
    return _run("channel-call")
