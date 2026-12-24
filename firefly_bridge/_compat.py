"""Compatibility commands: ``firefly-bridge`` warns once on stderr and runs the engine.

The notice goes to stderr so JSON on stdout and MCP over stdio stay byte-compatible.
Set FIREFLY_BRIDGE_NO_NOTICE=1 to silence it.
"""

from __future__ import annotations

import os
import sys

NOTICE = ("firefly-bridge: this command is now `firefly-nexus` (Firefly Nexus); "
          "`firefly-bridge` keeps working as a compatibility shortcut.")


def _notice() -> None:
    if os.environ.get("FIREFLY_BRIDGE_NO_NOTICE", "").strip() in ("1", "true", "yes"):
        return
    try:
        sys.stderr.write(NOTICE + "\n")
        sys.stderr.flush()
    except (OSError, ValueError):  # pragma: no cover - closed stderr
        pass


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    _notice()
    if args and args[0] in ("-V", "--version"):
        from firefly_bridge import __dist_version__ as __version__

        print(f"firefly-bridge {__version__}")
        return 0
    from firefly_nexus.bridge import cli

    return cli.main(argv, prog="firefly-bridge")


def main_channel(argv: list[str] | None = None) -> int:
    _notice()
    from firefly_nexus.bridge import cli

    old = cli.PROG
    cli.PROG = "firefly-bridge"
    try:
        return cli.main_channel(argv)
    finally:
        cli.PROG = old


def _script(name: str) -> int:
    from firefly_nexus.bridge import channel_scripts

    return getattr(channel_scripts, name)()


def channel_gh() -> int:
    return _script("channel_gh")


def channel_keygen() -> int:
    return _script("channel_keygen")


def channel_knock() -> int:
    return _script("channel_knock")


def channel_call() -> int:
    return _script("channel_call")
