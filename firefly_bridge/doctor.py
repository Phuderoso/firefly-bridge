"""Read-only offline diagnostics; snapshots are not live scheduler evidence."""

import hashlib
import json
import os
import platform
import shutil
import stat
import sys
import time
from pathlib import Path

from firefly_bridge import __version__
from firefly_bridge.privacy import safe


def doctor(cfg):
    path = Path(cfg.state_dir) / "status.json"
    result = {
        "version": __version__,
        "mode": "read_only_local_snapshot",
        "requested_session_id": cfg.session_id,
        "remote_state": "unknown",
        "scheduler": {
            "state": "unknown",
            "expiry": "unknown",
            "seven_day_estimate": "unavailable_without_creation_time",
        },
        "permission_profiles": [
            {"sender": s, "permission_mode": cfg.permission_mode_for(s)}
            for s in cfg.agent_names()
        ],
        "turn_attestation": "experimental_not_live_validated",
    }
    if path.exists():
        try:
            age = time.time() - path.stat().st_mtime
            snapshot = json.loads(path.read_text())
            result["snapshot_age_s"] = age
            result["snapshot"] = snapshot
            result["remote_state"] = "unknown"  # doctor never claims live verification
        except (ValueError, OSError):
            result["snapshot"] = "unavailable"
    socket = Path(cfg.socket_path) if cfg.socket_path else None
    if socket and socket.exists():
        info = socket.lstat()
        result["leader_socket"] = {
            "is_socket": stat.S_ISSOCK(info.st_mode),
            "mode": oct(stat.S_IMODE(info.st_mode)),
        }
    else:
        result["leader_socket"] = "missing_or_not_configured"
    digest = hashlib.sha256()
    for source in sorted(Path(__file__).parent.glob("*.py")):
        digest.update(source.name.encode())
        digest.update(source.read_bytes())
    result["source_sha256"] = digest.hexdigest()
    result["environment"] = environment_checks(cfg)
    result.update(local_mcp_check())
    return safe(result)


def local_mcp_check() -> dict:
    """Isolated self-test of the local stdio MCP server (temp dir; the real mailbox is never touched)."""
    from firefly_bridge.local_mcp import self_test

    out = self_test()
    if out.get("local_mcp") == "ok":
        out["status"] = "OK"
    return out


def environment_checks(cfg) -> dict:
    """Local, read-only setup checks. Nothing here contacts the network or a session."""
    state = Path(cfg.state_dir).expanduser()
    probe = state if state.exists() else state.parent
    config_env = os.environ.get("FIREFLY_BRIDGE_CONFIG")
    try:
        from firefly_bridge.config import default_config_path

        config_path = Path(config_env).expanduser() if config_env else default_config_path()
        config_found = config_path.is_file()
    except Exception:  # pragma: no cover - defensive
        config_found = False
    scripts = {}
    for name in ("channel-gh", "channel-keygen", "channel-knock", "channel-call"):
        beside_python = Path(sys.executable).parent / name
        scripts[name] = shutil.which(name) is not None or beside_python.is_file()
    system = platform.system() or "unknown"
    return {
        "python": {
            "version": platform.python_version(),
            "supported": sys.version_info >= (3, 11),
            "requires": ">=3.11",
        },
        "os": {
            "system": system,
            "unix_sockets_and_flock": os.name == "posix",
            "ci_tested": system == "Linux",
        },
        "config_file_found": config_found,
        "live_send": bool(getattr(cfg, "live_send", False)),
        "state_dir": {
            "exists": state.is_dir(),
            "writable": probe.is_dir() and os.access(probe, os.W_OK),
        },
        "gh_cli_found": shutil.which("gh") is not None,
        "channel_commands_on_path": scripts,
    }
