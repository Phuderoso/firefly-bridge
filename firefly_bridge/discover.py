"""firefly-bridge discover: find known AI-host MCP configs on this machine.

Default is READ-ONLY: nothing is created or changed. Only a closed allowlist of declarative
config files is inspected (never a recursive scan of $HOME, never .env, SSH, token or
credential files). From each JSON only the presence of MCP server sections and the server
NAMES are read; values under env, headers, Authorization or any secret are never read out,
printed or logged.

Live SQLite databases (openbot.db, any .db/.sqlite, -wal/-shm) are never opened, copied or
written. A host whose configuration lives only in a database is reported as
"detected (manual / runtime-level)".

JSONC configs (Zed's settings.json, VS Code-style files) are read with // and /* */ comments and
trailing commas stripped outside strings. --apply rewrites such a file as plain JSON (comments
are not carried over; the timestamped backup keeps the original byte for byte).

The entry written by --apply uses the ABSOLUTE path of the firefly-bridge executable that is
running discover (a venv install keeps working when the AI host has a different PATH).

--apply is opt-in and also needs --yes (explicit consent). It prints the plan, creates a
timestamped backup of each JSON it changes, writes atomically (temp file + rename), touches
only the "firefly-bridge" entry at the host's global level, preserves every other entry, and
writes ~/.firefly-bridge/registry.json with mode 0600 (metadata only, never secrets).
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ENTRY_NAME = "firefly-bridge"
DB_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm", ".sqlite-wal", ".sqlite-shm")
DEFAULT_COMMAND = ["firefly-bridge", "mcp"]  # local-first stdio MCP server (alias: local-mcp)

# Closed allowlist. paths are relative to the home directory; db lists database locations that
# are only checked for existence (never opened). section is the JSON key holding MCP servers.
HOSTS: list[dict[str, Any]] = [
    {"host": "cursor", "paths": [".cursor/mcp.json"], "section": ["mcpServers"], "fmt": "json"},
    {"host": "claude-desktop", "paths": [
        ".config/Claude/claude_desktop_config.json",
        "Library/Application Support/Claude/claude_desktop_config.json",
        "AppData/Roaming/Claude/claude_desktop_config.json",
    ], "section": ["mcpServers"], "fmt": "json"},
    {"host": "claude-code", "paths": [".claude.json"], "section": ["mcpServers"], "fmt": "json"},
    {"host": "windsurf", "paths": [".codeium/windsurf/mcp_config.json"], "section": ["mcpServers"], "fmt": "json"},
    {"host": "continue", "paths": [".continue/config.json"], "section": ["mcpServers"], "fmt": "json"},
    {"host": "zed", "paths": [".config/zed/settings.json"], "section": ["context_servers"], "fmt": "json"},
    {"host": "openclaw", "paths": [".openclaw/openclaw.json"], "section": ["mcp", "servers"], "fmt": "json"},
    {"host": "openbot", "paths": [], "db": [".openbot/openbot.db", "openbot.db", ".config/openbot/openbot.db"], "section": [], "fmt": "db"},
    {"host": "vscode", "paths": [
        ".config/Code/User/mcp.json",
        "Library/Application Support/Code/User/mcp.json",
        "AppData/Roaming/Code/User/mcp.json",
    ], "section": ["servers"], "fmt": "json"},
    {"host": "gemini-cli", "paths": [".gemini/settings.json"], "section": ["mcpServers"], "fmt": "json"},
]

# Hosts whose per-user config lives under the OS config dir (APPDATA on Windows, which can be
# redirected away from %USERPROFILE%\AppData\Roaming). Checked under %APPDATA% on Windows
# when scanning the real user (no --home override).
WINDOWS_APPDATA_PATHS: dict[str, str] = {
    "claude-desktop": "Claude/claude_desktop_config.json",
    "vscode": "Code/User/mcp.json",
}


def resolve_command() -> list[str]:
    """Absolute command for the local stdio MCP server, robust to venv installs.

    Order: the firefly-bridge script next to the running interpreter (venv/bin or Scripts),
    then firefly-bridge on PATH, then <python> -m firefly_bridge mcp.
    """
    names = ("firefly-bridge.exe", "firefly-bridge") if os.name == "nt" else ("firefly-bridge",)
    exe_dir = Path(sys.executable).parent if sys.executable else None
    if exe_dir is not None:
        for n in names:
            cand = exe_dir / n
            if cand.is_file() and os.access(cand, os.X_OK):
                return [str(cand.absolute()), "mcp"]
    found = shutil.which("firefly-bridge")
    if found:
        return [str(Path(found).absolute()), "mcp"]
    if sys.executable:
        return [str(Path(sys.executable).absolute()), "-m", "firefly_bridge", "mcp"]
    return list(DEFAULT_COMMAND)


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas outside JSON strings."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ValueError("unterminated block comment")
            out.append(" ")
            i = j + 2
        elif c in "}]":
            k = len(out) - 1
            while k >= 0 and out[k] in " \t\r\n":
                k -= 1
            if k >= 0 and out[k] == ",":
                del out[k]
            out.append(c)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def load_config_text(raw: str) -> tuple[Any, bool]:
    """Parse JSON, falling back to JSONC. Returns (data, was_jsonc)."""
    try:
        return json.loads(raw), False
    except ValueError:
        return json.loads(strip_jsonc(raw)), True


class DiscoverError(Exception):
    pass


def is_database_path(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith(DB_SUFFIXES)


def _home(home: str | Path | None) -> Path:
    return Path(home).expanduser() if home else Path.home()


def _server_names(data: Any, section: list[str]) -> tuple[bool, list[str]]:
    node = data
    for key in section:
        if not isinstance(node, dict) or key not in node:
            return False, []
        node = node[key]
    if isinstance(node, dict):
        return True, sorted(str(k) for k in node.keys())
    if isinstance(node, list):  # Continue uses a list of {"name": ...}
        names = [str(x.get("name")) for x in node if isinstance(x, dict) and isinstance(x.get("name"), str)]
        return True, sorted(names)
    return True, []


def scan(home: str | Path | None = None) -> list[dict[str, Any]]:
    base = _home(home)
    rows: list[dict[str, Any]] = []
    for h in HOSTS:
        row: dict[str, Any] = {"host": h["host"], "status": "not found", "config": None}
        if h["fmt"] == "db":
            found = [p for p in h["db"] if (base / p).exists()]
            if found:
                row["status"] = "detected (manual / runtime-level)"
                row["config"] = str(base / found[0])
                row["note"] = "configuration lives in a live database; discover never opens it"
            rows.append(row)
            continue
        candidates = [base / rel for rel in h["paths"]]
        if home is None and h["host"] in WINDOWS_APPDATA_PATHS:
            appdata = os.environ.get("APPDATA")
            if appdata:
                candidates.append(Path(appdata) / WINDOWS_APPDATA_PATHS[h["host"]])
        for p in candidates:
            if is_database_path(p):
                continue
            if not p.is_file():
                continue
            row["config"] = str(p)
            try:
                data, jsonc = load_config_text(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                row["status"] = "found (not valid JSON; left untouched)"
                break
            present, names = _server_names(data, h["section"])
            row["status"] = "found"
            if jsonc:
                row["jsonc"] = True
            row["mcp_section"] = present
            row["servers"] = names
            row["has_firefly_bridge"] = ENTRY_NAME in names
            row["apply_supported"] = h["host"] != "continue" or not isinstance(_section_node(data, h["section"]), list)
            break
        rows.append(row)
    return rows


def _section_node(data: Any, section: list[str]) -> Any:
    node = data
    for key in section:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def plan(rows: list[dict[str, Any]], home: str | Path | None = None) -> list[dict[str, Any]]:
    base = _home(home)
    steps = []
    for r in rows:
        if r["status"] != "found":
            continue
        if r.get("has_firefly_bridge"):
            steps.append({"host": r["host"], "config": r["config"], "action": "none (firefly-bridge entry already present)"})
        elif not r.get("apply_supported", True):
            steps.append({"host": r["host"], "config": r["config"], "action": "manual (list-style servers; not edited)"})
        else:
            action = "add mcp server entry '" + ENTRY_NAME + "'"
            if r.get("jsonc"):
                action += " (JSONC: comments are not kept; backup keeps the original)"
            steps.append({"host": r["host"], "config": r["config"], "action": action})
    steps.append({"host": "registry", "config": str(base / ".firefly-bridge" / "registry.json"), "action": "write local registry (mode 0600, metadata only)"})
    return steps


def _atomic_write(path: Path, text: str, mode: int) -> None:
    if is_database_path(path):
        raise DiscoverError("refusing to write a database file: " + path.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        if hasattr(os, "fchmod"):  # not available on Windows
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


_SECRET_KEYS = ("token", "secret", "password", "authorization", "api_key", "apikey", "env", "headers")


def _assert_no_secrets(obj: Any) -> None:
    """The registry is metadata only: refuse any secret-looking key before writing it."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if any(s in str(k).lower() for s in _SECRET_KEYS):
                raise DiscoverError("refusing to write a secret-looking key to registry.json")
            _assert_no_secrets(v)
    elif isinstance(obj, list):
        for v in obj:
            _assert_no_secrets(v)


def apply(home: str | Path | None = None, *, yes: bool = False, mailbox_url: str | None = None,
          command: list[str] | None = None) -> dict[str, Any]:
    if not yes:
        raise DiscoverError("--apply needs explicit consent: re-run with --apply --yes after reading the plan")
    base = _home(home)
    rows = scan(base)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    changed: list[dict[str, Any]] = []
    cmd = command or resolve_command()
    entry: dict[str, Any] = {"command": cmd[0], "args": cmd[1:]}
    if mailbox_url and ("?" in mailbox_url or "@" in mailbox_url.split("//", 1)[-1]):
        raise DiscoverError("--mailbox-url must not carry credentials or query strings")
    if mailbox_url:
        entry["env"] = {"FIREFLY_BRIDGE_MAILBOX_URL": mailbox_url}
    for r in rows:
        if r["status"] != "found" or r.get("has_firefly_bridge") or not r.get("apply_supported", True):
            continue
        p = Path(r["config"])
        if is_database_path(p):
            raise DiscoverError("refusing to touch a database file: " + p.name)
        raw = p.read_text(encoding="utf-8")
        data, _jsonc = load_config_text(raw)
        h = next(x for x in HOSTS if x["host"] == r["host"])
        node = data
        for key in h["section"]:
            if not isinstance(node.get(key), dict):
                node[key] = {}
            node = node[key]
        if ENTRY_NAME in node:
            continue
        node[ENTRY_NAME] = dict(entry)
        if h["host"] == "vscode":
            node[ENTRY_NAME] = {"type": "stdio", **node[ENTRY_NAME]}
        # Each host gets its own local identity (no secret: just the host slug).
        node[ENTRY_NAME]["env"] = {**entry.get("env", {}), "FIREFLY_BRIDGE_AGENT": r["host"]}
        mode = stat.S_IMODE(p.stat().st_mode)
        backup = p.with_name(p.name + ".bak-" + stamp)
        if is_database_path(backup):
            raise DiscoverError("refusing backup path")
        _atomic_write(backup, raw, mode)
        _atomic_write(p, json.dumps(data, indent=2, ensure_ascii=False) + chr(10), mode)
        changed.append({"host": r["host"], "config": str(p), "backup": str(backup)})
    reg_dir = base / ".firefly-bridge"
    reg = reg_dir / "registry.json"
    registry = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "hosts": [{k: r.get(k) for k in ("host", "status", "config", "servers", "has_firefly_bridge") if k in r} for r in rows],
        "changed": changed,
    }
    if mailbox_url:
        registry["mailbox_url"] = mailbox_url
    registry["command"] = list(cmd)
    _assert_no_secrets(registry)
    reg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(reg_dir, 0o700)
    _atomic_write(reg, json.dumps(registry, indent=2, ensure_ascii=False) + chr(10), 0o600)
    os.chmod(reg, 0o600)
    return {"changed": changed, "registry": str(reg), "hosts": rows}


def render_text(rows: list[dict[str, Any]], steps: list[dict[str, Any]]) -> str:
    out = ["firefly-bridge discover (read-only): known AI host configs"]
    for r in rows:
        line = "  - " + r["host"] + ": " + r["status"]
        if r.get("config"):
            line += "  " + r["config"]
        if r.get("servers") is not None:
            line += "  servers=[" + ", ".join(r["servers"]) + "]"
        out.append(line)
    out.append("plan (nothing written; use --apply --yes to apply):")
    for s in steps:
        out.append("  - " + s["host"] + ": " + s["action"] + "  " + s["config"])
    return chr(10).join(out)


def cli(args: Any) -> int:
    home = getattr(args, "home", None)
    rows = scan(home)
    steps = plan(rows, home)
    if not getattr(args, "apply", False):
        if getattr(args, "json", False):
            print(json.dumps({"read_only": True, "hosts": rows, "plan": steps}, indent=2, ensure_ascii=False))
        else:
            print(render_text(rows, steps))
        return 0
    print(json.dumps({"plan": steps}, indent=2, ensure_ascii=False))
    try:
        res = apply(home, yes=getattr(args, "yes", False), mailbox_url=getattr(args, "mailbox_url", None))
    except DiscoverError as e:
        print("discover: " + str(e), file=sys.stderr)
        return 2
    print(json.dumps({"applied": True, "changed": res["changed"], "registry": res["registry"]}, indent=2, ensure_ascii=False))
    return 0
