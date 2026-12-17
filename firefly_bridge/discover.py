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
trailing commas stripped outside strings. Since 0.9.2, --apply edits such a file in place as
text, so comments and formatting are kept (see below); only if that edit does not parse back
to the expected data does it fall back to a plain-JSON rewrite. The timestamped backup always
keeps the original byte for byte.

TOML configs (Grok-TUI ~/.grok/config.toml, Codex CLI ~/.codex/config.toml) are parsed with the
standard-library tomllib. --apply never re-serialises them: it appends one
[mcp_servers.firefly-bridge] table (plus its .env sub-table) at the end of the file, so every
existing byte, comment and table is kept, then re-parses the result and only writes it when the
parsed document equals the original plus exactly that one entry.

JSONC files (OpenCode opencode.jsonc, Zed settings.json) are edited in place as text since 0.9.2:
the new member is inserted into the existing object, comments and formatting are kept, and the
result must parse to the expected data (otherwise discover falls back to a plain-JSON rewrite;
the backup always keeps the original byte for byte).

Symlinked config files are never written (os.replace would turn a managed dotfile into a plain
file); they are reported as "manual".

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
import tomllib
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
    {"host": "openbot", "paths": [], "db": [
        "Library/Application Support/OpenBot/openbot.db",  # macOS desktop app (0.9.3)
        ".openbot/openbot.db", "openbot.db", ".config/openbot/openbot.db",
        "AppData/Roaming/OpenBot/openbot.db",
    ], "section": [], "fmt": "db"},
    {"host": "vscode", "paths": [
        ".config/Code/User/mcp.json",
        "Library/Application Support/Code/User/mcp.json",
        "AppData/Roaming/Code/User/mcp.json",
    ], "section": ["servers"], "fmt": "json"},
    {"host": "gemini-cli", "paths": [".gemini/settings.json"], "section": ["mcpServers"], "fmt": "json"},
    # Terminal harnesses (0.9.2).
    # Grok-TUI (grok / grok-tui): ~/.grok/config.toml, [mcp_servers.<name>] command/args/env/enabled.
    {"host": "grok-tui", "paths": [".grok/config.toml"], "section": ["mcp_servers"], "fmt": "toml"},
    # Codex CLI (also the ChatGPT desktop app / IDE extension): $CODEX_HOME/config.toml,
    # default ~/.codex/config.toml, [mcp_servers.<name>] command/args/env.
    {"host": "codex", "paths": [".codex/config.toml"], "section": ["mcp_servers"], "fmt": "toml"},
    # OpenCode global config: ~/.config/opencode/opencode.json(c). Shipping releases (1.x) take
    # mcp.<name> = {type: "local", command: [exe, ...args], enabled, environment}; the V2 docs
    # move servers to mcp.servers.<name> (no "enabled"). discover writes V2 only when the file
    # already uses mcp.servers.
    {"host": "opencode", "paths": [".config/opencode/opencode.json", ".config/opencode/opencode.jsonc"],
     "section": ["mcp"], "section_v2": ["mcp", "servers"], "fmt": "json"},
]

# Hosts whose config dir can be moved by an environment variable (only honoured when scanning
# the real user, i.e. without --home).
ENV_HOME_PATHS: dict[str, tuple[str, str]] = {
    "codex": ("CODEX_HOME", "config.toml"),
}

# Hosts whose per-user config lives under the OS config dir (APPDATA on Windows, which can be
# redirected away from %USERPROFILE%\AppData\Roaming). Checked under %APPDATA% on Windows
# when scanning the real user (no --home override).
WINDOWS_APPDATA_PATHS: dict[str, str] = {
    "claude-desktop": "Claude/claude_desktop_config.json",
    "vscode": "Code/User/mcp.json",
}


HOST_NAMES: tuple[str, ...] = tuple(h["host"] for h in HOSTS)

OPENBOT_NOTE = (
    "OpenBot keeps its settings in a live database (never opened by discover). Its agents run "
    "through provider runtimes that read the provider's own config: an OpenBot agent on the "
    "grok provider -> discover --apply --yes --only grok-tui; on the opencode provider -> "
    "discover --apply --yes --only opencode. Then start a NEW session of that agent so it "
    "loads the new MCP entry."
)


def _check_only(only: str | None) -> str | None:
    if only is None:
        return None
    o = only.strip().lower()
    if o not in HOST_NAMES:
        raise DiscoverError("unknown host for --only: " + only[:40] + " (known: " + ", ".join(HOST_NAMES) + ")")
    if o == "openbot":
        raise DiscoverError("--only openbot: " + OPENBOT_NOTE)
    return o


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
                if h["host"] == "openbot":
                    row["note"] = OPENBOT_NOTE
            rows.append(row)
            continue
        candidates = [base / rel for rel in h["paths"]]
        if home is None and h["host"] in WINDOWS_APPDATA_PATHS:
            appdata = os.environ.get("APPDATA")
            if appdata:
                candidates.append(Path(appdata) / WINDOWS_APPDATA_PATHS[h["host"]])
        if home is None and h["host"] in ENV_HOME_PATHS:
            var, rel = ENV_HOME_PATHS[h["host"]]
            if os.environ.get(var):
                candidates.insert(0, Path(os.environ[var]).expanduser() / rel)
        for p in candidates:
            if is_database_path(p):
                continue
            if not p.is_file():
                continue
            row["config"] = str(p)
            jsonc = False
            try:
                raw = p.read_text(encoding="utf-8")
                if h["fmt"] == "toml":
                    data = tomllib.loads(raw)
                else:
                    data, jsonc = load_config_text(raw)
            except (OSError, ValueError):  # tomllib.TOMLDecodeError subclasses ValueError
                row["status"] = "found (not valid " + ("TOML" if h["fmt"] == "toml" else "JSON") + "; left untouched)"
                if p.is_symlink():  # an invalid symlink is still a symlink: flagged and never edited
                    row["symlink"] = True
                    row["apply_supported"] = False
                break
            section = host_section(h, data)
            present, names = _server_names(data, section)
            row["status"] = "found"
            if h["fmt"] == "toml":
                row["toml"] = True
            if jsonc:
                row["jsonc"] = True
            if section != h["section"]:
                row["schema"] = "v2"
            row["mcp_section"] = present
            row["servers"] = names
            row["has_firefly_bridge"] = ENTRY_NAME in names
            row["apply_supported"] = h["host"] != "continue" or not isinstance(_section_node(data, h["section"]), list)
            if p.is_symlink():
                row["symlink"] = True
                row["apply_supported"] = False
            break
        rows.append(row)
    return rows


def host_section(h: dict[str, Any], data: Any) -> list[str]:
    """Key path of the MCP server map for this host and this document."""
    v2 = h.get("section_v2")
    if v2 and isinstance(data, dict):
        mcp = data.get(v2[0])
        if isinstance(mcp, dict) and isinstance(mcp.get(v2[1]), dict) and "type" not in mcp[v2[1]]:
            return list(v2)
    return list(h["section"])


def _section_node(data: Any, section: list[str]) -> Any:
    node = data
    for key in section:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def plan(rows: list[dict[str, Any]], home: str | Path | None = None,
         only: str | None = None) -> list[dict[str, Any]]:
    base = _home(home)
    steps = []
    for r in rows:
        if only and r["host"] != only:
            continue
        if r["status"] != "found":
            if only:
                steps.append({"host": r["host"], "config": r.get("config") or "-",
                              "action": "none (" + r["status"] + "; nothing to edit for this host)"})
            continue
        if r.get("has_firefly_bridge"):
            steps.append({"host": r["host"], "config": r["config"], "action": "none (firefly-bridge entry already present)"})
        elif r.get("symlink"):
            steps.append({"host": r["host"], "config": r["config"], "action": "manual (config is a symlink; not edited)"})
        elif not r.get("apply_supported", True):
            steps.append({"host": r["host"], "config": r["config"], "action": "manual (list-style servers; not edited)"})
        else:
            action = "add mcp server entry '" + ENTRY_NAME + "'"
            if r.get("toml"):
                action += " (TOML: one table appended; existing content kept byte for byte)"
            elif r.get("jsonc"):
                action += " (JSONC: inserted in place, comments kept; backup keeps the original)"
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
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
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


def host_entry(host: str, cmd: list[str], env: dict[str, str], *, v2: bool = False) -> dict[str, Any]:
    """The firefly-bridge server entry in the shape each JSON host expects."""
    if host == "opencode":
        e: dict[str, Any] = {"type": "local", "command": list(cmd)}
        if not v2:
            e["enabled"] = True  # required by OpenCode 1.x (rejected config without it)
        e["environment"] = dict(env)
        return e
    e = {"command": cmd[0], "args": list(cmd[1:])}
    if host == "vscode":
        e = {"type": "stdio", **e}
    e["env"] = dict(env)
    return e


def _toml_str(s: str) -> str:
    """TOML basic string (JSON string escapes are a valid subset)."""
    return json.dumps(s, ensure_ascii=False)


def toml_with_entry(raw: str, cmd: list[str], env: dict[str, str]) -> str | None:
    """Append [mcp_servers.firefly-bridge] to a TOML document without re-serialising it.

    Returns None when the entry already exists. Raises DiscoverError when the original is not
    valid TOML or when the appended document would not parse to original + exactly this entry
    (for example mcp_servers written as an inline table); the file is then left untouched.
    """
    try:
        before = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as e:
        raise DiscoverError("not valid TOML; left untouched") from e
    servers = before.get("mcp_servers")
    if servers is not None and not isinstance(servers, dict):
        raise DiscoverError("mcp_servers is not a table; left untouched")
    if isinstance(servers, dict) and ENTRY_NAME in servers:
        return None
    nl = "\r\n" if "\r\n" in raw else "\n"
    block = [
        "# added by firefly-bridge discover --apply",
        "[mcp_servers." + ENTRY_NAME + "]",
        "command = " + _toml_str(cmd[0]),
        "args = [" + ", ".join(_toml_str(a) for a in cmd[1:]) + "]",
        "",
        "[mcp_servers." + ENTRY_NAME + ".env]",
    ] + [k + " = " + _toml_str(v) for k, v in env.items()]
    prefix = raw
    if prefix and not prefix.endswith(("\n", "\r")):
        prefix += nl
    if prefix.strip():
        prefix += nl
    new_text = prefix + nl.join(block) + nl
    try:
        after = tomllib.loads(new_text)
    except tomllib.TOMLDecodeError as e:
        raise DiscoverError("appending the table would break this TOML (inline mcp_servers?); left untouched") from e
    want = {"command": cmd[0], "args": list(cmd[1:]), "env": dict(env)}
    got = (after.get("mcp_servers") or {}).pop(ENTRY_NAME, None)
    if got != want:
        raise DiscoverError("appended table did not parse back as expected; left untouched")
    if not after.get("mcp_servers") and "mcp_servers" not in before:
        after.pop("mcp_servers", None)
    if after != before:
        raise DiscoverError("appending changed other TOML values; left untouched")
    return new_text


# --- comment-preserving JSONC insertion ---------------------------------------------------

def _skip_ws(t: str, i: int) -> int:
    n = len(t)
    while i < n:
        if t[i] in " \t\r\n":
            i += 1
        elif t.startswith("//", i):
            j = t.find("\n", i)
            i = n if j < 0 else j
        elif t.startswith("/*", i):
            j = t.find("*/", i + 2)
            if j < 0:
                raise ValueError("unterminated block comment")
            i = j + 2
        else:
            break
    return i


def _scan_string(t: str, i: int) -> int:
    i += 1
    while True:
        c = t[i]
        if c == "\\":
            i += 2
            continue
        i += 1
        if c == '"':
            return i


def _skip_value(t: str, i: int) -> int:
    i = _skip_ws(t, i)
    c = t[i]
    if c == '"':
        return _scan_string(t, i)
    if c == "{":
        return _parse_object(t, i)[0]
    if c == "[":
        i += 1
        while True:
            i = _skip_ws(t, i)
            if t[i] == "]":
                return i + 1
            i = _skip_ws(t, _skip_value(t, i))
            if t[i] == ",":
                i += 1
    j = i
    while j < len(t) and t[j] not in ",}] \t\r\n/":
        j += 1
    if j == i:
        raise ValueError("unexpected character")
    return j


def _parse_object(t: str, i: int) -> tuple[int, list[tuple[str, int, int, int]]]:
    """t[i] == '{'. Returns (index after '}', [(key, key_start, value_start, value_end)])."""
    members: list[tuple[str, int, int, int]] = []
    i += 1
    while True:
        i = _skip_ws(t, i)
        if t[i] == "}":
            return i + 1, members
        ks = i
        ke = _scan_string(t, i)
        key = json.loads(t[ks:ke])
        i = _skip_ws(t, ke)
        if t[i] != ":":
            raise ValueError("expected ':'")
        vs = _skip_ws(t, i + 1)
        ve = _skip_value(t, vs)
        members.append((key, ks, vs, ve))
        i = _skip_ws(t, ve)
        if t[i] == ",":
            i += 1


def _line_indent(t: str, i: int) -> str:
    ls = t.rfind("\n", 0, i) + 1
    k = ls
    while k < len(t) and t[k] in " \t":
        k += 1
    return t[ls:k]


def jsonc_insert(raw: str, path: list[str], value: Any, expected: Any) -> str | None:
    """Insert path=value into a JSONC document as text, keeping comments and layout.

    Missing intermediate objects are created. Returns None (caller falls back to a plain JSON
    rewrite) if the structure is unexpected or the result does not parse to *expected*.
    """
    try:
        start = _skip_ws(raw, 0)
        if raw[start] != "{":
            return None
        obj = start
        depth = 0
        while True:
            end, members = _parse_object(raw, obj)
            key = path[depth]
            hit = [m for m in members if m[0] == key]
            if hit and depth < len(path) - 1:
                if raw[hit[-1][2]] != "{":
                    return None
                obj = hit[-1][2]
                depth += 1
                continue
            if hit:
                return None  # entry already present
            break
        val: Any = value
        for k in reversed(path[depth + 1:]):
            val = {k: val}
        close = end - 1
        brace_ind = _line_indent(raw, obj)
        if members:
            k0 = members[0][1]
            ind = _line_indent(raw, k0)
            if raw[raw.rfind("\n", 0, k0) + 1:k0].strip():
                ind = brace_ind + "  "
        else:
            ind = brace_ind + "  "
        body = json.dumps(val, indent=2, ensure_ascii=False).replace("\n", "\n" + ind)
        member = json.dumps(path[depth], ensure_ascii=False) + ": " + body
        pos = close
        while pos > obj and raw[pos - 1] in " \t":
            pos -= 1
        if raw[pos - 1] == "\n":
            ins = ind + member + "\n"
        else:
            pos = close
            ins = "\n" + ind + member + "\n" + brace_ind
        new = raw[:pos] + ins + raw[pos:]
        if members:
            last_end = members[-1][3]
            if raw[_skip_ws(raw, last_end)] != ",":
                new = new[:last_end] + "," + new[last_end:]
        data, _ = load_config_text(new)
    except (ValueError, IndexError, KeyError):
        return None
    return new if data == expected else None


def apply(home: str | Path | None = None, *, yes: bool = False, mailbox_url: str | None = None,
          command: list[str] | None = None, only: str | None = None,
          agent: str | None = None) -> dict[str, Any]:
    only = _check_only(only)
    if agent is not None:
        agent = _check_agent(agent)
        if not only:
            raise DiscoverError("--as needs --only <host> (one agent name per host)")
    if not yes:
        raise DiscoverError("--apply needs explicit consent: re-run with --apply --yes after reading the plan")
    base = _home(home)
    rows = scan(home)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    changed: list[dict[str, Any]] = []
    cmd = command or resolve_command()
    entry: dict[str, Any] = {"command": cmd[0], "args": cmd[1:]}
    if mailbox_url and ("?" in mailbox_url or "@" in mailbox_url.split("//", 1)[-1]):
        raise DiscoverError("--mailbox-url must not carry credentials or query strings")
    if mailbox_url:
        entry["env"] = {"FIREFLY_BRIDGE_MAILBOX_URL": mailbox_url}
    skipped: list[dict[str, Any]] = []
    for r in rows:
        if only and r["host"] != only:
            continue
        if r.get("symlink"):  # never written; reported even if already wired or not valid
            skipped.append({"host": r["host"], "config": r["config"], "reason": "symlink"})
            continue
        if r["status"] != "found" or r.get("has_firefly_bridge"):
            continue
        if not r.get("apply_supported", True):  # e.g. Continue list-style servers: manual, not skipped
            continue
        p = Path(r["config"])
        if is_database_path(p):
            raise DiscoverError("refusing to touch a database file: " + p.name)
        if p.is_symlink():  # re-checked at write time (scan may be stale)
            skipped.append({"host": r["host"], "config": str(p), "reason": "symlink"})
            continue
        raw = p.read_bytes().decode("utf-8")  # no newline translation: backup is byte for byte
        h = next(x for x in HOSTS if x["host"] == r["host"])
        env = {**entry.get("env", {}), "FIREFLY_BRIDGE_AGENT": agent or r["host"]}
        if h["fmt"] == "toml":
            try:
                new_text = toml_with_entry(raw, cmd, env)
            except DiscoverError as e:
                skipped.append({"host": r["host"], "config": str(p), "reason": str(e)})
                continue
            if new_text is None:
                continue
        else:
            data, jsonc = load_config_text(raw)
            if not isinstance(data, dict):
                skipped.append({"host": r["host"], "config": str(p), "reason": "top level is not an object"})
                continue
            section = host_section(h, data)
            if _section_node(data, section) is not None and ENTRY_NAME in (_section_node(data, section) or {}):
                continue
            value = host_entry(r["host"], cmd, env, v2=section != h["section"])
            expected = json.loads(json.dumps(data))
            node = expected
            for key in section:
                if not isinstance(node.get(key), dict):
                    node[key] = {}
                node = node[key]
            node[ENTRY_NAME] = value
            new_text = None
            if jsonc:
                new_text = jsonc_insert(raw, section + [ENTRY_NAME], value, expected)
            if new_text is None:
                new_text = json.dumps(expected, indent=2, ensure_ascii=False) + chr(10)
        mode = stat.S_IMODE(p.stat().st_mode)
        backup = p.with_name(p.name + ".bak-" + stamp)
        if is_database_path(backup):
            raise DiscoverError("refusing backup path")
        _atomic_write(backup, raw, mode)
        _atomic_write(p, new_text, mode)
        changed.append({"host": r["host"], "config": str(p), "backup": str(backup)})
    reg_dir = base / ".firefly-bridge"
    reg = reg_dir / "registry.json"
    registry = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "hosts": [{k: r.get(k) for k in ("host", "status", "config", "servers", "has_firefly_bridge") if k in r} for r in rows],
        "changed": changed,
    }
    if skipped:
        registry["skipped"] = skipped
    if only:
        registry["only"] = only
    if mailbox_url:
        registry["mailbox_url"] = mailbox_url
    registry["command"] = list(cmd)
    _assert_no_secrets(registry)
    reg_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(reg_dir, 0o700)
    _atomic_write(reg, json.dumps(registry, indent=2, ensure_ascii=False) + chr(10), 0o600)
    os.chmod(reg, 0o600)
    return {"changed": changed, "skipped": skipped, "registry": str(reg), "hosts": rows}


def _check_agent(agent: str) -> str:
    import re

    a = agent.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.\-\[\]]{1,63}", a):
        raise DiscoverError("--as: invalid name (2-64 letters, digits, space, _ - . [ ])")
    return a


def render_text(rows: list[dict[str, Any]], steps: list[dict[str, Any]], only: str | None = None) -> str:
    out = ["firefly-bridge discover (read-only): known AI host configs"]
    for r in rows:
        line = "  - " + r["host"] + ": " + r["status"]
        if r.get("config"):
            line += "  " + r["config"]
        if r.get("servers") is not None:
            line += "  servers=[" + ", ".join(r["servers"]) + "]"
        out.append(line)
        if r.get("note") and r["host"] == "openbot":
            out.append("      note: " + r["note"])
    if only:
        out.append("plan for --only " + only + " (nothing written; add --apply --yes to apply):")
    else:
        out.append("plan (nothing written). Recommended: wire ONLY the host you run in and skip the others:")
        out.append("  firefly-bridge discover --apply --yes --only <host>   (e.g. --only grok-tui)")
    for s in steps:
        out.append("  - " + s["host"] + ": " + s["action"] + "  " + s["config"])
    out.append("next: start a new session of that host, then run: firefly-bridge hello --as <your-name>")
    return chr(10).join(out)


def cli(args: Any) -> int:
    home = getattr(args, "home", None)
    try:
        only = _check_only(getattr(args, "only", None))
    except DiscoverError as e:
        print("discover: " + str(e), file=sys.stderr)
        return 2
    rows = scan(home)
    steps = plan(rows, home, only)
    if not getattr(args, "apply", False):
        if getattr(args, "json", False):
            doc: dict[str, Any] = {"read_only": True, "hosts": rows, "plan": steps}
            if only:
                doc["only"] = only
            print(json.dumps(doc, indent=2, ensure_ascii=False))
        else:
            print(render_text(rows, steps, only))
        return 0
    print(json.dumps({"plan": steps}, indent=2, ensure_ascii=False))
    try:
        res = apply(home, yes=getattr(args, "yes", False), mailbox_url=getattr(args, "mailbox_url", None),
                    only=only, agent=getattr(args, "agent_as", None))
    except DiscoverError as e:
        print("discover: " + str(e), file=sys.stderr)
        return 2
    out: dict[str, Any] = {"applied": True, "changed": res["changed"], "registry": res["registry"]}
    if only:
        out["only"] = only
        out["next"] = ("start a NEW session of " + only + " so it loads the entry; then: "
                       "firefly-bridge hello --as <your-name>")
    if res.get("skipped"):
        out["skipped"] = res["skipped"]
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0
