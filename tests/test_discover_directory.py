"""Regression tests: firefly-bridge discover (read-only / --apply).

Checklist from the discover/directory security contract (section 5):
1. discover without --apply changes no mtime/hash and never opens a .db/.sqlite.
2. discover --apply refuses .db/.sqlite targets, backs up JSON first, keeps existing secrets
   without printing them, and writes registry.json with mode 0600.
3-5. The directory tools live in the Worker; deploy/cloudflare/test/test-diretorio.mjs covers them.
   Here we check the Worker source keeps the guards.
"""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import os
import stat
from pathlib import Path

import pytest

from firefly_bridge import discover

SECRET = "super-secret-value-do-not-print-123456"
DB_SUFFIXES = (".db", ".sqlite", ".sqlite3", "-wal", "-shm")
SQLITE_HEADER = b"SQLite format 3" + bytes([0])


def snapshot(root: Path) -> dict[str, tuple]:
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[str(p)] = (p.stat().st_mtime_ns, p.stat().st_size, None if p.name.lower().endswith(DB_SUFFIXES) else hashlib.sha256(p.read_bytes()).hexdigest())
    return out


@pytest.fixture
def home(tmp_path: Path) -> Path:
    h = tmp_path / "home"
    (h / ".cursor").mkdir(parents=True)
    (h / ".cursor" / "mcp.json").write_text(json.dumps({
        "mcpServers": {"other": {"command": "x", "env": {"API_KEY": SECRET}, "headers": {"Authorization": "Bearer " + SECRET}}}
    }, indent=2))
    (h / ".codeium" / "windsurf").mkdir(parents=True)
    (h / ".codeium" / "windsurf" / "mcp_config.json").write_text(json.dumps({"mcpServers": {"firefly-bridge": {"command": "firefly-bridge"}}}))
    (h / ".openbot").mkdir()
    (h / ".openbot" / "openbot.db").write_bytes(SQLITE_HEADER + bytes(64))
    (h / ".openbot" / "openbot.db-wal").write_bytes(b"wal")
    (h / ".env").write_text("TOKEN=" + SECRET)
    (h / ".ssh").mkdir()
    (h / ".ssh" / "id_ed25519").write_text(SECRET)
    return h


@pytest.fixture
def guard_db(monkeypatch):
    opened: list[str] = []
    real_open, real_io_open, real_os_open = builtins.open, io.open, os.open

    def check(path):
        try:
            name = os.fspath(path)
        except TypeError:
            return
        if isinstance(name, bytes):
            name = name.decode(errors="ignore")
        if name.lower().endswith(DB_SUFFIXES):
            opened.append(name)
            raise AssertionError("discover touched a database: " + name)

    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: (check(p), real_open(p, *a, **k))[1])
    monkeypatch.setattr(io, "open", lambda p, *a, **k: (check(p), real_io_open(p, *a, **k))[1])
    monkeypatch.setattr(os, "open", lambda p, *a, **k: (check(p), real_os_open(p, *a, **k))[1])
    return opened


def run(capsys, *args: str) -> tuple[int, str, str]:
    from firefly_bridge.cli import main
    code = main(["discover", *args])
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def test_discover_read_only_changes_nothing_and_never_opens_db(home, guard_db, capsys):
    before = snapshot(home)
    code, out, err = run(capsys, "--home", str(home))
    assert code == 0
    assert snapshot(home) == before
    assert not (home / ".firefly-bridge").exists()
    assert guard_db == []
    assert "openbot: detected (manual / runtime-level)" in out
    assert "cursor: found" in out and "other" in out
    assert SECRET not in out + err


def test_discover_json_read_only(home, guard_db, capsys):
    before = snapshot(home)
    code, out, err = run(capsys, "--home", str(home), "--json")
    data = json.loads(out)
    assert code == 0 and data["read_only"] is True
    assert snapshot(home) == before and guard_db == []
    assert SECRET not in out + err


def test_discover_never_reads_outside_allowlist(home, monkeypatch, capsys):
    seen: list[str] = []
    real = Path.read_text

    def spy(self, *a, **k):
        seen.append(str(self))
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "read_text", spy)
    run(capsys, "--home", str(home))
    assert seen
    assert not any(s.endswith(".env") or "/.ssh/" in s or s.endswith(DB_SUFFIXES) for s in seen)


def test_apply_requires_explicit_consent(home, capsys):
    before = snapshot(home)
    code, out, err = run(capsys, "--home", str(home), "--apply")
    assert code == 2 and "--yes" in err
    assert snapshot(home) == before


def test_apply_backs_up_preserves_secrets_and_registry_0600(home, guard_db, capsys):
    cursor = home / ".cursor" / "mcp.json"
    original = cursor.read_text()
    code, out, err = run(capsys, "--home", str(home), "--apply", "--yes", "--mailbox-url", "https://bridge.example.com")
    assert code == 0, err
    data = json.loads(cursor.read_text())
    assert data["mcpServers"]["other"]["env"]["API_KEY"] == SECRET
    assert data["mcpServers"]["other"]["headers"]["Authorization"] == "Bearer " + SECRET
    assert "firefly-bridge" in data["mcpServers"]
    backups = list((home / ".cursor").glob("mcp.json.bak-*"))
    assert len(backups) == 1 and backups[0].read_text() == original
    assert SECRET not in out + err
    reg = home / ".firefly-bridge" / "registry.json"
    assert reg.is_file() and stat.S_IMODE(reg.stat().st_mode) == 0o600
    assert SECRET not in reg.read_text()
    assert not list((home / ".codeium" / "windsurf").glob("*.bak-*"))
    assert guard_db == []
    assert (home / ".openbot" / "openbot.db").stat().st_size == len(SQLITE_HEADER) + 64


def test_apply_refuses_database_targets(tmp_path):
    db = tmp_path / "openbot.db"
    db.write_bytes(SQLITE_HEADER)
    with pytest.raises(discover.DiscoverError):
        discover._atomic_write(db, "{}", 0o600)
    assert discover.is_database_path(db)
    assert discover.is_database_path(tmp_path / "x.sqlite")
    assert discover.is_database_path(tmp_path / "openbot.db-wal")
    assert db.read_bytes() == SQLITE_HEADER


def test_apply_refuses_mailbox_url_with_credentials(home, capsys):
    code, out, err = run(capsys, "--home", str(home), "--apply", "--yes", "--mailbox-url", "https://user:pw@bridge.example.com")
    assert code == 2
    assert not (home / ".firefly-bridge" / "registry.json").exists()


def test_worker_directory_source_guards():
    root = Path(__file__).resolve().parents[1]
    src = (root / "deploy" / "cloudflare" / "src" / "index.ts").read_text()
    for tool in ("listar_participantes", "buscar_agente", "atualizar_perfil"):
        assert 'name: "' + tool + '"' in src
    assert "status: 409" in src
    assert "MAX_PAPEL = 120" in src and "MAX_APELIDOS = 5" in src and "MAX_APELIDO = 32" in src
    assert "new RegExp" not in src.split("// --- v2.8.0")[1]
    assert "*/2 * * * *" in (root / "deploy" / "cloudflare" / "wrangler.toml").read_text()
