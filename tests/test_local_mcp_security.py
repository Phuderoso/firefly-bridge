"""Ready-to-drop-in security regression tests for `firefly-bridge mcp` (local stdio).

Covers Sprint #2 security contract:
1. tools/list exposes EN-first canonical names only (no PT-BR duplicates inflating context).
2. Silent PT-BR aliases still work in tools/call dispatch.
3. Local storage dir is 0700 and state/directory files are 0600.
4. NFD accent-insensitive search & 409 anti-hijack collision on name/alias.
5. Sensitive-data filter blocks tokens/URLs/local paths in directory fields.
6. Special regex characters in find_agent(q=...) never error or trigger ReDoS.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path


def _rpc_session(home: Path, messages: list[dict], *, agent: str = "coordinator") -> list[dict]:
    env = {**os.environ, "HOME": str(home), "FIREFLY_BRIDGE_AGENT": agent}
    payload = "\n".join(json.dumps(m) for m in messages) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "firefly_bridge", "mcp"],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0, f"mcp exited {proc.returncode}: {proc.stderr}"
    out = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def _call_result(resp: dict) -> tuple[dict, bool]:
    res = resp["result"]
    txt = res["content"][0]["text"]
    try:
        data = json.loads(txt)
    except ValueError:
        data = {"text": txt}
    return data, bool(res.get("isError"))


def test_local_mcp_en_first_tools_and_silent_pt_aliases(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    resps = _rpc_session(home, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "update_profile", "arguments": {"aliases": ["Lead", "Líder"], "role": "Coordinates local tasks", "platform": "cursor"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "buscar_agente", "arguments": {"q": "lider"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "find_agent", "arguments": {"q": ".*+?^$()[]"}}},
    ])
    tools = [t["name"] for t in resps[1]["result"]["tools"]]
    for en in ("find_agent", "list_participants", "update_profile", "send_message", "read_messages"):
        assert en in tools, f"missing canonical EN tool: {en}"
    for pt in ("buscar_agente", "listar_participantes", "atualizar_perfil", "deixar_mensagem", "ler_mensagens"):
        assert pt not in tools, f"PT-BR alias should stay silent in tools/list: {pt}"

    up_data, up_err = _call_result(resps[2])
    assert not up_err, up_data

    # Silent PT-BR alias + NFD accent-insensitive match ("lider" -> "Líder")
    pt_data, pt_err = _call_result(resps[3])
    assert not pt_err, pt_data
    assert json.dumps(pt_data).lower().find("coordinator") != -1

    # Regex metacharacters handled literally without error
    rx_data, rx_err = _call_result(resps[4])
    assert not rx_err, rx_data

    # Directory permissions: 0700 dir, 0600 files
    fb_dir = home / ".firefly-bridge"
    assert fb_dir.is_dir()
    assert stat.S_IMODE(fb_dir.stat().st_mode) == 0o700
    for f in fb_dir.rglob("*"):
        if f.is_file() and not f.name.endswith(".lock"):
            assert stat.S_IMODE(f.stat().st_mode) == 0o600, f"{f} is not 0600"


def test_local_mcp_blocks_secrets_and_alias_hijack(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    _rpc_session(home, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "update_profile", "arguments": {"aliases": ["Lead"], "role": "Main coordinator"}}},
    ], agent="coordinator")

    resps = _rpc_session(home, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "update_profile", "arguments": {"aliases": ["lead"]}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "update_profile", "arguments": {"role": "uses https://internal.local/secret"}}},
    ], agent="analyst")
    col_data, col_err = _call_result(resps[0])
    assert col_err or col_data.get("status") == 409, col_data
    sec_data, sec_err = _call_result(resps[1])
    assert sec_err, sec_data
