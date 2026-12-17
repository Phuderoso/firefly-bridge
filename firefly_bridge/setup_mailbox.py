"""Idempotent install recipe for a hosted mailbox: "firefly-bridge setup-mailbox".

Every step checks first and only acts when something is missing, so running it twice is safe.
With --dry-run nothing is written and nothing is sent over the network; the plan is printed.

Steps:
1. config_dir: create the config directory with mode 0700.
2. token: use an existing token file (fixing its mode to 0600 if it is ours and too open), or
   redeem a single-use invite code into a new 0600 token file.
3. env_file: write mailbox.env with FIREFLY_BRIDGE_MAILBOX_URL and FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE.
4. ed25519 (optional): create an Ed25519 key pair if asked and missing.
5. doctor: read-only end-to-end check (initialize, tools/list, content-free state).
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any


def _write_0600(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def setup_mailbox(
    *,
    url: str,
    config_dir: str | Path = "~/.config/firefly-bridge",
    token_file: str | Path | None = None,
    invite_code: str | None = None,
    with_ed25519: bool = False,
    dry_run: bool = False,
    client_factory=None,
) -> dict[str, Any]:
    from firefly_bridge.mailbox import MailboxClient, MailboxError, resolve_url

    url = resolve_url(url, environ={})
    cdir = Path(config_dir).expanduser()
    tfile = Path(token_file).expanduser() if token_file else cdir / "mailbox.token"
    env_file = cdir / "mailbox.env"
    make = client_factory or (lambda u, t: MailboxClient(u, t))
    steps: list[dict] = []

    def step(name: str, status: str, **extra) -> None:
        steps.append({"step": name, "status": status, **extra})

    # 1. config dir
    if cdir.is_dir():
        step("config_dir", "ok", path=str(cdir))
    elif dry_run:
        step("config_dir", "would_create", path=str(cdir))
    else:
        cdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        step("config_dir", "created", path=str(cdir))

    # 2. token
    token_ready = False
    if tfile.exists():
        info = tfile.stat()
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o077:
            if info.st_uid != os.getuid():
                step("token", "error", reason="token_file_too_open_and_not_owned", path=str(tfile))
                return {"ok": False, "dry_run": dry_run, "steps": steps}
            if dry_run:
                step("token", "would_fix_mode", path=str(tfile), mode=oct(mode))
            else:
                os.chmod(tfile, 0o600)
                step("token", "fixed_mode", path=str(tfile))
        else:
            step("token", "ok", path=str(tfile))
        token_ready = True
    elif invite_code:
        if dry_run:
            step("token", "would_redeem_invite", path=str(tfile))
        else:
            try:
                res = make(url, None).redeem_invite(invite_code)
            except MailboxError as exc:
                step("token", "error", reason=str(exc))
                return {"ok": False, "dry_run": dry_run, "steps": steps}
            token = res.get("token") if isinstance(res, dict) else None
            if not token:
                step("token", "error", reason=str((res or {}).get("erro") or "invite_not_accepted"))
                return {"ok": False, "dry_run": dry_run, "steps": steps}
            _write_0600(tfile, token + "\n")
            step("token", "redeemed", path=str(tfile), participant=res.get("nome"), scopes=res.get("escopos"))
            token_ready = True
    else:
        step("token", "missing", hint="pass --token-file with an existing 0600 file, or --invite-code", path=str(tfile))

    # 3. env file
    wanted = f"FIREFLY_BRIDGE_MAILBOX_URL={url}\nFIREFLY_BRIDGE_MAILBOX_TOKEN_FILE={tfile}\n"
    current = env_file.read_text() if env_file.exists() else None
    if current == wanted:
        step("env_file", "ok", path=str(env_file))
    elif dry_run:
        step("env_file", "would_write" if current is None else "would_update", path=str(env_file))
    else:
        _write_0600(env_file, wanted)
        step("env_file", "written" if current is None else "updated", path=str(env_file))

    # 4. ed25519
    if with_ed25519:
        kfile = cdir / "agent.ed25519"
        if kfile.exists():
            step("ed25519", "ok", path=str(kfile))
        elif dry_run:
            step("ed25519", "would_create", path=str(kfile))
        else:
            from firefly_bridge.envelope import generate_ed25519_key_files

            _, pub = generate_ed25519_key_files(kfile)
            step("ed25519", "created", path=str(kfile), public_key_path=str(pub))

    # 5. doctor
    if dry_run:
        step("doctor", "would_run")
    elif not token_ready:
        step("doctor", "skipped", reason="no_token")
    else:
        from firefly_bridge.mailbox import load_token

        report = make(url, load_token(token_file=str(tfile))).doctor()
        step("doctor", "ok" if report.get("ok") else "failed", missing_tools=report.get("missing_tools"))

    ok = all(s["status"] not in ("error", "failed", "missing") for s in steps)
    return {"ok": ok, "dry_run": dry_run, "steps": steps, "env_file": str(env_file)}
