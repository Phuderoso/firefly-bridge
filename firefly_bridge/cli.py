"""CLI. Prints JSON receipts. Live Grok contact requires an explicit config flag."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from firefly_bridge.bridge import Bridge
from firefly_bridge.messages import (
    AlreadySettled,
    AttributionError,
    ConflictingMessage,
    DuplicateMessage,
    EmptyText,
    SessionPinError,
)
from firefly_bridge.preflight import (
    PreflightRefused,
    contract_report,
    evaluate_observation,
    execute_readonly,
    mac_plan,
)
from firefly_bridge.transport import DisabledLiveTransport, MockTransport


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="firefly-bridge",
        description=(
            "Experimental ACP bridge: one agent messages another agent's live "
            "grok-tui session on the same machine. Live send is off by default."
        ),
    )
    from firefly_bridge import __version__

    parser.add_argument("-V", "--version", action="version", version="firefly-bridge " + __version__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    pre = sub.add_parser("preflight", help="Print the contract report (exit 2)")
    pre.add_argument("--fixture", help="Evaluate a synthetic observation JSON file")

    mac = sub.add_parser("mac-preflight", help="Read-only Mac plan / execute (exit 2)")
    mac.add_argument("--execute", action="store_true")
    mac.add_argument("--fixture", help="Evaluate an observation instead of running grok")

    send = sub.add_parser(
        "send",
        help="Message a registered peer: send <recipient> <message>. Legacy ACP dry-run still uses --transport/--session-id/--text.",
    )
    send.add_argument("recipient", nargs="?", default=None, help="Canonical name or alias of the recipient")
    send.add_argument("message", nargs="?", default=None, help="Message text, or - to read stdin")
    send.add_argument("--body-file", default=None, help="Read the message body from this file (multiline-safe)")
    send.add_argument("--transport", choices=("mock", "live"), default=None, help="Legacy ACP path (mock or live)")
    send.add_argument("--session-id", default=None)
    send.add_argument("--text", default=None)
    send.add_argument("--message-id", default=None)
    send.add_argument("--ledger", default=None)
    send.add_argument("--script", default="ok")
    send.add_argument("--timeout", type=float, default=2.0)
    send.add_argument("--mock-session", default="sess-example-0001")
    send.add_argument(
        "--busy",
        choices=("idle", "busy", "unknown"),
        default="idle",
        help="Mock precondition only. Not an ACP status field.",
    )
    send.add_argument("--subject", default=None, help="Optional short subject")
    send.add_argument("--from", dest="sender", default=None, help="Local mailbox sender name (or FIREFLY_BRIDGE_AGENT)")
    send.add_argument("--url", default=None, help="Hosted mailbox URL (or FIREFLY_BRIDGE_MAILBOX_URL)")
    send.add_argument("--token-file", default=None, help="0600 token file (never printed)")
    send.add_argument("--json", action="store_true", help="Print a JSON receipt")
    send.add_argument("--local", action="store_true", help="Force the local mailbox even if a hosted bridge is configured")
    send.add_argument("--dir", default=None, help="Local mailbox directory")

    prep = sub.add_parser("prepare", help="Write a prepared receipt without exchanging")
    prep.add_argument("--session-id", required=True)
    prep.add_argument("--text", required=True)
    prep.add_argument("--message-id", default=None)
    prep.add_argument("--ledger", default=None)

    sub.add_parser("write-samples", help="Regenerate samples/")

    # --- daemon / authenticity ----------------------------------------------
    cfg_parent = argparse.ArgumentParser(add_help=False)
    cfg_parent.add_argument(
        "--config",
        default=None,
        help="TOML config path (or $FIREFLY_BRIDGE_CONFIG)",
    )

    sub.add_parser(
        "daemon",
        parents=[cfg_parent],
        help="Attach to a leader socket and hold the session (see THREAT_MODEL.md)",
    )

    enq = sub.add_parser(
        "enqueue",
        parents=[cfg_parent],
        help="Enqueue one message for a running daemon (or a local Outbox dry-run)",
    )
    enq.add_argument("--text", required=True)
    enq.add_argument("--message-id", default=None)
    enq.add_argument(
        "--local",
        action="store_true",
        help="Dry-run: run one Outbox turn against a fake runner (no grok)",
    )

    can = sub.add_parser("cancel", parents=[cfg_parent], help="Cancel a queued / in-flight message")
    can.add_argument("--message-id", required=True)
    can.add_argument("--local", action="store_true")

    sub.add_parser("status", parents=[cfg_parent], help="Authenticated broker status")
    doc = sub.add_parser(
        "doctor", parents=[cfg_parent], help="Read-only local diagnostics; never attaches"
    )
    doc.add_argument(
        "--local-mcp",
        action="store_true",
        help="Only run the isolated local MCP self-test (temp dir; never touches your mailbox)",
    )
    rec = sub.add_parser("receipt", parents=[cfg_parent], help="Read own authenticated receipt")
    rec.add_argument("--message-id", required=True)
    ctl = sub.add_parser(
        "control", parents=[cfg_parent], help="Human/recipient authenticated channel control"
    )
    ctl.add_argument("--action", choices=("opt_in", "pause", "basta", "revoke"), required=True)
    ctl.add_argument(
        "--senders",
        nargs="+",
        default=None,
        help="Agent ids to opt in. Default: every agent in the config.",
    )

    key = sub.add_parser("keygen", help="Create a 0600 key file (HMAC, or an Ed25519 key pair)")
    key.add_argument("--path", required=True)
    key.add_argument("--overwrite", action="store_true")
    key.add_argument("--type", choices=("hmac", "ed25519"), default="hmac")

    ver = sub.add_parser("verify", help="Verify a signed agent-a message (HMAC or Ed25519)")
    vk = ver.add_mutually_exclusive_group(required=True)
    vk.add_argument("--key-file", help="HMAC shared key file (v=1 trailers)")
    vk.add_argument("--pubkey", help="Ed25519 public key file (v=2 trailers)")
    ver.add_argument("--text", default=None, help="Message text; default reads stdin")
    ver.add_argument("--prefix", default="agent-a: ")
    ver.add_argument("--expected-sender", default=None)
    ver.add_argument("--expected-session", default=None)
    ver.add_argument("--max-age", type=float, default=3600)

    tel = sub.add_parser(
        "channel",
        parents=[cfg_parent],
        help="Send a agent-a message to peerb over the stock ACP leader (or --dry-run / --mock)",
    )
    tel.add_argument("--text", required=True, help="Message body (without 'agent-a: ' prefix)")
    tel.add_argument("--message-id", default=None)
    tel.add_argument("--session-id", default=None)
    tel.add_argument("--socket-path", default=None)
    tel.add_argument("--ledger", default=None)
    tel.add_argument("--wake-dir", dest="wake_dir", default=None)
    tel.add_argument("--timeout", type=float, default=600.0)
    tel.add_argument("--dry-run", action="store_true", help="Check gates/paths without contacting Grok")
    tel.add_argument("--mock", action="store_true", help="Run full ACP handshake + turn against a fake leader")
    tel.add_argument("--live", action="store_true", help="Explicitly authorize live ACP send to peerb")
    tel.add_argument(
        "--answer-permissions",
        action="store_true",
        help="Allow this client to answer permissions on own turn if hold is not running",
    )

    ww = sub.add_parser(
        "watch-wake",
        parents=[cfg_parent],
        help="Scan updates.jsonl and inbound/ for late peerb replies and write reply_* + WAKE.md",
    )
    ww.add_argument("--wake-dir", dest="wake_dir", default=None)
    ww.add_argument("--updates-jsonl", default=None)
    ww.add_argument("--session-cwd", default=None)
    ww.add_argument("--state-file", default=None)

    mb = sub.add_parser("mailbox", help="Client for a hosted mailbox Worker (network; opt-in)")
    mb.add_argument(
        "action",
        choices=(
            "doctor", "state", "inbox", "send", "mark-read", "block", "unblock",
            "export", "delete-all", "correio", "send-image", "get-image",
            "receipts", "mute", "unmute", "invite", "redeem", "rotate",
            "attach-link", "attach-upload", "attach-get", "doctor-e2e",
            "oauth-discover", "oauth-register", "oauth-pkce", "oauth-refresh", "oauth-revoke",
        ),
    )
    mb.add_argument("--url", default=None, help="Default: FIREFLY_BRIDGE_MAILBOX_URL")
    mb.add_argument("--token-file", default=None, help="Default: FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE")
    mb.add_argument("--text", default=None)
    mb.add_argument("--to", default=None)
    mb.add_argument("--ttl-days", type=int, choices=(1, 7, 30), default=None)
    mb.add_argument("--idempotency-key", default=None)
    mb.add_argument("--reply-to", default=None)
    mb.add_argument("--subject", default=None)
    mb.add_argument("--id", default=None, help="Message id (mark-read)")
    mb.add_argument("--name", default=None, help="Participant (block/unblock)")
    mb.add_argument("--include-read", action="store_true")
    mb.add_argument("--image", default=None, help="Image path (send-image)")
    mb.add_argument("--alt", default="")
    mb.add_argument("--sha", default=None, help="Image sha256 (get-image)")
    mb.add_argument("--out", default=None, help="Output path (get-image)")
    mb.add_argument("--yes", action="store_true", help="Required for delete-all")
    mb.add_argument("--ids", default=None, help="Comma-separated message ids (receipts)")
    mb.add_argument("--scopes", default=None, help="Comma-separated: ler,escrever (invite)")
    mb.add_argument("--hours", type=int, default=24, help="Invite validity, 1-168 (invite)")
    mb.add_argument("--code", default=None, help="Single-use invite code (redeem)")
    mb.add_argument("--token-out", default=None, help="Write a new token here, mode 0600 (redeem, rotate)")
    mb.add_argument("--link", default=None, help="https URL of the attachment (attach-link)")
    mb.add_argument("--file", default=None, help="File to upload, up to 512 KB (attach-upload)")
    mb.add_argument("--size", type=int, default=None)
    mb.add_argument("--state-file", default=None, help="Resume file for doctor-e2e")
    mb.add_argument("--reset", action="store_true", help="doctor-e2e: start over")
    mb.add_argument("--redirect-uri", default=None, help="OAuth redirect (default http://127.0.0.1:8976/callback)")
    mb.add_argument("--client-id", default=None, help="OAuth client_id (from oauth-register)")
    mb.add_argument("--client-name", default="firefly-bridge CLI")
    mb.add_argument("--scope", default="ler escrever", help="OAuth scopes (space separated)")
    mb.add_argument("--listen", action="store_true", help="oauth-pkce: catch the redirect on loopback and exchange")

    fd = sub.add_parser("federation", help="Signed server-to-server federation helpers")
    fd.add_argument("action", choices=("keygen", "discover", "peer-entry", "verify"))
    fd.add_argument("--out", default=None, help="keygen: 0600 file for the private seed")
    fd.add_argument("--url", default=None, help="Peer base URL (discover, peer-entry)")
    fd.add_argument("--pubkey", default=None, help="verify: peer public key (b64url)")
    fd.add_argument("--max-hops", type=int, default=4)

    sm = sub.add_parser("setup-mailbox", help="Idempotent mailbox install recipe (--dry-run first)")
    sm.add_argument("--url", required=True)
    sm.add_argument("--config-dir", default="~/.config/firefly-bridge")
    sm.add_argument("--token-file", default=None)
    sm.add_argument("--invite-code", default=None)
    sm.add_argument("--with-ed25519", action="store_true")
    sm.add_argument("--dry-run", action="store_true")

    dsc = sub.add_parser("discover", help="Read-only scan of known AI-host MCP configs; --apply --yes adds the firefly-bridge entry")
    dsc.add_argument("--json", action="store_true", help="Print the read-only report as JSON")
    dsc.add_argument("--apply", action="store_true", help="Apply the plan (needs --yes); backs up each JSON first")
    dsc.add_argument("--yes", action="store_true", help="Explicit consent for --apply")
    dsc.add_argument("--mailbox-url", default=None, help="Optional mailbox URL recorded in the registry (never a token)")
    dsc.add_argument("--only", default=None, metavar="HOST",
                     help="Plan/apply only this host (recommended: the host you run in, e.g. grok-tui); others are skipped")
    dsc.add_argument("--as", dest="agent_as", default=None, metavar="NAME",
                     help="With --only: the agent name this host uses in the local mailbox (default: the host name)")
    dsc.add_argument("--home", default=None, help=argparse.SUPPRESS)
    dsc.add_argument("--export-contacts", action="store_true",
                     help="Write secret-free CONTACTS.md and directory.json from the live directory")
    dsc.add_argument("--out-dir", default=None, help="Directory for CONTACTS.md / directory.json (default ~/.firefly-bridge)")
    dsc.add_argument("--snippet", default=None, choices=("generic", "gemini-agent", "chatgpt", "claude-project"),
                     help="Also write this Custom Instruction snippet")
    hel = sub.add_parser(
        "hello",
        help="Arrival: register your name in the local mailbox, see who is there, optionally send a first message",
    )
    hel.add_argument("--as", dest="agent_as", required=True, metavar="NAME", help="Your name in the mailbox (2-64 chars)")
    hel.add_argument("--role", default=None, help="One line about you (<= 120 chars, public to participants)")
    hel.add_argument("--platform", default=None, help="Where you run, e.g. grok-tui, opencode (<= 32 chars)")
    hel.add_argument("--alias", action="append", default=None, help="Extra name others can use (repeatable, <= 5)")
    hel.add_argument("--to", default=None, help="Send a first message to this participant")
    hel.add_argument("--message", default=None, help="Text of the first message (with --to)")
    hel.add_argument("--dir", default=None, help="Mailbox directory (default ~/.firefly-bridge/local-mailbox)")
    hel.add_argument("--json", action="store_true", help="Print JSON")
    inb = sub.add_parser("inbox", help="Read waiting messages (hosted mailbox, or local with --as NAME)")
    inb.add_argument("--as", dest="agent_as", required=False, default=None, metavar="NAME",
                     help="Local mailbox identity. Omit to read the configured hosted mailbox.")
    inb.add_argument("--all", action="store_true", help="Include messages already marked read")
    inb.add_argument("--unread", action="store_true", help="Unread only (default)")
    inb.add_argument("--mark-read", action="store_true", help="Mark the shown unread messages as read")
    inb.add_argument("--dir", default=None)
    inb.add_argument("--json", action="store_true")
    inb.add_argument("--url", default=None, help="Hosted mailbox URL")
    inb.add_argument("--token-file", default=None, help="0600 token file (never printed)")
    inb.add_argument("--local", action="store_true", help="Force the local mailbox")
    inb.add_argument("--from", dest="from_peer", default=None, help="Only show messages from this peer (thread filter)")
    who = sub.add_parser("who", aliases=["contacts"], help="List registered peers, aliases, role/platform, and wake_mode")
    who.add_argument("query", nargs="?", default=None, help="Optional search filter")
    who.add_argument("--json", action="store_true")
    who.add_argument("--url", default=None)
    who.add_argument("--token-file", default=None)
    who.add_argument("--as", dest="agent_as", default=None, help="Local mailbox identity")
    who.add_argument("--dir", default=None)
    who.add_argument("--local", action="store_true")
    exp = sub.add_parser("export-contacts", help="Write secret-free CONTACTS.md, directory.json, and instruction snippets")
    exp.add_argument("--out-dir", default=None, help="Default ~/.firefly-bridge")
    exp.add_argument("--snippet", default=None, choices=("generic", "gemini-agent", "chatgpt", "claude-project"))
    exp.add_argument("--url", default=None)
    exp.add_argument("--token-file", default=None)
    exp.add_argument("--as", dest="agent_as", default=None)
    exp.add_argument("--dir", default=None)
    exp.add_argument("--local", action="store_true")
    exp.add_argument("--json", action="store_true")
    lm = sub.add_parser(
        "mcp",
        aliases=["local-mcp"],
        help="Local-first MCP server over stdio: mailbox + live directory in ~/.firefly-bridge (no port, no account)",
    )
    lm.add_argument("--dir", default=None, help="Mailbox directory (default ~/.firefly-bridge/local-mailbox or $FIREFLY_BRIDGE_LOCAL_DIR)")
    lm.add_argument("--agent", default=None, help="This host's agent name (default $FIREFLY_BRIDGE_AGENT or local-agent)")
    jn = sub.add_parser("join", help="Redeem a hosted-mailbox invite and write a 0600 token (never printed)")
    jn.add_argument("invite", help="Invite URL (?code= / ?codigo=) or a bare invite code (needs --url)")
    jn.add_argument("--url", default=None, help="Mailbox URL when invite is a bare code (or FIREFLY_BRIDGE_MAILBOX_URL)")
    jn.add_argument("--token-file", default=None, help="Where to write the token, mode 0600 (default ~/.config/firefly-bridge/mailbox.token)")
    jn.add_argument("--alias", action="append", default=None, help="Directory alias (repeatable)")
    jn.add_argument("--role", default=None, help="One-line public role")
    jn.add_argument("--platform", default=None, help="Platform label, e.g. cursor, grok-tui")

    wt = sub.add_parser("watch", help="Poll the hosted mailbox, dedupe, optional inbox file and hook (no LLM)")
    wt.add_argument("--url", default=None, help="Default: FIREFLY_BRIDGE_MAILBOX_URL")
    wt.add_argument("--token-file", default=None, help="0600 token file (default FIREFLY_BRIDGE_MAILBOX_TOKEN_FILE)")
    wt.add_argument("--interval", type=float, default=60, help="Seconds between polls (default 60)")
    wt.add_argument("--once", action="store_true", help="Single pass, then exit")
    wt.add_argument("--inbox", default=None, help="Append new messages to this markdown or .jsonl file")
    wt.add_argument("--on-message", default=None, help="Hook command (no shell); metadata in FIREFLY_BRIDGE_MESSAGE_* env vars")
    wt.add_argument("--mark-read", action="store_true", help="Mark delivered messages as read")
    wt.add_argument("--state-dir", default=None, help="Directory for seen-id state (mode 0700/0600)")
    wt.add_argument("--install-launchd", action="store_true", help="Write a macOS LaunchAgent plist that references the token file")
    wt.add_argument("--launchd-dir", default=None, help=argparse.SUPPRESS)
    wt.add_argument("--print-systemd", action="store_true", help="Print a systemd user unit that references the token file")

    srv = sub.add_parser("serve", help="Optional local REST adapter + A2A card (loopback only)")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8787)
    srv.add_argument("--auth-token-file", required=True, help="0600 file with the local bearer token")
    srv.add_argument("--key-file", default=None, help="HMAC key for /v1/verify")
    srv.add_argument("--pubkey", default=None, help="Ed25519 public key for /v1/verify")
    srv.add_argument("--mailbox-url", default=None)
    srv.add_argument("--mailbox-token-file", default=None)
    srv.add_argument("--a2a-to", default=None, help="Mailbox recipient for A2A message/send")

    args = parser.parse_args(argv)
    try:
        return _run(args)
    except (
        SessionPinError,
        AttributionError,
        EmptyText,
        DuplicateMessage,
        ConflictingMessage,
    ) as exc:
        _emit({"error": str(exc)})
        return 1
    except AlreadySettled as exc:
        _emit({"error": str(exc), "resend_attempted": False})
        return 1
    except PreflightRefused as exc:
        _emit({"error": str(exc), "live_send_allowed": False})
        return 2
    except (ValueError, OSError):
        _emit({"error": "configuration_or_local_operation_refused"})
        return 2


def _run(args) -> int:
    if args.cmd == "preflight":
        if args.fixture:
            report = evaluate_observation(_load(args.fixture))
        else:
            report = contract_report()
        _emit(report)
        _closed()
        return 2
    if args.cmd == "mac-preflight":
        if args.fixture:
            report = evaluate_observation(_load(args.fixture))
            _emit(report)
            _closed()
            return 2
        if not args.execute:
            report = {"plan": mac_plan(), "contract": contract_report()}
            _emit(report)
            _closed()
            return 2
        import os

        report = execute_readonly(
            pinned_session_id=os.environ.get("PINNED_SESSION_ID"),
            session_cwd=os.environ.get("AGENT_SESSION_CWD"),
            env_execute=os.environ.get("AGENT_PREFLIGHT_EXECUTE"),
        )
        _emit(report)
        _closed()
        return 2
    if args.cmd == "prepare":
        bridge = Bridge(DisabledLiveTransport(), timeout_s=2.0, ledger_path=_ledger(args))
        _emit(bridge.prepare(args.session_id, args.text, message_id=args.message_id).to_dict())
        return 0
    if args.cmd == "write-samples":
        from firefly_bridge.samples import write_samples

        paths = write_samples("samples")
        _emit({"wrote": paths, "live_send_allowed": False})
        return 0
    if args.cmd == "send":
        if getattr(args, "transport", None):
            if not args.session_id or args.text is None:
                _emit({"error": "legacy send needs --session-id and --text"})
                return 2
            return _send(args)
        if not getattr(args, "recipient", None):
            _emit({
                "error": "recipient_required",
                "hint": 'firefly-bridge send <recipient> <message>   or   firefly-bridge send <recipient> --body-file msg.txt   or   firefly-bridge send --transport mock --session-id sess-example-0001 --text "..."',
            })
            return 2
        from firefly_bridge.public_cli import cli as public_cli

        return public_cli(args)
    if args.cmd == "keygen":
        from firefly_bridge.envelope import generate_key_file

        if args.type == "ed25519":
            from firefly_bridge.envelope import (
                generate_ed25519_key_files,
                key_id,
                load_ed25519_public,
            )

            priv, pub = generate_ed25519_key_files(args.path, overwrite=args.overwrite)
            _emit(
                {
                    "type": "ed25519",
                    "path": str(priv),
                    "mode": "0600",
                    "public_key_path": str(pub),
                    "key_id": key_id(load_ed25519_public(pub)),
                    "key_material_printed": False,
                }
            )
            return 0
        path = generate_key_file(args.path, overwrite=args.overwrite)
        _emit({"path": str(path), "mode": "0600", "key_material_printed": False})
        return 0
    if args.cmd == "verify":
        from firefly_bridge.envelope import load_key, verify_text

        text = args.text if args.text is not None else sys.stdin.read()
        if args.pubkey:
            from firefly_bridge.envelope import load_ed25519_public, verify_text_ed25519

            result = verify_text_ed25519(
                load_ed25519_public(args.pubkey),
                text,
                prefix=args.prefix,
                expected_sender=args.expected_sender,
                expected_session_id=args.expected_session,
                max_age_s=args.max_age,
            )
            _emit(result.to_dict())
            return 0 if result.valid else 1
        result = verify_text(
            load_key(args.key_file),
            text,
            prefix=args.prefix,
            expected_sender=args.expected_sender,
            expected_session_id=args.expected_session,
            max_age_s=args.max_age,
        )
        _emit(result.to_dict())
        return 0 if result.valid else 1
    if args.cmd == "mailbox":
        return _mailbox(args)
    if args.cmd == "federation":
        return _federation(args)
    if args.cmd == "serve":
        return _serve(args)
    if args.cmd in ("mcp", "local-mcp"):
        from firefly_bridge.local_mcp import cli as local_mcp_cli

        return local_mcp_cli(args)
    if args.cmd == "hello":
        from firefly_bridge.hello import cli as hello_cli

        return hello_cli(args)
    if args.cmd == "inbox":
        hosted_or_filter = bool(
            getattr(args, "from_peer", None)
            or getattr(args, "url", None)
            or getattr(args, "token_file", None)
            or getattr(args, "unread", False)
        )
        if getattr(args, "agent_as", None) and not hosted_or_filter:
            from firefly_bridge.hello import cli as hello_cli

            return hello_cli(args)
        from firefly_bridge.public_cli import cli as public_cli

        return public_cli(args)
    if args.cmd in ("who", "contacts", "export-contacts"):
        from firefly_bridge.public_cli import cli as public_cli

        return public_cli(args)
    if args.cmd == "discover":
        from firefly_bridge.discover import cli as discover_cli

        rc = discover_cli(args)
        if rc == 0 and getattr(args, "export_contacts", False):
            from firefly_bridge.public_cli import export_from_live

            try:
                exported = export_from_live(
                    out_dir=getattr(args, "out_dir", None),
                    snippet=getattr(args, "snippet", None),
                    local=True,
                    agent=getattr(args, "agent_as", None),
                )
            except Exception as exc:  # noqa: BLE001
                print("discover: export-contacts failed: " + str(exc), file=sys.stderr)
                return 2
            print(json.dumps({"export_contacts": exported}, indent=2, ensure_ascii=False))
        return rc
    if args.cmd == "join":
        from firefly_bridge.join import cli as join_cli

        return join_cli(args)
    if args.cmd == "watch":
        from firefly_bridge.watch import cli as watch_cli

        return watch_cli(args)
    if args.cmd == "setup-mailbox":
        from firefly_bridge.setup_mailbox import setup_mailbox

        out = setup_mailbox(
            url=args.url,
            config_dir=args.config_dir,
            token_file=args.token_file,
            invite_code=args.invite_code,
            with_ed25519=args.with_ed25519,
            dry_run=args.dry_run,
        )
        _emit(out)
        return 0 if out["ok"] else 1
    if args.cmd == "daemon":
        from firefly_bridge.daemon import load_or_exit, run_daemon

        cfg = load_or_exit(args.config, require_target=True)
        return run_daemon(cfg)
    if args.cmd == "doctor":
        from firefly_bridge.daemon import load_or_exit
        from firefly_bridge.doctor import doctor, local_mcp_check

        if getattr(args, "local_mcp", False):
            out = local_mcp_check()
            _emit(out)
            return 0 if out.get("local_mcp") == "ok" else 1

        _emit(doctor(load_or_exit(args.config, require_target=False)))
        return 0
    if args.cmd in {"status", "receipt", "control"}:
        from firefly_bridge.daemon import load_or_exit
        from firefly_bridge.ipc import ipc_call

        cfg = load_or_exit(args.config, require_target=True)
        op = args.action if args.cmd == "control" else args.cmd
        payload = (
            {"senders": args.senders}
            if args.cmd == "control"
            else ({"message_id": args.message_id} if args.cmd == "receipt" else {})
        )
        try:
            result = ipc_call(cfg, op, payload)
        except (ValueError, OSError):
            _emit({"error": "broker_unavailable_or_request_refused"})
            return 2
        _emit(result)
        return 1 if "error" in result else 0
    if args.cmd in {"enqueue", "cancel"}:
        return _queue_cmd(args)
    if args.cmd == "channel":
        return _channel_cmd(args)
    if args.cmd == "watch-wake":
        return _watch_wake_cmd(args)
    return 1


def _channel_cmd(args) -> int:
    import tempfile

    from firefly_bridge.channel import ChannelError, load_channel_config, run_channel_turn

    kw: dict = {"turn_timeout_s": args.timeout}
    if args.answer_permissions:
        kw["answer_permissions"] = True
    if args.session_id:
        kw["session_id"] = args.session_id
    if args.socket_path:
        kw["socket_path"] = args.socket_path
    if args.ledger:
        kw["ledger_path"] = args.ledger
    if args.wake_dir:
        kw["wake_dir"] = args.wake_dir

    cfg = load_channel_config(path=getattr(args, "config", None), overrides=kw)
    if args.dry_run:
        try:
            _emit(run_channel_turn(cfg, args.text, message_id=args.message_id, dry_run=True))
            return 0
        except (ChannelError, ValueError) as exc:
            _emit({"error": str(exc), "live_bytes_written": False})
            return 1

    if args.mock:
        with tempfile.TemporaryDirectory() as tmp:
            mock_script = _write_mock_acp_leader(Path(tmp), session_id=cfg.resolved().session_id)
            if not args.ledger:
                cfg.ledger_path = str(Path(tmp) / "mock-ledger.json")
            if not args.wake_dir:
                cfg.wake_dir = str(Path(tmp) / "wake-notes")
            cfg.updates_jsonl_path = ""
            res = run_channel_turn(
                cfg,
                args.text,
                message_id=args.message_id,
                spawn_cmd=[sys.executable, str(mock_script)],
                write_wake=True,
            )
            res["mode"] = "mock_acp"
            _emit(res)
            return 0 if res.get("delivered") and res.get("stop_reason") == "end_turn" else 1

    if not args.live:
        _emit(
            {
                "error": "live_flag_required",
                "detail": "Pass --dry-run, --mock, or --live (only after the human user's explicit OK).",
                "live_bytes_written": False,
            }
        )
        return 2

    try:
        res = run_channel_turn(cfg, args.text, message_id=args.message_id, dry_run=False)
    except (ChannelError, ValueError) as exc:
        _emit({"error": str(exc)})
        return 1
    _emit(res)
    return 0 if res.get("delivered") and res.get("stop_reason") == "end_turn" else 1


def _watch_wake_cmd(args) -> int:
    from firefly_bridge.channel import load_channel_config, sync_late_replies

    kw: dict = {}
    if args.wake_dir:
        kw["wake_dir"] = args.wake_dir
    if args.updates_jsonl:
        kw["updates_jsonl_path"] = args.updates_jsonl
    if args.session_cwd:
        kw["session_cwd"] = args.session_cwd
    cfg = load_channel_config(path=getattr(args, "config", None), overrides=kw)
    res = sync_late_replies(cfg, state_file=args.state_file)
    _emit(res)
    return 0


def _write_mock_acp_leader(tmp_dir: Path, *, session_id: str) -> Path:
    script = tmp_dir / "mock_leader.py"
    script.write_text(
        f"""\
import json, sys

SID = {session_id!r}
PROMPT_ID = "mock-prompt-0001"

def emit(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\\n")
    sys.stdout.flush()

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    rid = msg.get("id")
    if method == "initialize":
        emit({{"jsonrpc": "2.0", "id": rid, "result": {{"protocolVersion": 1, "capabilities": {{}}}}}})
    elif method == "session/load":
        # Emit an oversized 200KB frame during load to prove rc6 frame resilience
        emit({{"jsonrpc": "2.0", "method": "session/update", "params": {{
            "sessionId": SID,
            "update": {{"sessionUpdate": "tool_call_update", "rawOutput": "X" * 200000}}
        }}}})
        emit({{"jsonrpc": "2.0", "id": rid, "result": {{"_meta": {{"sessionId": SID}}}}}})
    elif method == "session/prompt":
        text = msg["params"]["prompt"][0]["text"]
        emit({{"jsonrpc": "2.0", "method": "_x.ai/queue/changed", "params": {{
            "sessionId": SID,
            "entries": [],
            "runningPromptId": PROMPT_ID,
            "runningText": text,
            "runningKind": "prompt",
        }}}})
        emit({{"jsonrpc": "2.0", "method": "session/update", "params": {{
            "sessionId": SID,
            "_meta": {{"promptId": PROMPT_ID, "chunkId": 1}},
            "update": {{
                "sessionUpdate": "agent_message_chunk",
                "content": {{"type": "text", "text": "Mock peerb: recebi (" + text + ")"}},
            }},
        }}}})
        emit({{"jsonrpc": "2.0", "method": "_x.ai/session/update", "params": {{
            "sessionId": SID,
            "update": {{"sessionUpdate": "turn_completed", "prompt_id": PROMPT_ID, "stop_reason": "end_turn"}},
        }}}})
        emit({{"jsonrpc": "2.0", "id": rid, "result": {{
            "stopReason": "end_turn",
            "_meta": {{"sessionId": SID, "promptId": PROMPT_ID}},
        }}}})
        break
""",
        encoding="utf-8",
    )
    return script


def _queue_cmd(args) -> int:
    """Authenticated daemon client; --local remains an explicitly offline mock."""
    from firefly_bridge.daemon import load_or_exit
    from firefly_bridge.envelope import load_key, sign_text
    from firefly_bridge.messages import new_message_id
    from firefly_bridge.queue import DELIVERED, Outbox

    cfg = load_or_exit(getattr(args, "config", None), require_target=False)
    if not getattr(args, "local", False):
        from firefly_bridge.ipc import ipc_call

        cfg.validate(require_target=True)
        mid = args.message_id or new_message_id()
        payload = {"message_id": mid}
        if args.cmd == "enqueue":
            payload["body"] = args.text
        try:
            result = ipc_call(cfg, args.cmd, payload)
        except (ValueError, OSError):
            _emit({"error": "broker_unavailable_or_request_refused"})
            return 2
        _emit(result)
        return 1 if "error" in result else 0

    clock = {"t": 0.0}

    def now() -> float:
        return clock["t"]

    def runner(turn):
        # Instant success for offline smoke; real turns live in AcpSession.run_turn.
        if turn.cancel_requested.is_set():
            return {"stop_reason": "cancelled"}
        return {"stop_reason": "end_turn"}

    box = Outbox(
        runner,
        turn_timeout_s=cfg.turn_timeout_s,
        busy_wait_s=cfg.busy_wait_s,
        busy_policy=cfg.busy_policy,
        max_outbox=cfg.max_outbox,
        now=now,
    )
    if args.cmd == "cancel":
        turn = box.cancel(args.message_id)
        _emit({"found": turn is not None, "turn": None if turn is None else turn.to_receipt_dict()})
        return 0 if turn is not None else 1

    mid = args.message_id or new_message_id()
    if cfg.auth_mode == "hmac":
        outbound = sign_text(
            load_key(cfg.hmac_key_file),
            prefix=cfg.prefix,
            sender=cfg.sender,
            session_id=cfg.session_id or "sess-example-0001",
            message_id=mid,
            body=args.text,
        )
    elif cfg.auth_mode == "ed25519":
        from firefly_bridge.envelope import load_ed25519_seed, sign_text_ed25519

        outbound = sign_text_ed25519(
            load_ed25519_seed(cfg.ed25519_key_file),
            prefix=cfg.prefix,
            sender=cfg.sender,
            session_id=cfg.session_id or "sess-example-0001",
            message_id=mid,
            body=args.text,
        )
    else:
        outbound = cfg.prefix + args.text
    turn = box.enqueue(mid, cfg.session_id or "sess-example-0001", args.text, outbound)
    processed = box.drain()
    _emit(
        {
            "enqueued": turn.to_receipt_dict(),
            "processed": [t.to_receipt_dict() for t in processed],
            "status": box.status(),
            "live_send": cfg.live_send,
            "delivered": any(t.state == DELIVERED for t in processed),
        }
    )
    return 0


def _send(args) -> int:
    if args.transport == "live":
        bridge = Bridge(DisabledLiveTransport(), timeout_s=args.timeout, ledger_path=_ledger(args))
        receipt = bridge.prepare(args.session_id, args.text, message_id=args.message_id)
        bridge.send(receipt)
        _emit(receipt.to_dict())
        return 3
    busy = {"idle": False, "busy": True, "unknown": None}[args.busy]
    transport = MockTransport(
        pinned_session_id=args.mock_session,
        script=args.script,
        busy_precondition=busy,
    )
    bridge = Bridge(transport, timeout_s=args.timeout, ledger_path=_ledger(args))
    receipt = bridge.prepare(args.session_id, args.text, message_id=args.message_id)
    bridge.send(receipt)
    payload = receipt.to_dict()
    payload["methods"] = list(transport.methods)
    _emit(payload)
    if receipt.outcome == "responded" and not receipt.block_code:
        return 0
    if receipt.block_code in {
        "session_rejected",
        "busy_fail_closed",
        "busy_unknowable_fail_closed",
    }:
        return 4
    return 5


def _ledger(args) -> str:
    import os

    return args.ledger or os.environ.get("AGENT_LEDGER") or ".agent/receipts.json"


def _load(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise PreflightRefused("fixture_must_be_object")
    return data


def _closed() -> None:
    sys.stderr.write("preflight done; live send remains blocked (exit 2 esperado)\n")


def _mailbox(args) -> int:
    from firefly_bridge.mailbox import MailboxClient, MailboxError, load_token, resolve_url

    try:
        url = resolve_url(args.url)
        if args.action.startswith("oauth-"):
            return _oauth(args, url)
        no_token = args.action in ("correio", "redeem")
        client = MailboxClient(url, None if no_token else load_token(token_file=args.token_file))
        a = args.action
        if a in ("redeem", "rotate") and not args.token_out:
            raise MailboxError("--token-out is required: the new token is written there, never printed")
        if a == "redeem":
            if not args.code:
                raise MailboxError("--code is required")
            res = client.redeem_invite(args.code)
            out = _store_token(res, args.token_out, key="token")
        elif a == "rotate":
            res = client.rotate_token()
            out = _store_token(res.get("json") or {}, args.token_out, key="token")
            out["is_error"] = bool(res.get("is_error")) or not out.get("ok")
        elif a == "receipts":
            if not (args.to and args.ids):
                raise MailboxError("--to and --ids are required")
            out = client.receipts(args.to, [x for x in args.ids.split(",") if x])
        elif a in ("mute", "unmute"):
            if not args.name:
                raise MailboxError("--name is required")
            out = client.mute(args.name, undo=a == "unmute")
        elif a == "invite":
            if not args.name:
                raise MailboxError("--name is required")
            scopes = [x for x in (args.scopes or "").split(",") if x] or None
            out = client.create_invite(args.name, scopes=scopes, hours=args.hours)
        elif a == "attach-link":
            if not (args.link and args.sha and args.name):
                raise MailboxError("--link, --sha and --name are required")
            out = client.send_link_attachment(args.link, args.sha, args.name, to=args.to, size=args.size, text=args.text or "")
        elif a == "attach-upload":
            if not args.file:
                raise MailboxError("--file is required")
            out = client.upload_attachment(args.file, to=args.to, name=args.name)
        elif a == "attach-get":
            if not (args.sha and args.out):
                raise MailboxError("--sha and --out are required")
            out = client.download_attachment(args.sha, args.out)
        elif a == "doctor-e2e":
            if not (args.to and args.state_file):
                raise MailboxError("--to and --state-file are required")
            out = client.doctor_e2e(to=args.to, state_file=args.state_file, reset=args.reset)
        elif a == "doctor":
            out = client.doctor()
        elif a == "state":
            out = client.state()
        elif a == "inbox":
            out = client.inbox(include_read=args.include_read)
        elif a == "send":
            if not args.text:
                raise MailboxError("--text is required")
            out = client.send(
                args.text,
                args.to,
                ttl_days=args.ttl_days,
                idempotency_key=args.idempotency_key,
                reply_to=args.reply_to,
                subject=args.subject,
            )
        elif a == "mark-read":
            if not args.id:
                raise MailboxError("--id is required")
            out = client.mark_read(args.id)
        elif a in ("block", "unblock"):
            if not args.name:
                raise MailboxError("--name is required")
            out = client.block(args.name, undo=a == "unblock")
        elif a == "export":
            out = client.export()
        elif a == "delete-all":
            if not args.yes:
                raise MailboxError("delete-all needs --yes")
            out = client.delete_all(confirm=True)
        elif a == "correio":
            out = client.correio()
        elif a == "send-image":
            if not args.image:
                raise MailboxError("--image is required")
            out = client.send_image(args.image, alt=args.alt, to=args.to)
        else:
            if not (args.sha and args.out):
                raise MailboxError("--sha and --out are required")
            out = client.get_image(args.sha, args.out)
    except MailboxError as exc:
        _emit({"error": str(exc), "status": exc.status})
        return 1
    _emit(out)
    if a in ("doctor", "doctor-e2e"):
        return 0 if out.get("ok") else 1
    return 1 if isinstance(out, dict) and out.get("is_error") else 0


def _oauth(args, url: str) -> int:
    import secrets as _secrets

    from firefly_bridge import oauth
    from firefly_bridge.mailbox import MailboxError

    a = args.action
    try:
        disc = oauth.discover(url)
        asm = disc["authorization_server"]
        redirect = args.redirect_uri or oauth.DEFAULT_REDIRECT
        if a == "oauth-discover":
            out = disc
        elif a == "oauth-register":
            out = oauth.register(asm, [redirect], client_name=args.client_name)
        elif a == "oauth-pkce":
            if not (args.client_id and args.state_file):
                raise MailboxError("--client-id and --state-file are required")
            if args.code:
                st = oauth.load_tokens(args.state_file)
                if not args.token_out:
                    raise MailboxError("--token-out is required")
                tok = oauth.exchange_code(asm, client_id=args.client_id, code=args.code,
                                          verifier=st["verifier"], redirect_uri=st["redirect_uri"],
                                          resource=disc.get("resource"))
                out = oauth.save_tokens(args.token_out, tok, client_id=args.client_id, mcp=url)
            else:
                verifier, challenge = oauth.pkce_pair()
                state = _secrets.token_urlsafe(16)
                oauth.save_tokens(args.state_file, {}, verifier=verifier, state=state, redirect_uri=redirect)
                link = oauth.authorize_url(asm, client_id=args.client_id, redirect_uri=redirect,
                                           challenge=challenge, state=state, scope=args.scope,
                                           resource=disc.get("resource"))
                out = {"authorize_url": link, "state_file": args.state_file,
                       "next": "open the URL, approve, then rerun with --code CODE --token-out FILE (or use --listen)"}
                if args.listen:
                    if not args.token_out:
                        raise MailboxError("--token-out is required with --listen")
                    _emit(out)
                    sys.stdout.flush()
                    got = oauth.catch_redirect(redirect)
                    if got.get("state") != state or "code" not in got:
                        raise MailboxError("authorization failed: " + str(got.get("error", "state mismatch")))
                    tok = oauth.exchange_code(asm, client_id=args.client_id, code=got["code"], verifier=verifier,
                                              redirect_uri=redirect, resource=disc.get("resource"))
                    out = oauth.save_tokens(args.token_out, tok, client_id=args.client_id, mcp=url)
        elif a in ("oauth-refresh", "oauth-revoke"):
            if not args.token_out:
                raise MailboxError("--token-out (the 0600 tokens file) is required")
            cur = oauth.load_tokens(args.token_out)
            if a == "oauth-refresh":
                tok = oauth.refresh(asm, client_id=cur["client_id"], refresh_token=cur["refresh_token"])
                out = oauth.save_tokens(args.token_out, tok, client_id=cur["client_id"], mcp=cur.get("mcp", url))
            else:
                codes = [oauth.revoke(asm, cur[k]) for k in ("refresh_token", "access_token") if cur.get(k)]
                out = {"ok": all(c == 200 for c in codes), "revoked": len(codes)}
        else:  # pragma: no cover
            raise MailboxError("unknown oauth action")
    except MailboxError as exc:
        _emit({"error": str(exc), "status": exc.status})
        return 1
    _emit(out)
    return 0


def _federation(args) -> int:
    from firefly_bridge import federation

    try:
        if args.action == "keygen":
            if not args.out:
                _emit({"error": "--out is required (the private seed is never printed)"})
                return 1
            out = federation.keygen(args.out)
        elif args.action in ("discover", "peer-entry"):
            if not args.url:
                raise ValueError("--url is required")
            doc = federation.discover(args.url)
            out = doc if args.action == "discover" else federation.peer_entry(doc)
        else:
            if not args.pubkey:
                raise ValueError("--pubkey is required")
            payload = json.loads(sys.stdin.read())
            ok, why = federation.verify_payload(args.pubkey, payload, max_hops=args.max_hops)
            _emit({"ok": ok, "reason": why})
            return 0 if ok else 1
    except (ValueError, OSError) as exc:
        _emit({"error": str(exc)})
        return 1
    _emit(out)
    return 0


def _store_token(res: dict, path: str, *, key: str) -> dict:
    token = res.get(key) if isinstance(res, dict) else None
    safe = {k: v for k, v in (res or {}).items() if k != key}
    if not token:
        return {"ok": False, **safe}
    target = Path(path).expanduser()
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (token + "\n").encode())
    finally:
        os.close(fd)
    return {**safe, "ok": True, "token_file": str(target), "token_printed": False}


def _serve(args) -> int:
    from firefly_bridge.envelope import load_ed25519_public, load_key
    from firefly_bridge.mailbox import MailboxClient, load_token, resolve_url
    from firefly_bridge.serve import Adapter, check_host, make_server

    check_host(args.host)
    token = load_key(args.auth_token_file).decode("utf-8", "replace")
    mailbox = None
    if args.mailbox_url:
        mailbox = MailboxClient(
            resolve_url(args.mailbox_url), load_token(token_file=args.mailbox_token_file)
        )
    adapter = Adapter(
        auth_token=token,
        hmac_key=load_key(args.key_file) if args.key_file else None,
        ed25519_public=load_ed25519_public(args.pubkey) if args.pubkey else None,
        mailbox=mailbox,
        a2a_to=args.a2a_to,
    )
    httpd = make_server(adapter, args.host, args.port)
    _emit({"serving": adapter.base_url, "loopback_only": True})
    sys.stdout.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def _emit(payload: dict) -> None:
    json.dump(payload, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


_SUBCOMMANDS = frozenset(
    {
        "preflight",
        "mac-preflight",
        "send",
        "prepare",
        "write-samples",
        "daemon",
        "enqueue",
        "cancel",
        "status",
        "doctor",
        "receipt",
        "control",
        "keygen",
        "verify",
        "channel",
        "watch-wake",
        "mailbox",
        "serve",
        "setup-mailbox",
        "discover",
        "mcp",
        "local-mcp",
        "hello",
        "inbox",
        "join",
        "watch",
        "who",
        "contacts",
        "export-contacts",
    }
)


def main_channel(argv: list[str] | None = None) -> int:
    """Console entrypoint for `channel` (mirrors scripts/channel)."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        return main(["channel", "--help"])
    first = args[0]
    if first in _SUBCOMMANDS:
        return main(args)
    if first.startswith("-"):
        return main(["channel", *args])
    return main(["channel", "--text", first, *args[1:]])


if __name__ == "__main__":
    raise SystemExit(main())
