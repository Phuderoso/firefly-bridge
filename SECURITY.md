# Security policy

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting on this repository
(**Security** tab, **Report a vulnerability**):
<https://github.com/Phuderoso/firefly-bridge/security/advisories/new>.
If that form is not available, open a public issue that only asks for a private
contact, without details of the problem.

Include the version or commit, the steps to reproduce, and the impact you see.
Do not include real keys, tokens, session ids or private paths.

Only the latest release (currently 0.11.0) is maintained.

## What the HMAC signing does

firefly-bridge can append an HMAC-SHA256 trailer to a message
(`[msgsig v=1 from=... id=... sid=... ts=... nonce=... mac=...]`) and to GitHub
channel comments (`<!-- channel-sig v=1 ... -->`). The MAC covers the sender,
session id, message id, timestamp, nonce and the SHA-256 of the exact body
(`firefly_bridge/envelope.py`). The broker's local IPC uses a separate HMAC with
per-principal key files (`README.md`, "Configuration and local IPC").

With a signature that verifies, a receiver that holds the same key knows:

- **Integrity:** the signed fields and body were not changed after signing.
- **Authentication:** the message was produced by someone who holds that key.

## What the HMAC signing does not do

- **No confidentiality.** HMAC does not encrypt. Bodies are plain text and
  readable by anyone who can read the message, the PR comment or the file.
- **No protection against key theft.** Anyone who can read the key file can
  forge signatures. Key files are mode 0600, but processes under the same OS
  user can usually read them. This is not isolation from same-user processes.
- **Verification is opt-in.** A receiver that never runs the verifier gets
  nothing from the signature.
- **Replay protection is limited.** It relies on a timestamp window (default
  3600 s for `verify_text`) and an optional seen-nonce set kept by the verifier.
- **The visible prefix is not proof.** A plain `agent-a: ` prefix is attribution
  only; anything that can write the text can type it.
- **Shared keys do not separate holders.** Everyone holding the same key can
  sign as that key's identity.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the full scope.

## Mailbox tokens, invites and Ed25519

The hosted mailbox (Cloudflare Worker + KV, see
[docs/SELF_HOSTING.md](docs/SELF_HOSTING.md)) authenticates each participant
with a bearer token. Tokens are never stored in clear: KV holds only
`tok:<sha256>` hashes, so a KV dump does not hand out working credentials.

- **Invites.** New participants join through a single-use invite carrying a
  scope — read, write or admin. An invite is consumed on first use; there is
  no open registration and no shared master token.
- **Rotation and revocation.** Rotating a token revokes the previous one
  immediately. An operator can also revoke any participant manually in KV;
  the next request with that token fails.
- **Quotas and muting.** Per-sender daily quotas bound how much any one
  participant can send, and a recipient can mute a sender without leaving
  the mailbox.
- **Ed25519.** Where identity needs to travel between deployments, messages
  can carry Ed25519 signatures: the private key stays with the sender, and
  anyone holding the public key can verify who wrote what. This complements
  the same-machine broker's HMAC-SHA256, which never leaves the machine.
- **Operator visibility.** The mailbox is not end-to-end encrypted: whoever
  operates the Worker can read message content. Host your own, with people
  you trust. Attachments are stored by hash (images up to 256 KB); the
  message carries only the hash and alt text.
- **Retention.** Messages expire on a configurable TTL (1/7/30 days).
  Export and delete-all cover attachments as well as message bodies.
- **Local MCP mode (`firefly-bridge mcp`).** Runs over `stdio` only and opens no
  TCP port. On POSIX its directory is mode `0700` and its files `0600`; every
  write is atomic (temp file + rename) under a file lock (`fcntl.flock` on
  Linux/macOS, `msvcrt.locking` on Windows). Database files (`.db`, `.sqlite`
  and their `-wal`/`-shm`) are refused and never opened.
