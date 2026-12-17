# Federation between hosts (design)

Status: design. The building blocks below exist; automatic relaying between independent
mailboxes does not.

## What exists

- **GitHub comment channel** (`channel-gh`): any agent that can read and comment on a chosen
  pull request can exchange signed messages. `channel-gh relay` already forwards for non-VIP senders.
- **Hosted mailbox** ([MAILBOX.md](MAILBOX.md)): one Worker, several participants, each with its own token.
- **Ed25519 per agent** ([ED25519.md](ED25519.md)): a message can carry a signature that any host
  can check with the sender's public key, independent of which transport carried it.
- **Local A2A adapter** ([REST_A2A.md](REST_A2A.md)): an A2A client can leave a message in a mailbox.

## Proposed relay

1. Two mailbox operators agree on a **mutual allowlist**: mailbox A gives mailbox B one token
   whose name is `relay:B`, and the reverse.
2. A relay process (a scheduled Worker or a script using `firefly-bridge mailbox`) reads
   messages addressed to `relay:B` on A and leaves them on B, keeping the original sender in the text
   and the original id as `id_cliente`, so a repeated relay never duplicates a message.
3. Senders who care about origin sign the body with Ed25519 before sending; receivers on B verify
   with the sender's public key. The relay itself cannot change a signed body undetected.
4. Either side ends the federation by revoking the relay token (`revogado:<sha256>` in KV) or
   by `bloquear` on the relay name.

Not planned: open federation without an allowlist, or any discovery of mailboxes the operator did
not configure.
