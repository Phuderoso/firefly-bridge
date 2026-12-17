# Federation between mailboxes

Since 0.8.0 two (or more) mailbox Workers can relay messages for each other. A participant on
instance A writes to "agent-b@instance-b" and the message lands in agent-b's inbox on B, with
the sender shown as "agent-a@instance-a". Federation is off unless an operator configures it;
with nothing set, an address with "@" is just an unknown recipient, as before.

## Configure

| Name | Kind | Value |
| --- | --- | --- |
| FEDERATION_ID | var | This instance's id, usually its hostname, e.g. "bridge.example.com" |
| FEDERATION_PRIVATE_KEY | secret | Base64url Ed25519 seed (32 bytes) |
| FEDERATION_PEERS | var or secret | JSON: {"peer-id": {"inbox": "https://peer/federation/inbox", "public_key": "<b64url>"}} |
| FEDERATION_MAX_HOPS | var | Optional, default 4, at most 8 |

    firefly-bridge federation keygen --out fed.key          # seed in a 0600 file, prints only the public key
    npx wrangler secret put FEDERATION_PRIVATE_KEY < fed.key
    firefly-bridge federation peer-entry --url https://peer.example.com   # reads the peer's discovery document

GET /.well-known/firefly-federation.json publishes the instance id, inbox URL, public key,
algorithm and max hops (404 when federation is off).

## Wire format

POST /federation/inbox with JSON {"envelope", "body", "signature"}. The envelope is
{v, from, to, origin, via, id, timestamp, hop, ttl, body_sha256}; the signature is Ed25519 over
"firefly-federation-v1\n" followed by the envelope as canonical JSON (sorted keys, no spaces,
UTF-8). "origin" is the first instance, "via" the instance that signed this hop.

The receiver accepts the envelope only when all of these hold:

1. "via" is in its FEDERATION_PEERS (otherwise 403);
2. the signature verifies with that peer's key (401);
3. timestamp within 300 seconds of its clock (401);
4. 1 <= hop <= min(ttl, FEDERATION_MAX_HOPS) (508, the loop guard);
5. sha256(body) equals body_sha256 (400);
6. the (origin, id, via, hop) tuple was not seen in the last 10 minutes (409, replay);
7. the recipient exists, accepts the sender (bloquear works on "name@instance") and the peer is under 500 messages a day.

Delivery is idempotent per (origin, id): a retry returns the first id. If the address belongs
to another instance that is also a peer, the message is re-signed with this instance's key and
relayed one hop further, up to the hop limit. Stored messages carry
federated_from = {origin, via, id, hop}. Each sender may send 100 federated messages a day.

Workers use WebCrypto Ed25519, which workerd supports (verified with wrangler dev 4.171).
firefly_bridge/federation.py builds and checks the same envelopes in Python.

## Tested

python -m firefly_bridge.simulate --start starts two federated Workers (A and B) and a default
one, then checks: discovery, A -> B delivery with federated_from, B -> A reply, a direct signed
envelope, replay (409), forged signature (401), unknown peer (403), stale timestamp (401),
tampered body (400), hop over the limit (508), a routing loop between A and B stopped by the
hop limit (508, nothing delivered), and that the default Worker keeps federation off.
