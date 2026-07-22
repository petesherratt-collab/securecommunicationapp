# Protocol v1 sketch

Bob creates a one-use invitation signed by his registered Ed25519 credential. It
contains the intended recipient, communication mode, random challenge, expiry,
and Bob's fresh X25519 public key.

Alice verifies the signature, identity, organisation, lifetime, and current
credential status. Her signed acceptance covers a hash of the original
invitation, both identities, both ephemeral keys, the communication mode, and an
Alice-to-Bob key-confirmation value derived from the X25519 shared secret.

Bob verifies Alice's signature, derives the same shared secret, and checks her
key-confirmation value. Bob then returns a role-specific key-confirmation value.
Alice does not enable encrypted messaging until that value verifies. This third
step prevents a matching visible transcript from being mistaken for proof that
both devices actually derived the same encryption keys.

HKDF-SHA-256 derives independent keys for Bob-to-Alice traffic,
Alice-to-Bob traffic, each confirmation direction, and the safety phrase. The
safety phrase is therefore bound to both the signed transcript and the X25519
shared secret.

Messages use AES-256-GCM. Authenticated metadata includes protocol version,
message type, session identifier, sender, recipient, and sequence number. Each
session maintains independent send and receive counters. The current proof of
concept enforces strict in-order delivery and rejects duplicates, reflection, and
out-of-order messages.

Canonical JSON in this proof of concept is local protocol machinery, not a final
wire-format decision. A production protocol should adopt a reviewed canonical
encoding such as deterministic CBOR and specify persistence, crash recovery,
concurrency, replay windows, key rotation, and key-erasure behaviour precisely.
