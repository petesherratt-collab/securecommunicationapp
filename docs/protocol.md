# Protocol v1 sketch

Bob creates a one-use invitation signed by his registered Ed25519 credential. It
contains the intended recipient, communication mode, random challenge, expiry,
and Bob's fresh X25519 public key.

Alice verifies the signature, identity, organisation, expiry, and current
credential status. Her signed acceptance covers a hash of the complete original
invitation plus both identities and both ephemeral keys. This prevents the relay
from substituting keys or moving the response to another session.

Both devices calculate X25519, then use HKDF-SHA-256 with the transcript hash as
salt and a protocol-specific context label. The transcript also produces a short
safety phrase shown on both devices. Messages use AES-256-GCM and authenticate
their session identifier and sequence number as associated data.

Canonical JSON in this proof of concept is local protocol machinery, not a final
wire-format decision. A production protocol should adopt a reviewed canonical
encoding such as deterministic CBOR and specify state-machine, ordering,
concurrency, and key-erasure behaviour precisely.
