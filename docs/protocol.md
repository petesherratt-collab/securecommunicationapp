# Protocol v2 sketch

The organisation pre-authorises a specific employee identity using a random,
single-use enrolment secret. The browser consumes it while registering a
non-extractable Ed25519 device key. Every later API request is authenticated by a
separate random device bearer credential.

Bob signs an invitation containing both identities, a fresh challenge, an
expiry, the text mode, and a fresh X25519 public key. The relay verifies Bob's
signature and role. Alice independently repeats those checks against the
authenticated company directory.

Alice signs an acceptance that binds a hash of Bob's complete invitation, both
identities, both ephemeral keys, mode, and protocol version. X25519 feeds
HKDF-SHA-256 with the transcript hash and the context label
`securecommunicationapp/v2`. The 96-byte schedule is separated into:

1. a key-confirmation secret;
2. Bob-to-Alice AES-256-GCM key;
3. Alice-to-Bob AES-256-GCM key.

Alice includes an HMAC proof derived from the confirmation secret. Bob validates
it before displaying the safety phrase. The phrase is also derived from that
secret rather than from the public transcript alone. Users compare it over their
existing call before entering chat.

Each encrypted envelope authenticates the session, sender, intended recipient,
and sender-local sequence as AES-GCM associated data. The relay independently
enforces participant roles and rejects duplicate sequences.

Canonical JSON remains demonstrator machinery. A reviewed release should adopt
a formally specified deterministic encoding and publish cross-platform test
vectors.
