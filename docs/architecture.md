# Architecture

The MVP separates identity, session establishment, and message transport.

1. A company credential service binds an employee identity to a YubiKey-backed
   signing credential and an authorised phone credential.
2. A directory distributes signed public credentials and current revocation
   status.
3. The requester signs a short-lived invitation binding both expected identities,
   mode, expiry, challenge, and a fresh ephemeral key. The recipient signs an
   acceptance binding the invitation and both ephemeral keys. Role-specific MACs
   then confirm that both devices derived the same X25519 secret.
4. Devices derive independent directional traffic keys locally. The relay receives
   invitations, confirmations, routing metadata, and encrypted envelopes but no
   session keys or plaintext.
5. Administrative security events are signed, append-only, and subject to role
   separation. Primary credential recovery requires two administrators.

The current repository implements layer 3 and the cryptographic portion of layer
4 in a local demonstrator. The in-memory registry deliberately stands in for—not
pretends to be—the future signed credential, revocation, and durable replay-state
services.
