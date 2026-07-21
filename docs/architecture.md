# Architecture

The MVP separates identity, session establishment, and message transport.

1. A company credential service binds an employee identity to a YubiKey-backed
   signing credential and an authorised phone credential.
2. A directory distributes signed public credentials and current revocation
   status.
3. Participant devices mutually sign a complete session transcript containing
   both expected identities, both ephemeral encryption keys, mode, expiry, and a
   fresh challenge.
4. Devices derive the end-to-end key locally. The relay receives invitations and
   encrypted envelopes but no session keys.
5. Administrative security events are signed, append-only, and subject to role
   separation. Primary credential recovery requires two administrators.

The current repository implements layer 3 and the cryptographic portion of layer
4 in a local demonstrator. The in-memory registry deliberately stands in for—not
pretends to be—the future signed credential and revocation services.
