# Secure Communication App

This repository is a hardened proof-of-concept for colleagues who need to move
an ordinary call or text conversation into a mutually authenticated,
end-to-end-encrypted text session.

It does not make the original channel secure and does not prove that an
authenticated employee is honest, authorised, uncoerced, or using an
uncompromised endpoint. **Do not use it for real confidential information.**

## Security demonstrator v2

- separate Alice and Bob device pages; one page cannot approve both sides
- organisation-issued, identity-bound, single-use enrolment authorizations
- non-extractable Ed25519 device signing keys stored in browser IndexedDB
- authenticated bearer access to all directory, invitation, and relay APIs
- server verification of invitation and acceptance signatures and roles
- complete identity, mode, lifetime, transcript, and ephemeral-key binding
- X25519 and HKDF-SHA-256 key agreement
- secret-derived recipient key-confirmation proof and safety phrase
- separate AES-256-GCM traffic keys for each direction
- sender, recipient, session, and sequence authenticated as message context
- administrator-only revocation, rate limits, body limits, and CSP headers
- adversarial tests for forgery, misaddressing, unauthorized roles, replay, and
  revocation

## Run locally

Node.js 22 or newer is the only prerequisite.

```bash
npm test
npm start
```

The server prints separate, random one-time enrolment codes for Alice and Bob.
Open `http://127.0.0.1:4173/?as=alice` in one browser profile and
`http://127.0.0.1:4173/?as=bob` in a separate profile or device. Enter only that
participant's code in each profile.

For repeatable local automation, codes may be supplied explicitly:

```bash
ALICE_ENROLLMENT_TOKEN=alice-secret \
BOB_ENROLLMENT_TOKEN=bob-secret \
ADMIN_TOKEN=admin-secret \
npm start
```

These development environment values are not a production secret-management
design.

## Remaining production work

- WebAuthn/YubiKey attestation and organisation identity-proofing integration
- durable database state and transactional sequence enforcement
- two-administrator recovery and signed append-only audit history
- delivery notifications, expiry cleanup, and session termination on revocation
- independent protocol review, browser/mobile penetration testing, and usability
  testing of the safety-phrase ceremony
- native managed-device clients and hardware-backed key policy

See [architecture](docs/architecture.md), [protocol](docs/protocol.md), and
[threat model](docs/threat-model.md).
