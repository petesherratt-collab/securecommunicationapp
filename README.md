# Secure Communication App

This repository is a security MVP for colleagues whose ordinary call or text
conversation becomes sensitive. It demonstrates a safer transition into a new,
mutually authenticated, end-to-end encrypted session.

The application does **not** make the original call or text secure and does not
guarantee that an authenticated employee is honest, authorised, uncoerced, or
using an uncompromised device.

## Current vertical slice

- Ed25519 employee/device credentials (standing in for company-issued,
  YubiKey-enrolled credentials)
- signed, single-use, short-lived session invitations
- recipient and communication-mode binding
- X25519 ephemeral key agreement
- signed acceptance binding both identities and both ephemeral keys
- transcript-derived safety phrase
- AES-256-GCM encrypted messages bound to their session and sequence number
- online revocation and replay checks
- automated adversarial tests

## Run locally

Node.js 22 or newer is the only prerequisite.

```bash
npm test
npm run demo
npm start
```

The demo enrols Alice and Bob, establishes a text session, verifies their
matching safety phrase, and exchanges an encrypted message. The relay sees only
ciphertext.

`npm start` launches the interactive browser demonstrator at
`http://127.0.0.1:4173`. Enrol Alice and Bob, have Bob initiate a session, let
Alice approve it, confirm the matching phrase on both panes, and exchange
encrypted messages. Identity and session keys are generated in browser memory;
the local relay receives public credentials and opaque ciphertext only. Refreshing
the single-page demonstration intentionally resets its in-memory relay and devices.

## Repository direction

The next layers are native mobile clients, WebAuthn/YubiKey enrolment, a durable
credential service, and a two-administrator recovery workflow. See [architecture](docs/architecture.md), [protocol](docs/protocol.md),
and [threat model](docs/threat-model.md).

## Security status

This is reviewable proof-of-concept code, not production security software. Do
not use it for real confidential information until the protocol and all clients,
services, deployment procedures, and dependencies have undergone independent
security review.
