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
- X25519 ephemeral key agreement with explicit two-way key confirmation
- signed acceptance binding both identities and both ephemeral keys
- shared-secret-derived safety phrase
- independent AES-256-GCM keys for each communication direction
- authenticated sender, recipient, session, message type, and sequence metadata
- strict per-direction replay and ordering checks
- online credential revocation checks during session establishment
- automated adversarial tests

## Run locally

Node.js 22 or newer is the only prerequisite.

```bash
npm test
npm run check
npm run demo
```

The demo enrols Alice and Bob, establishes a text session, completes mutual key
confirmation, verifies their matching safety phrase, and exchanges an encrypted
message. The relay sees routing metadata and ciphertext, but no plaintext or
session keys.

## Repository direction

The next layers are native mobile clients, WebAuthn/YubiKey enrolment, a company
directory and credential service, an encrypted relay, and a two-administrator
recovery workflow. See [architecture](docs/architecture.md), [protocol](docs/protocol.md),
and [threat model](docs/threat-model.md).

## Security status

This is reviewable proof-of-concept code, not production security software. Do
not use it for real confidential information until the protocol and all clients,
services, deployment procedures, and dependencies have undergone independent
security review.
