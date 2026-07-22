# Threat model

## Security claims

After successful mutual key confirmation, each device has evidence that the
other party's currently registered credential approved the exact new encrypted
session and that both endpoints derived matching session secrets. An honest
relay cannot read message content, and a malicious relay cannot alter
authenticated transcript fields or ciphertext without detection.

Within one live proof-of-concept session, separate directional keys and strict
sequence tracking reject reflected, duplicated, and out-of-order ciphertext.

## Explicit non-claims

The protocol does not secure the original phone call, SMS, or email. It does not
prove honesty, business authorisation, freedom from coercion, endpoint integrity,
or legal identity beyond the organisation's enrolment process. It does not stop a
participant from copying content.

The in-memory replay and credential state does not survive process restart. The
proof of concept also does not conceal routing metadata, provide asynchronous
message recovery, tolerate packet reordering, or implement forward-secure key
ratcheting after session establishment.

## Priority adversaries

- an impersonator controlling the invitation channel
- a relay that reads, alters, reorders, duplicates, reflects, or withholds traffic
- a thief holding a lost phone or YubiKey
- a malicious or compromised administrator
- malware controlling a participant endpoint
- notification-fatigue and social-engineering attackers

## Required production controls

- YubiKey/WebAuthn enrolment with explicit company identity proofing
- hardware-protected phone keys and local user verification
- signed, fresh revocation status before new sessions
- durable, atomic replay state and a specified receive window
- visible warnings after device replacement or administrative recovery
- two-administrator recovery and signed append-only audit events
- rate limits, abuse reporting, secure key erasure, and post-compromise recovery
- independent protocol, mobile, backend, deployment, and usability review
