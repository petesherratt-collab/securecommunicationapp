# Threat model

## Security claims

After successful mutual confirmation, each device has evidence that the other
party's currently registered credential approved the exact new encrypted session.
An honest relay cannot read message content, and a malicious relay cannot alter
authenticated transcript fields or ciphertext without detection.

## Explicit non-claims

The protocol does not secure the original phone call, SMS, or email. It does not
prove honesty, business authorisation, freedom from coercion, endpoint integrity,
or legal identity beyond the organisation's enrolment process. It does not stop a
participant from copying content.

## Priority adversaries

- an impersonator controlling the invitation channel
- a relay that reads, alters, reorders, duplicates, or withholds traffic
- a thief holding a lost phone or YubiKey
- a malicious or compromised administrator
- malware controlling a participant endpoint
- notification-fatigue and social-engineering attackers

## Required production controls

- YubiKey/WebAuthn enrolment with explicit company identity proofing
- hardware-protected phone keys and local user verification
- signed, fresh revocation status before new sessions
- visible warnings after device replacement or administrative recovery
- two-administrator recovery and signed append-only audit events
- replay windows, per-sender sequence tracking, rate limits, and abuse reporting
- independent protocol, mobile, backend, deployment, and usability review
