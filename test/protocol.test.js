import assert from "node:assert/strict";
import test from "node:test";
import { generateKeyPairSync } from "node:crypto";
import {
  CredentialRegistry,
  acceptSession,
  completeSession,
  confirmSession,
  createIdentity,
  createSessionRequest,
  decryptMessage,
  encryptMessage,
} from "../packages/protocol/src/index.js";

function fixture() {
  const registry = new CredentialRegistry();
  const alice = createIdentity("alice", "Alice");
  const bob = createIdentity("bob", "Bob");
  registry.register(alice);
  registry.register(bob);
  return { registry, alice, bob };
}

function establishedSession() {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  const accepted = acceptSession(created.invitation, alice, registry);
  const completed = completeSession(
    created.invitation,
    accepted.response,
    created.requesterEphemeralPrivateKey,
    registry,
  );
  const aliceSession = confirmSession(accepted.pendingSession, completed.requesterConfirmation);
  return { registry, alice, bob, aliceSession, bobSession: completed.session };
}

test("both parties confirm the same key and exchange messages in both directions", () => {
  const { aliceSession, bobSession } = establishedSession();
  assert.equal(bobSession.safetyPhrase, aliceSession.safetyPhrase);

  const fromBob = encryptMessage(bobSession, "from Bob");
  assert.equal(decryptMessage(aliceSession, fromBob), "from Bob");

  const fromAlice = encryptMessage(aliceSession, "from Alice");
  assert.equal(decryptMessage(bobSession, fromAlice), "from Alice");
});

test("rejects an invitation addressed to another person", () => {
  const { registry, alice, bob } = fixture();
  const mallory = createIdentity("mallory", "Mallory");
  registry.register(mallory);
  const created = createSessionRequest(bob, alice.identityId);
  assert.throws(() => acceptSession(created.invitation, mallory, registry), /another identity/);
});

test("rejects expired invitations", () => {
  const { registry, alice, bob } = fixture();
  const start = new Date("2026-01-01T00:00:00Z");
  const created = createSessionRequest(bob, alice.identityId, start);
  assert.throws(
    () => acceptSession(created.invitation, alice, registry, new Date(start.getTime() + 91_000)),
    /expired/,
  );
});

test("rejects replayed invitations", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  acceptSession(created.invitation, alice, registry);
  assert.throws(() => acceptSession(created.invitation, alice, registry), /already used/);
});

test("rejects modified signed request fields at signature verification", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  created.invitation.payload.challenge = "modified-but-well-formed";
  assert.throws(() => acceptSession(created.invitation, alice, registry), /invalid request signature/);
});

test("rejects modified signed response fields", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  const accepted = acceptSession(created.invitation, alice, registry);
  accepted.response.payload.recipientKeyConfirmation = "tampered";
  assert.throws(
    () => completeSession(
      created.invitation,
      accepted.response,
      created.requesterEphemeralPrivateKey,
      registry,
    ),
    /invalid response signature/,
  );
});

test("rejects revoked credentials", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  registry.revoke(bob.identityId);
  assert.throws(() => acceptSession(created.invitation, alice, registry), /revoked/);
});

test("rejects revocation between acceptance and completion", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  const accepted = acceptSession(created.invitation, alice, registry);
  registry.revoke(alice.identityId);
  assert.throws(
    () => completeSession(
      created.invitation,
      accepted.response,
      created.requesterEphemeralPrivateKey,
      registry,
    ),
    /revoked/,
  );
});

test("wrong requester private key fails explicit key confirmation", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  const accepted = acceptSession(created.invitation, alice, registry);
  const wrongKey = generateKeyPairSync("x25519").privateKey;
  assert.throws(
    () => completeSession(created.invitation, accepted.response, wrongKey, registry),
    /recipient key confirmation failed/,
  );
});

test("recipient cannot use a session before requester key confirmation", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  const accepted = acceptSession(created.invitation, alice, registry);
  assert.throws(() => encryptMessage(accepted.pendingSession, "not yet"), /not mutually confirmed/);
});

test("rejects reflected ciphertext", () => {
  const { bobSession } = establishedSession();
  const message = encryptMessage(bobSession, "outgoing");
  assert.throws(() => decryptMessage(bobSession, message), /unexpected message sender/);
});

test("rejects replayed ciphertext", () => {
  const { aliceSession, bobSession } = establishedSession();
  const message = encryptMessage(bobSession, "once");
  assert.equal(decryptMessage(aliceSession, message), "once");
  assert.throws(() => decryptMessage(aliceSession, message), /replayed or out-of-order/);
});

test("rejects out-of-order ciphertext without consuming receive state", () => {
  const { aliceSession, bobSession } = establishedSession();
  const first = encryptMessage(bobSession, "first");
  const second = encryptMessage(bobSession, "second");
  assert.throws(() => decryptMessage(aliceSession, second), /replayed or out-of-order/);
  assert.equal(decryptMessage(aliceSession, first), "first");
  assert.equal(decryptMessage(aliceSession, second), "second");
});

test("detects ciphertext and authenticated-context modification", () => {
  const { aliceSession, bobSession } = establishedSession();
  const message = encryptMessage(bobSession, "sensitive");
  message.ciphertext = `${message.ciphertext.slice(0, -1)}A`;
  assert.throws(() => decryptMessage(aliceSession, message));
});

test("rejects malformed nonce and authentication tag", () => {
  const { aliceSession, bobSession } = establishedSession();
  const message = encryptMessage(bobSession, "sensitive");
  const badNonce = { ...message, nonce: "AA" };
  assert.throws(() => decryptMessage(aliceSession, badNonce), /invalid message nonce/);

  const badTag = { ...message, tag: "AA" };
  assert.throws(() => decryptMessage(aliceSession, badTag), /invalid authentication tag/);
});
