import assert from "node:assert/strict";
import test from "node:test";
import {
  CredentialRegistry,
  acceptSession,
  completeSession,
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

test("both parties derive the same phrase and encryption key", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  const accepted = acceptSession(created.invitation, alice, registry);
  const completed = completeSession(created.invitation, accepted.response, created.requesterEphemeralPrivateKey, registry);
  assert.equal(completed.safetyPhrase, accepted.session.safetyPhrase);
  const message = encryptMessage(completed, "sensitive", 0);
  assert.equal(decryptMessage(accepted.session, message), "sensitive");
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
  assert.throws(() => acceptSession(created.invitation, alice, registry, new Date(start.getTime() + 91_000)), /expired/);
});

test("rejects replayed invitations", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  acceptSession(created.invitation, alice, registry);
  assert.throws(() => acceptSession(created.invitation, alice, registry), /already used/);
});

test("rejects modified signed request fields", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  created.invitation.payload.communicationMode = "voice";
  assert.throws(() => acceptSession(created.invitation, alice, registry), /unsupported communication mode/);
});

test("rejects revoked credentials", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  registry.revoke(bob.identityId);
  assert.throws(() => acceptSession(created.invitation, alice, registry), /revoked/);
});

test("detects ciphertext and context modification", () => {
  const { registry, alice, bob } = fixture();
  const created = createSessionRequest(bob, alice.identityId);
  const accepted = acceptSession(created.invitation, alice, registry);
  const message = encryptMessage(accepted.session, "sensitive", 0);
  message.sequence = 1;
  assert.throws(() => decryptMessage(accepted.session, message));
});
