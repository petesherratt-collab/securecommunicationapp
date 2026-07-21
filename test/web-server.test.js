import assert from "node:assert/strict";
import test from "node:test";
import { createAppServer } from "../apps/web/server.js";

async function withServer(run) {
  const server = createAppServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  try { await run(`http://127.0.0.1:${address.port}`); }
  finally { await new Promise((resolve) => server.close(resolve)); }
}

async function api(base, path, options = {}) {
  const response = await fetch(`${base}${path}`, { ...options, headers: { "content-type": "application/json" } });
  return { status: response.status, body: await response.json() };
}

test("relay stores public credentials and opaque encrypted envelopes", () => withServer(async (base) => {
  for (const identityId of ["web-bob", "web-alice"]) {
    const result = await api(base, "/api/identities", { method: "POST", body: JSON.stringify({ identityId, displayName: identityId, organisationId: "test-company", signingPublicKey: { kty: "OKP", crv: "Ed25519", x: "public-only" } }) });
    assert.equal(result.status, 201);
  }
  const invitation = { payload: { sessionId: "session-web-test", requesterIdentityId: "web-bob", expectedRecipientIdentityId: "web-alice" }, signature: "opaque-signature" };
  assert.equal((await api(base, "/api/invitations", { method: "POST", body: JSON.stringify(invitation) })).status, 201);
  const pending = await api(base, "/api/invitations?recipient=web-alice");
  assert.deepEqual(pending.body, [invitation]);
  const acceptance = { payload: { sessionId: "session-web-test" }, signature: "opaque-acceptance" };
  assert.equal((await api(base, "/api/sessions/session-web-test/acceptance", { method: "POST", body: JSON.stringify(acceptance) })).status, 201);
  const envelope = { sessionId: "session-web-test", senderIdentityId: "web-alice", sequence: 0, nonce: "opaque-nonce", ciphertext: "opaque-ciphertext", tag: "opaque-tag" };
  assert.equal((await api(base, "/api/sessions/session-web-test/messages", { method: "POST", body: JSON.stringify(envelope) })).status, 201);
  const messages = await api(base, "/api/sessions/session-web-test/messages?sender=web-bob&after=-1");
  assert.equal(messages.body[0].ciphertext, "opaque-ciphertext");
  assert.equal("plaintext" in messages.body[0], false);
}));

test("relay rejects duplicate identities, sessions, acceptances, and sequences", () => withServer(async (base) => {
  const suffix = crypto.randomUUID();
  const bob = `bob-${suffix}`, alice = `alice-${suffix}`, sessionId = `session-${suffix}`;
  const credential = (identityId) => ({ identityId, displayName: identityId, organisationId: "test", signingPublicKey: {} });
  await api(base, "/api/identities", { method: "POST", body: JSON.stringify(credential(bob)) });
  await api(base, "/api/identities", { method: "POST", body: JSON.stringify(credential(alice)) });
  assert.equal((await api(base, "/api/identities", { method: "POST", body: JSON.stringify(credential(bob)) })).status, 409);
  const invitation = { payload: { sessionId, requesterIdentityId: bob, expectedRecipientIdentityId: alice }, signature: "sig" };
  await api(base, "/api/invitations", { method: "POST", body: JSON.stringify(invitation) });
  assert.equal((await api(base, "/api/invitations", { method: "POST", body: JSON.stringify(invitation) })).status, 409);
  const acceptance = { payload: { sessionId }, signature: "sig" };
  await api(base, `/api/sessions/${sessionId}/acceptance`, { method: "POST", body: JSON.stringify(acceptance) });
  assert.equal((await api(base, `/api/sessions/${sessionId}/acceptance`, { method: "POST", body: JSON.stringify(acceptance) })).status, 409);
  const envelope = { sessionId, senderIdentityId: alice, sequence: 0, nonce: "n", ciphertext: "c", tag: "t" };
  await api(base, `/api/sessions/${sessionId}/messages`, { method: "POST", body: JSON.stringify(envelope) });
  assert.equal((await api(base, `/api/sessions/${sessionId}/messages`, { method: "POST", body: JSON.stringify(envelope) })).status, 409);
}));

test("serves the browser application and reports health", () => withServer(async (base) => {
  const health = await api(base, "/api/health");
  assert.deepEqual(health.body, { status: "ok" });
  const response = await fetch(`${base}/`);
  assert.equal(response.status, 200);
  assert.match(await response.text(), /Move the conversation/);
}));

test("demo reset removes in-memory identities", () => withServer(async (base) => {
  const identity = { identityId: `reset-${crypto.randomUUID()}`, displayName: "Reset Test", organisationId: "test", signingPublicKey: {} };
  await api(base, "/api/identities", { method: "POST", body: JSON.stringify(identity) });
  assert.equal((await api(base, "/api/identities")).body.length > 0, true);
  assert.equal((await api(base, "/api/demo/reset", { method: "POST", body: "{}" })).status, 200);
  assert.deepEqual((await api(base, "/api/identities")).body, []);
}));
