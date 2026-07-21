import { createServer } from "node:http";
import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify } from "node:crypto";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const publicDirectory = fileURLToPath(new URL("./public/", import.meta.url));
const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8" };
const VERSION = 2;

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}
function hash(value) { return createHash("sha256").update(value).digest(); }
function token() { return randomBytes(32).toString("base64url"); }
function sameSecret(a, b) { const left = hash(a), right = hash(b); return timingSafeEqual(left, right); }
function validSignature(payload, signature, jwk) {
  try { return verify(null, Buffer.from(canonical(payload)), createPublicKey({ key: jwk, format: "jwk" }), Buffer.from(signature, "base64url")); }
  catch { return false; }
}

function securityHeaders(contentType = "application/json; charset=utf-8") {
  return {
    "content-type": contentType, "cache-control": "no-store", "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer", "cross-origin-opener-policy": "same-origin",
    "content-security-policy": "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  };
}
function json(response, status, value) { response.writeHead(status, securityHeaders()); response.end(JSON.stringify(value)); }
async function body(request) {
  const chunks = []; let size = 0;
  for await (const chunk of request) { size += chunk.length; if (size > 64_000) throw Object.assign(new Error("request body too large"), { status: 413 }); chunks.push(chunk); }
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"); }
  catch { throw Object.assign(new Error("invalid JSON"), { status: 400 }); }
}

function createState(options = {}) {
  const aliceCode = options.aliceEnrollmentToken || process.env.ALICE_ENROLLMENT_TOKEN || token();
  const bobCode = options.bobEnrollmentToken || process.env.BOB_ENROLLMENT_TOKEN || token();
  const adminToken = options.adminToken || process.env.ADMIN_TOKEN || token();
  return {
    credentials: new Map(), deviceTokens: new Map(), invitations: new Map(), acceptances: new Map(), messages: new Map(), limits: new Map(),
    enrolments: new Map([
      ["alice@example.com", { identityId: "alice@example.com", displayName: "Alice Smith", organisationId: "example-company", secret: aliceCode, used: false }],
      ["bob@example.com", { identityId: "bob@example.com", displayName: "Bob Jones", organisationId: "example-company", secret: bobCode, used: false }],
    ]),
    demoSecrets: { aliceCode, bobCode, adminToken },
  };
}

function authenticate(request, state) {
  const value = request.headers.authorization;
  if (!value?.startsWith("Bearer ")) throw Object.assign(new Error("authentication required"), { status: 401 });
  const supplied = value.slice(7);
  for (const [stored, identityId] of state.deviceTokens) if (sameSecret(supplied, stored)) {
    const credential = state.credentials.get(identityId);
    if (!credential || credential.revokedAt) throw Object.assign(new Error("credential revoked"), { status: 403 });
    const now = Date.now(), record = state.limits.get(identityId) || { start: now, count: 0 };
    if (now - record.start > 60_000) { record.start = now; record.count = 0; }
    if (++record.count > 120) throw Object.assign(new Error("rate limit exceeded"), { status: 429 });
    state.limits.set(identityId, record);
    return credential;
  }
  throw Object.assign(new Error("invalid device token"), { status: 401 });
}

function assertRequest(payload, requester, recipient) {
  const issued = Date.parse(payload.issuedAt), expires = Date.parse(payload.expiresAt), now = Date.now();
  if (payload.protocolVersion !== VERSION || payload.communicationMode !== "text") throw Object.assign(new Error("unsupported protocol"), { status: 400 });
  if (payload.requesterIdentityId !== requester.identityId || payload.expectedRecipientIdentityId !== recipient.identityId) throw Object.assign(new Error("identity binding failed"), { status: 403 });
  if (requester.organisationId !== recipient.organisationId) throw Object.assign(new Error("cross-organisation request refused"), { status: 403 });
  if (!payload.sessionId || !payload.challenge || !payload.requesterEphemeralPublicKey || !Number.isFinite(issued) || !Number.isFinite(expires) || issued > now + 5_000 || expires <= now || expires - issued > 120_000) throw Object.assign(new Error("invalid request lifetime or fields"), { status: 400 });
}

async function handleApi(request, response, state) {
  const url = new URL(request.url, "http://localhost"), parts = url.pathname.split("/").filter(Boolean), method = request.method;
  if (method === "GET" && url.pathname === "/api/health") return json(response, 200, { status: "ok", protocolVersion: VERSION });
  if (method === "POST" && url.pathname === "/api/enrol") {
    const value = await body(request), record = state.enrolments.get(value.identityId);
    if (!record || record.used || typeof value.enrollmentToken !== "string" || !sameSecret(value.enrollmentToken, record.secret)) return json(response, 403, { error: "invalid or used enrolment authorization" });
    if (!value.signingPublicKey || value.signingPublicKey.kty !== "OKP" || value.signingPublicKey.crv !== "Ed25519") return json(response, 400, { error: "invalid signing key" });
    const deviceToken = token(); record.used = true;
    const credential = { identityId: record.identityId, displayName: record.displayName, organisationId: record.organisationId, signingPublicKey: value.signingPublicKey, registeredAt: new Date().toISOString(), revokedAt: null };
    state.credentials.set(record.identityId, credential); state.deviceTokens.set(deviceToken, record.identityId);
    return json(response, 201, { credential, deviceToken });
  }
  if (method === "POST" && parts[0] === "api" && parts[1] === "admin" && parts[2] === "identities" && parts[4] === "revoke") {
    const supplied = request.headers.authorization?.slice(7) || "";
    if (!sameSecret(supplied, state.demoSecrets.adminToken)) return json(response, 403, { error: "administrator authorization required" });
    const credential = state.credentials.get(parts[3]); if (!credential) return json(response, 404, { error: "identity not found" });
    credential.revokedAt = new Date().toISOString(); return json(response, 200, { identityId: credential.identityId, revokedAt: credential.revokedAt });
  }
  const actor = authenticate(request, state);
  if (method === "GET" && url.pathname === "/api/directory") return json(response, 200, [...state.credentials.values()].filter((item) => item.organisationId === actor.organisationId));
  if (method === "POST" && url.pathname === "/api/invitations") {
    const invitation = await body(request), payload = invitation.payload || {}, recipient = state.credentials.get(payload.expectedRecipientIdentityId);
    if (!recipient || recipient.revokedAt) return json(response, 404, { error: "recipient unavailable" });
    assertRequest(payload, actor, recipient);
    if (!validSignature(payload, invitation.signature, actor.signingPublicKey)) return json(response, 403, { error: "invalid invitation signature" });
    if (state.invitations.has(payload.sessionId)) return json(response, 409, { error: "session already exists" });
    state.invitations.set(payload.sessionId, invitation); return json(response, 201, { sessionId: payload.sessionId });
  }
  if (method === "GET" && url.pathname === "/api/invitations") return json(response, 200, [...state.invitations.values()].filter((item) => item.payload.expectedRecipientIdentityId === actor.identityId && !state.acceptances.has(item.payload.sessionId)));
  if (method === "POST" && parts[0] === "api" && parts[1] === "sessions" && parts[3] === "acceptance") {
    const invitation = state.invitations.get(parts[2]), acceptance = await body(request);
    if (!invitation) return json(response, 404, { error: "invitation not found" });
    if (actor.identityId !== invitation.payload.expectedRecipientIdentityId) return json(response, 403, { error: "only the intended recipient may accept" });
    if (Date.parse(invitation.payload.expiresAt) <= Date.now()) return json(response, 410, { error: "invitation expired" });
    if (state.acceptances.has(parts[2])) return json(response, 409, { error: "session already accepted" });
    const value = acceptance.payload || {}, expectedHash = hash(canonical(invitation)).toString("base64url");
    const bound = value.protocolVersion === VERSION && value.sessionId === invitation.payload.sessionId && value.requestHash === expectedHash && value.requesterIdentityId === invitation.payload.requesterIdentityId && value.recipientIdentityId === actor.identityId && canonical(value.requesterEphemeralPublicKey) === canonical(invitation.payload.requesterEphemeralPublicKey) && value.communicationMode === invitation.payload.communicationMode && value.recipientEphemeralPublicKey && typeof value.recipientKeyConfirmation === "string";
    if (!bound || !validSignature(value, acceptance.signature, actor.signingPublicKey)) return json(response, 403, { error: "invalid or unbound acceptance" });
    state.acceptances.set(parts[2], acceptance); return json(response, 201, { sessionId: parts[2] });
  }
  if (method === "GET" && parts[0] === "api" && parts[1] === "sessions" && parts[3] === "acceptance") {
    const invitation = state.invitations.get(parts[2]);
    if (!invitation || ![invitation.payload.requesterIdentityId, invitation.payload.expectedRecipientIdentityId].includes(actor.identityId)) return json(response, 404, { error: "session not found" });
    const acceptance = state.acceptances.get(parts[2]); return acceptance ? json(response, 200, acceptance) : json(response, 404, { error: "acceptance not ready" });
  }
  if (parts[0] === "api" && parts[1] === "sessions" && parts[3] === "messages") {
    const invitation = state.invitations.get(parts[2]), acceptance = state.acceptances.get(parts[2]);
    if (!invitation || !acceptance || ![invitation.payload.requesterIdentityId, invitation.payload.expectedRecipientIdentityId].includes(actor.identityId)) return json(response, 404, { error: "active session not found" });
    if (method === "POST") {
      const envelope = await body(request);
      const peer = actor.identityId === invitation.payload.requesterIdentityId ? invitation.payload.expectedRecipientIdentityId : invitation.payload.requesterIdentityId;
      if (envelope.sessionId !== parts[2] || envelope.senderIdentityId !== actor.identityId || envelope.recipientIdentityId !== peer || !Number.isSafeInteger(envelope.sequence) || envelope.sequence < 0 || !envelope.ciphertext || !envelope.nonce || !envelope.tag) return json(response, 403, { error: "invalid message authorization or envelope" });
      const list = state.messages.get(parts[2]) || [];
      if (list.some((item) => item.senderIdentityId === actor.identityId && item.sequence === envelope.sequence)) return json(response, 409, { error: "duplicate message sequence" });
      list.push({ ...envelope, relayedAt: new Date().toISOString() }); state.messages.set(parts[2], list); return json(response, 201, { relayedAt: list.at(-1).relayedAt });
    }
    if (method === "GET") { const after = Number(url.searchParams.get("after") ?? -1); return json(response, 200, (state.messages.get(parts[2]) || []).filter((item) => item.senderIdentityId !== actor.identityId && item.sequence > after)); }
  }
  return json(response, 404, { error: "not found" });
}

async function staticFile(request, response) {
  const url = new URL(request.url, "http://localhost"), requested = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
  const relative = normalize(requested).replace(/^(\.\.(\/|\\|$))+/, ""), filename = join(publicDirectory, relative);
  if (!filename.startsWith(publicDirectory)) return json(response, 403, { error: "forbidden" });
  try { const content = await readFile(filename); response.writeHead(200, securityHeaders(types[extname(filename)] || "application/octet-stream")); response.end(content); }
  catch (error) { if (error.code === "ENOENT") return json(response, 404, { error: "not found" }); throw error; }
}

export function createAppServer(options = {}) {
  const state = createState(options);
  const server = createServer(async (request, response) => {
    try { if (request.url.startsWith("/api/")) await handleApi(request, response, state); else if (request.method === "GET") await staticFile(request, response); else json(response, 405, { error: "method not allowed" }); }
    catch (error) { json(response, error.status || 500, { error: error.status ? error.message : "internal server error" }); }
  });
  server.demoSecrets = state.demoSecrets;
  return server;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const server = createAppServer(), port = Number(process.env.PORT || 4173);
  server.listen(port, "127.0.0.1", () => {
    console.log(`Secure Communication App v2: http://127.0.0.1:${port}`);
    console.log(`Alice enrolment: ${server.demoSecrets.aliceCode}`);
    console.log(`Bob enrolment:   ${server.demoSecrets.bobCode}`);
    console.log("Open separate browser profiles or devices for Alice and Bob.");
  });
}
