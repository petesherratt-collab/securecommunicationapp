import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const publicDirectory = fileURLToPath(new URL("./public/", import.meta.url));
const state = {
  identities: new Map(),
  invitations: new Map(),
  acceptances: new Map(),
  messages: new Map(),
};

const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml" };

function json(response, status, value) {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
  response.end(JSON.stringify(value));
}

async function body(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 256_000) throw new Error("request body too large");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
}

function route(request, response) {
  const url = new URL(request.url, "http://localhost");
  const parts = url.pathname.split("/").filter(Boolean);
  return { url, parts, method: request.method, response };
}

async function api(request, response) {
  const { url, parts, method } = route(request, response);
  if (method === "GET" && url.pathname === "/api/health") return json(response, 200, { status: "ok" });
  if (method === "POST" && url.pathname === "/api/demo/reset") {
    for (const collection of Object.values(state)) collection.clear();
    return json(response, 200, { status: "reset" });
  }
  if (method === "GET" && url.pathname === "/api/identities") return json(response, 200, [...state.identities.values()]);

  if (method === "POST" && url.pathname === "/api/identities") {
    const value = await body(request);
    if (!value.identityId || !value.displayName || !value.organisationId || !value.signingPublicKey) return json(response, 400, { error: "missing identity fields" });
    if (state.identities.has(value.identityId)) return json(response, 409, { error: "identity already exists" });
    const credential = { ...value, revokedAt: null, registeredAt: new Date().toISOString() };
    state.identities.set(value.identityId, credential);
    return json(response, 201, credential);
  }

  if (method === "POST" && parts[0] === "api" && parts[1] === "identities" && parts[3] === "revoke") {
    const credential = state.identities.get(parts[2]);
    if (!credential) return json(response, 404, { error: "identity not found" });
    credential.revokedAt = new Date().toISOString();
    return json(response, 200, credential);
  }

  if (method === "POST" && url.pathname === "/api/invitations") {
    const invitation = await body(request);
    const payload = invitation.payload || {};
    if (!payload.sessionId || !payload.requesterIdentityId || !payload.expectedRecipientIdentityId || !invitation.signature) return json(response, 400, { error: "invalid invitation" });
    if (!state.identities.has(payload.requesterIdentityId) || !state.identities.has(payload.expectedRecipientIdentityId)) return json(response, 404, { error: "unknown identity" });
    if (state.invitations.has(payload.sessionId)) return json(response, 409, { error: "session already exists" });
    state.invitations.set(payload.sessionId, invitation);
    return json(response, 201, { sessionId: payload.sessionId });
  }

  if (method === "GET" && parts[0] === "api" && parts[1] === "invitations" && parts.length === 3) {
    const invitation = state.invitations.get(parts[2]);
    return invitation ? json(response, 200, invitation) : json(response, 404, { error: "invitation not found" });
  }

  if (method === "GET" && parts[0] === "api" && parts[1] === "invitations" && parts.length === 2) {
    const recipient = url.searchParams.get("recipient");
    const pending = [...state.invitations.values()].filter((item) => item.payload.expectedRecipientIdentityId === recipient && !state.acceptances.has(item.payload.sessionId));
    return json(response, 200, pending);
  }

  if (method === "POST" && parts[0] === "api" && parts[1] === "sessions" && parts[3] === "acceptance") {
    const sessionId = parts[2];
    if (!state.invitations.has(sessionId)) return json(response, 404, { error: "invitation not found" });
    if (state.acceptances.has(sessionId)) return json(response, 409, { error: "session already accepted" });
    const acceptance = await body(request);
    if (acceptance?.payload?.sessionId !== sessionId || !acceptance.signature) return json(response, 400, { error: "invalid acceptance" });
    state.acceptances.set(sessionId, acceptance);
    return json(response, 201, { sessionId });
  }

  if (method === "GET" && parts[0] === "api" && parts[1] === "sessions" && parts[3] === "acceptance") {
    const acceptance = state.acceptances.get(parts[2]);
    return acceptance ? json(response, 200, acceptance) : json(response, 404, { error: "acceptance not ready" });
  }

  if (method === "POST" && parts[0] === "api" && parts[1] === "sessions" && parts[3] === "messages") {
    if (!state.acceptances.has(parts[2])) return json(response, 409, { error: "session is not mutually accepted" });
    const envelope = await body(request);
    if (envelope.sessionId !== parts[2] || !Number.isSafeInteger(envelope.sequence) || !envelope.ciphertext || !envelope.nonce || !envelope.tag) return json(response, 400, { error: "invalid encrypted envelope" });
    const list = state.messages.get(parts[2]) || [];
    if (list.some((item) => item.senderIdentityId === envelope.senderIdentityId && item.sequence === envelope.sequence)) return json(response, 409, { error: "duplicate message sequence" });
    list.push({ ...envelope, relayedAt: new Date().toISOString() });
    state.messages.set(parts[2], list);
    return json(response, 201, { relayedAt: list.at(-1).relayedAt });
  }

  if (method === "GET" && parts[0] === "api" && parts[1] === "sessions" && parts[3] === "messages") {
    const after = Number(url.searchParams.get("after") ?? -1);
    const sender = url.searchParams.get("sender");
    return json(response, 200, (state.messages.get(parts[2]) || []).filter((item) => item.senderIdentityId !== sender && item.sequence > after));
  }

  return json(response, 404, { error: "not found" });
}

async function staticFile(request, response) {
  const url = new URL(request.url, "http://localhost");
  const requested = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
  const relative = normalize(requested).replace(/^(\.\.(\/|\\|$))+/, "");
  const filename = join(publicDirectory, relative);
  if (!filename.startsWith(publicDirectory)) return json(response, 403, { error: "forbidden" });
  try {
    const content = await readFile(filename);
    response.writeHead(200, { "content-type": types[extname(filename)] || "application/octet-stream", "cache-control": "no-store" });
    response.end(content);
  } catch (error) {
    if (error.code === "ENOENT") return json(response, 404, { error: "not found" });
    throw error;
  }
}

export function createAppServer() {
  return createServer(async (request, response) => {
    try {
      if (request.url.startsWith("/api/")) await api(request, response);
      else if (request.method === "GET") await staticFile(request, response);
      else json(response, 405, { error: "method not allowed" });
    } catch (error) {
      json(response, error.message === "request body too large" ? 413 : 500, { error: error.message });
    }
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 4173);
  createAppServer().listen(port, "127.0.0.1", () => console.log(`Secure Communication App: http://127.0.0.1:${port}`));
}
