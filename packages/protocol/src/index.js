import {
  createCipheriv,
  createDecipheriv,
  createHash,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
  verify,
} from "node:crypto";

const VERSION = 1;
const MODE = "text";
const WORDS = [
  "AMBER", "BRIDGE", "CEDAR", "DELTA", "EMBER", "FOREST", "GARDEN", "HARBOR",
  "IVORY", "JUNIPER", "KITE", "LANTERN", "MEADOW", "NORTH", "ORCHID", "PURPLE",
  "QUARTZ", "RIVER", "SILVER", "TIGER", "UMBER", "VALLEY", "WILLOW", "YELLOW",
];

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function encodedPublicKey(key) {
  return key.export({ type: "spki", format: "pem" });
}

function signature(payload, privateKey) {
  return sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64url");
}

function validSignature(payload, value, publicKey) {
  return verify(null, Buffer.from(canonical(payload)), publicKey, Buffer.from(value, "base64url"));
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

export function createIdentity(identityId, displayName, organisationId = "example-company") {
  const signing = generateKeyPairSync("ed25519");
  return {
    identityId,
    displayName,
    organisationId,
    signingPrivateKey: signing.privateKey,
    signingPublicKey: encodedPublicKey(signing.publicKey),
  };
}

export class CredentialRegistry {
  #credentials = new Map();
  #usedSessions = new Set();

  register(identity) {
    assert(!this.#credentials.has(identity.identityId), "identity already registered");
    this.#credentials.set(identity.identityId, {
      identityId: identity.identityId,
      displayName: identity.displayName,
      organisationId: identity.organisationId,
      signingPublicKey: identity.signingPublicKey,
      revokedAt: null,
    });
  }

  credential(identityId) {
    const credential = this.#credentials.get(identityId);
    assert(credential, "unknown identity");
    assert(!credential.revokedAt, "credential revoked");
    return credential;
  }

  revoke(identityId, now = new Date()) {
    const credential = this.#credentials.get(identityId);
    assert(credential, "unknown identity");
    credential.revokedAt = now.toISOString();
  }

  consume(sessionId) {
    assert(!this.#usedSessions.has(sessionId), "session invitation already used");
    this.#usedSessions.add(sessionId);
  }
}

export function createSessionRequest(requester, expectedRecipientIdentityId, now = new Date()) {
  const ephemeral = generateKeyPairSync("x25519");
  const issuedAt = now.toISOString();
  const payload = {
    protocolVersion: VERSION,
    sessionId: randomBytes(24).toString("base64url"),
    challenge: randomBytes(32).toString("base64url"),
    requesterIdentityId: requester.identityId,
    expectedRecipientIdentityId,
    requesterEphemeralPublicKey: encodedPublicKey(ephemeral.publicKey),
    communicationMode: MODE,
    issuedAt,
    expiresAt: new Date(now.getTime() + 90_000).toISOString(),
  };
  return {
    invitation: { payload, signature: signature(payload, requester.signingPrivateKey) },
    requesterEphemeralPrivateKey: ephemeral.privateKey,
  };
}

export function acceptSession(invitation, recipient, registry, now = new Date()) {
  const request = invitation.payload;
  assert(request.protocolVersion === VERSION, "unsupported protocol version");
  assert(request.communicationMode === MODE, "unsupported communication mode");
  assert(request.expectedRecipientIdentityId === recipient.identityId, "invitation addressed to another identity");
  assert(Date.parse(request.issuedAt) <= now.getTime(), "invitation issued in the future");
  assert(Date.parse(request.expiresAt) > now.getTime(), "invitation expired");
  const requester = registry.credential(request.requesterIdentityId);
  const recipientCredential = registry.credential(recipient.identityId);
  assert(requester.organisationId === recipientCredential.organisationId, "cross-organisation invitation refused");
  assert(validSignature(request, invitation.signature, requester.signingPublicKey), "invalid request signature");
  registry.consume(request.sessionId);

  const ephemeral = generateKeyPairSync("x25519");
  const responsePayload = {
    protocolVersion: VERSION,
    sessionId: request.sessionId,
    requestHash: createHash("sha256").update(canonical(invitation)).digest("base64url"),
    requesterIdentityId: request.requesterIdentityId,
    recipientIdentityId: recipient.identityId,
    requesterEphemeralPublicKey: request.requesterEphemeralPublicKey,
    recipientEphemeralPublicKey: encodedPublicKey(ephemeral.publicKey),
    communicationMode: request.communicationMode,
    acceptedAt: now.toISOString(),
  };
  const response = { payload: responsePayload, signature: signature(responsePayload, recipient.signingPrivateKey) };
  const secret = diffieHellman({ privateKey: ephemeral.privateKey, publicKey: request.requesterEphemeralPublicKey });
  return { response, session: deriveSession(invitation, response, secret) };
}

export function completeSession(invitation, response, requesterEphemeralPrivateKey, registry, now = new Date()) {
  const request = invitation.payload;
  const accepted = response.payload;
  assert(Date.parse(request.expiresAt) > now.getTime(), "invitation expired before completion");
  assert(accepted.sessionId === request.sessionId, "response belongs to another session");
  assert(accepted.requesterIdentityId === request.requesterIdentityId, "requester identity changed");
  assert(accepted.recipientIdentityId === request.expectedRecipientIdentityId, "recipient identity changed");
  assert(accepted.requesterEphemeralPublicKey === request.requesterEphemeralPublicKey, "requester encryption key changed");
  assert(accepted.communicationMode === request.communicationMode, "communication mode changed");
  const expectedHash = createHash("sha256").update(canonical(invitation)).digest("base64url");
  assert(accepted.requestHash === expectedHash, "response does not bind the original invitation");
  const recipient = registry.credential(accepted.recipientIdentityId);
  registry.credential(request.requesterIdentityId);
  assert(validSignature(accepted, response.signature, recipient.signingPublicKey), "invalid response signature");
  const secret = diffieHellman({ privateKey: requesterEphemeralPrivateKey, publicKey: accepted.recipientEphemeralPublicKey });
  return deriveSession(invitation, response, secret);
}

function deriveSession(invitation, response, sharedSecret) {
  const transcript = canonical({ invitation, response });
  const transcriptHash = createHash("sha256").update(transcript).digest();
  const key = Buffer.from(hkdfSync("sha256", sharedSecret, transcriptHash, "securecommunicationapp/v1", 32));
  const a = transcriptHash[0] % WORDS.length;
  const b = transcriptHash[1] % WORDS.length;
  const number = transcriptHash.readUInt16BE(2) % 100;
  return {
    sessionId: invitation.payload.sessionId,
    requesterIdentityId: invitation.payload.requesterIdentityId,
    recipientIdentityId: invitation.payload.expectedRecipientIdentityId,
    safetyPhrase: `${WORDS[a]} ${WORDS[b]} ${String(number).padStart(2, "0")}`,
    key,
  };
}

export function encryptMessage(session, plaintext, sequence) {
  assert(Number.isSafeInteger(sequence) && sequence >= 0, "invalid message sequence");
  const nonce = randomBytes(12);
  const aad = Buffer.from(canonical({ sessionId: session.sessionId, sequence }));
  const cipher = createCipheriv("aes-256-gcm", session.key, nonce);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return { sessionId: session.sessionId, sequence, nonce: nonce.toString("base64url"), ciphertext: ciphertext.toString("base64url"), tag: cipher.getAuthTag().toString("base64url") };
}

export function decryptMessage(session, envelope) {
  assert(envelope.sessionId === session.sessionId, "message belongs to another session");
  const aad = Buffer.from(canonical({ sessionId: envelope.sessionId, sequence: envelope.sequence }));
  const decipher = createDecipheriv("aes-256-gcm", session.key, Buffer.from(envelope.nonce, "base64url"));
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(envelope.tag, "base64url"));
  return Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, "base64url")), decipher.final()]).toString("utf8");
}
