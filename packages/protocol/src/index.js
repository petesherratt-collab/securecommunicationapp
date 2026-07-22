import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
  timingSafeEqual,
  verify,
} from "node:crypto";

const VERSION = 1;
const MODE = "text";
const INVITATION_LIFETIME_MS = 90_000;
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

function decodedPublicKey(value) {
  assert(typeof value === "string" && value.length > 0, "invalid public key encoding");
  try {
    return createPublicKey(value);
  } catch {
    throw new Error("invalid public key encoding");
  }
}

function signature(payload, privateKey) {
  return sign(null, Buffer.from(canonical(payload)), privateKey).toString("base64url");
}

function validSignature(payload, value, publicKey) {
  if (typeof value !== "string") return false;
  try {
    return verify(null, Buffer.from(canonical(payload)), decodedPublicKey(publicKey), Buffer.from(value, "base64url"));
  } catch {
    return false;
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function parsedTime(value, label) {
  const time = Date.parse(value);
  assert(Number.isFinite(time), `invalid ${label}`);
  return time;
}

function invitationTimes(request, now) {
  const issuedAt = parsedTime(request.issuedAt, "invitation issue time");
  const expiresAt = parsedTime(request.expiresAt, "invitation expiry time");
  assert(expiresAt > issuedAt, "invalid invitation lifetime");
  assert(expiresAt - issuedAt <= INVITATION_LIFETIME_MS, "invitation lifetime too long");
  assert(issuedAt <= now.getTime(), "invitation issued in the future");
  assert(expiresAt > now.getTime(), "invitation expired");
  return { issuedAt, expiresAt };
}

function responseCore(responsePayload) {
  const { recipientKeyConfirmation: _ignored, ...core } = responsePayload;
  return core;
}

function handshakeHash(invitation, responsePayload) {
  return createHash("sha256")
    .update(canonical({ invitation, response: responseCore(responsePayload) }))
    .digest();
}

function deriveKey(sharedSecret, salt, label) {
  return Buffer.from(hkdfSync("sha256", sharedSecret, salt, `securecommunicationapp/v1/${label}`, 32));
}

function deriveSecrets(sharedSecret, transcriptHash) {
  return {
    requesterToRecipient: deriveKey(sharedSecret, transcriptHash, "requester-to-recipient"),
    recipientToRequester: deriveKey(sharedSecret, transcriptHash, "recipient-to-requester"),
    requesterConfirmation: deriveKey(sharedSecret, transcriptHash, "requester-confirmation"),
    recipientConfirmation: deriveKey(sharedSecret, transcriptHash, "recipient-confirmation"),
    safetyPhrase: deriveKey(sharedSecret, transcriptHash, "safety-phrase"),
  };
}

function confirmationValue(key, role, sessionId, transcriptHash) {
  return createHmac("sha256", key)
    .update(canonical({
      protocolVersion: VERSION,
      role,
      sessionId,
      transcriptHash: transcriptHash.toString("base64url"),
    }))
    .digest("base64url");
}

function equalBase64Url(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  let leftBuffer;
  let rightBuffer;
  try {
    leftBuffer = Buffer.from(left, "base64url");
    rightBuffer = Buffer.from(right, "base64url");
  } catch {
    return false;
  }
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

function safetyPhrase(key, transcriptHash) {
  const digest = createHmac("sha256", key).update(transcriptHash).digest();
  const a = digest[0] % WORDS.length;
  const b = digest[1] % WORDS.length;
  const number = digest.readUInt16BE(2) % 100;
  return `${WORDS[a]} ${WORDS[b]} ${String(number).padStart(2, "0")}`;
}

function buildSession(invitation, transcriptHash, secrets, role, confirmed) {
  const requesterIdentityId = invitation.payload.requesterIdentityId;
  const recipientIdentityId = invitation.payload.expectedRecipientIdentityId;
  const isRequester = role === "requester";
  return {
    protocolVersion: VERSION,
    sessionId: invitation.payload.sessionId,
    requesterIdentityId,
    recipientIdentityId,
    localIdentityId: isRequester ? requesterIdentityId : recipientIdentityId,
    remoteIdentityId: isRequester ? recipientIdentityId : requesterIdentityId,
    safetyPhrase: safetyPhrase(secrets.safetyPhrase, transcriptHash),
    confirmed,
    sendSequence: 0,
    receiveSequence: 0,
    _sendKey: isRequester ? secrets.requesterToRecipient : secrets.recipientToRequester,
    _receiveKey: isRequester ? secrets.recipientToRequester : secrets.requesterToRecipient,
    _requesterConfirmationKey: secrets.requesterConfirmation,
    _transcriptHash: transcriptHash,
  };
}

function assertSessionReady(session) {
  assert(session && session.protocolVersion === VERSION, "invalid session");
  assert(session.confirmed === true, "session key not mutually confirmed");
}

export function createIdentity(identityId, displayName, organisationId = "example-company") {
  assert(typeof identityId === "string" && identityId.length > 0, "invalid identity id");
  assert(typeof displayName === "string" && displayName.length > 0, "invalid display name");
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
    expiresAt: new Date(now.getTime() + INVITATION_LIFETIME_MS).toISOString(),
  };
  return {
    invitation: { payload, signature: signature(payload, requester.signingPrivateKey) },
    requesterEphemeralPrivateKey: ephemeral.privateKey,
  };
}

export function acceptSession(invitation, recipient, registry, now = new Date()) {
  const request = invitation?.payload;
  assert(request, "invalid invitation");
  assert(request.protocolVersion === VERSION, "unsupported protocol version");
  assert(request.communicationMode === MODE, "unsupported communication mode");
  assert(request.expectedRecipientIdentityId === recipient.identityId, "invitation addressed to another identity");
  invitationTimes(request, now);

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

  const secret = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: decodedPublicKey(request.requesterEphemeralPublicKey),
  });
  const transcriptHash = handshakeHash(invitation, responsePayload);
  const secrets = deriveSecrets(secret, transcriptHash);
  responsePayload.recipientKeyConfirmation = confirmationValue(
    secrets.recipientConfirmation,
    "recipient",
    request.sessionId,
    transcriptHash,
  );

  const response = {
    payload: responsePayload,
    signature: signature(responsePayload, recipient.signingPrivateKey),
  };

  return {
    response,
    pendingSession: buildSession(invitation, transcriptHash, secrets, "recipient", false),
  };
}

export function completeSession(invitation, response, requesterEphemeralPrivateKey, registry, now = new Date()) {
  const request = invitation?.payload;
  const accepted = response?.payload;
  assert(request && accepted, "invalid session response");
  invitationTimes(request, now);
  assert(accepted.protocolVersion === VERSION, "unsupported response protocol version");
  assert(accepted.sessionId === request.sessionId, "response belongs to another session");
  assert(accepted.requesterIdentityId === request.requesterIdentityId, "requester identity changed");
  assert(accepted.recipientIdentityId === request.expectedRecipientIdentityId, "recipient identity changed");
  assert(accepted.requesterEphemeralPublicKey === request.requesterEphemeralPublicKey, "requester encryption key changed");
  assert(accepted.communicationMode === request.communicationMode, "communication mode changed");

  const acceptedAt = parsedTime(accepted.acceptedAt, "acceptance time");
  const issuedAt = parsedTime(request.issuedAt, "invitation issue time");
  const expiresAt = parsedTime(request.expiresAt, "invitation expiry time");
  assert(acceptedAt >= issuedAt && acceptedAt <= now.getTime(), "invalid acceptance time");
  assert(acceptedAt < expiresAt, "acceptance occurred after expiry");

  const expectedHash = createHash("sha256").update(canonical(invitation)).digest("base64url");
  assert(accepted.requestHash === expectedHash, "response does not bind the original invitation");
  const recipient = registry.credential(accepted.recipientIdentityId);
  registry.credential(request.requesterIdentityId);
  assert(validSignature(accepted, response.signature, recipient.signingPublicKey), "invalid response signature");

  const secret = diffieHellman({
    privateKey: requesterEphemeralPrivateKey,
    publicKey: decodedPublicKey(accepted.recipientEphemeralPublicKey),
  });
  const transcriptHash = handshakeHash(invitation, accepted);
  const secrets = deriveSecrets(secret, transcriptHash);
  const expectedConfirmation = confirmationValue(
    secrets.recipientConfirmation,
    "recipient",
    request.sessionId,
    transcriptHash,
  );
  assert(
    equalBase64Url(accepted.recipientKeyConfirmation, expectedConfirmation),
    "recipient key confirmation failed",
  );

  return {
    session: buildSession(invitation, transcriptHash, secrets, "requester", true),
    requesterConfirmation: confirmationValue(
      secrets.requesterConfirmation,
      "requester",
      request.sessionId,
      transcriptHash,
    ),
  };
}

export function confirmSession(pendingSession, requesterConfirmation) {
  assert(pendingSession && pendingSession.confirmed === false, "session is not awaiting confirmation");
  const expected = confirmationValue(
    pendingSession._requesterConfirmationKey,
    "requester",
    pendingSession.sessionId,
    pendingSession._transcriptHash,
  );
  assert(equalBase64Url(requesterConfirmation, expected), "requester key confirmation failed");
  pendingSession.confirmed = true;
  return pendingSession;
}

export function encryptMessage(session, plaintext) {
  assertSessionReady(session);
  assert(typeof plaintext === "string", "plaintext must be a string");
  const sequence = session.sendSequence;
  const nonce = randomBytes(12);
  const header = {
    protocolVersion: VERSION,
    messageType: "encrypted-text",
    sessionId: session.sessionId,
    senderIdentityId: session.localIdentityId,
    recipientIdentityId: session.remoteIdentityId,
    sequence,
  };
  const cipher = createCipheriv("aes-256-gcm", session._sendKey, nonce);
  cipher.setAAD(Buffer.from(canonical(header)));
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  session.sendSequence += 1;
  return {
    ...header,
    nonce: nonce.toString("base64url"),
    ciphertext: ciphertext.toString("base64url"),
    tag: cipher.getAuthTag().toString("base64url"),
  };
}

export function decryptMessage(session, envelope) {
  assertSessionReady(session);
  assert(envelope?.protocolVersion === VERSION, "unsupported message protocol version");
  assert(envelope.messageType === "encrypted-text", "unsupported message type");
  assert(envelope.sessionId === session.sessionId, "message belongs to another session");
  assert(envelope.senderIdentityId === session.remoteIdentityId, "unexpected message sender");
  assert(envelope.recipientIdentityId === session.localIdentityId, "message addressed to another identity");
  assert(Number.isSafeInteger(envelope.sequence) && envelope.sequence >= 0, "invalid message sequence");
  assert(envelope.sequence === session.receiveSequence, "replayed or out-of-order message");

  const header = {
    protocolVersion: envelope.protocolVersion,
    messageType: envelope.messageType,
    sessionId: envelope.sessionId,
    senderIdentityId: envelope.senderIdentityId,
    recipientIdentityId: envelope.recipientIdentityId,
    sequence: envelope.sequence,
  };
  const nonce = Buffer.from(envelope.nonce ?? "", "base64url");
  const tag = Buffer.from(envelope.tag ?? "", "base64url");
  assert(nonce.length === 12, "invalid message nonce");
  assert(tag.length === 16, "invalid authentication tag");

  const decipher = createDecipheriv("aes-256-gcm", session._receiveKey, nonce);
  decipher.setAAD(Buffer.from(canonical(header)));
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext ?? "", "base64url")),
    decipher.final(),
  ]).toString("utf8");
  session.receiveSequence += 1;
  return plaintext;
}
