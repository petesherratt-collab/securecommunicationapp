const people = {
  bob: { identityId: "bob@example.com", displayName: "Bob Jones", organisationId: "example-company", keys: null, session: null, sequence: 0, seen: -1 },
  alice: { identityId: "alice@example.com", displayName: "Alice Smith", organisationId: "example-company", keys: null, session: null, sequence: 0, seen: -1 },
};

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const words = ["AMBER","BRIDGE","CEDAR","DELTA","EMBER","FOREST","GARDEN","HARBOR","IVORY","JUNIPER","KITE","LANTERN","MEADOW","NORTH","ORCHID","PURPLE","QUARTZ","RIVER","SILVER","TIGER","UMBER","VALLEY","WILLOW","YELLOW"];

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}
function b64(bytes) { return btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", ""); }
function unb64(value) { const raw = atob(value.replaceAll("-", "+").replaceAll("_", "/")); return Uint8Array.from(raw, (c) => c.charCodeAt(0)); }
function random(size = 24) { return b64(crypto.getRandomValues(new Uint8Array(size))); }
async function digest(value) { return new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(typeof value === "string" ? value : canonical(value)))); }
async function signPayload(payload, privateKey) { return b64(await crypto.subtle.sign("Ed25519", privateKey, encoder.encode(canonical(payload)))); }
async function verifyPayload(payload, signature, publicJwk) { const key = await crypto.subtle.importKey("jwk", publicJwk, "Ed25519", false, ["verify"]); return crypto.subtle.verify("Ed25519", key, unb64(signature), encoder.encode(canonical(payload))); }

async function request(path, options = {}) {
  const response = await fetch(path, { ...options, headers: { "content-type": "application/json", ...options.headers } });
  const value = await response.json();
  if (!response.ok) throw new Error(value.error || `request failed (${response.status})`);
  return value;
}

function log(message, kind = "") {
  const box = document.querySelector("#event-log");
  const item = document.createElement("p");
  item.textContent = `${new Date().toLocaleTimeString()} · ${message}`;
  if (kind === "bad") item.style.color = "var(--red)";
  box.append(item);
  item.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function steps(position) {
  document.querySelectorAll(".steps span").forEach((node, index) => node.classList.toggle("active", index === position));
}

function enrolView(personName) {
  const person = people[personName];
  document.querySelector(`#${personName}-panel`).innerHTML = `<div class="detail"><label>Credential state</label><strong>Company identity not enrolled</strong><p>This demo generates an Ed25519 signing key inside this browser. Production enrolment will require a company-approved YubiKey.</p></div><div class="action"><button data-enrol="${personName}">Enrol demonstration credential</button></div>`;
}

async function enrol(personName) {
  const person = people[personName];
  person.keys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const signingPublicKey = await crypto.subtle.exportKey("jwk", person.keys.publicKey);
  try { await request("/api/identities", { method: "POST", body: JSON.stringify({ identityId: person.identityId, displayName: person.displayName, organisationId: person.organisationId, signingPublicKey }) }); }
  catch (error) { if (!error.message.includes("already exists")) throw error; }
  const badge = document.querySelector(`#${personName}-badge`);
  badge.textContent = "Credential active"; badge.classList.add("good");
  document.querySelector(`#${personName}-panel`).innerHTML = `<div class="detail"><label>Registered identity</label><strong>${person.displayName}</strong><p>${person.identityId}<br>Example Company credential · status checked now</p></div>`;
  log(`${person.displayName} enrolled a browser-held demonstration credential.`);
  if (people.alice.keys && people.bob.keys) showInvitationAction();
}

function showInvitationAction() {
  steps(1);
  document.querySelector("#bob-panel").insertAdjacentHTML("beforeend", `<div class="action" id="start-action"><button id="start-session">Start secure text session with Alice</button></div>`);
  document.querySelector("#alice-panel").insertAdjacentHTML("beforeend", `<div class="detail" style="margin-top:18px"><label>Incoming requests</label><strong>Waiting for Bob</strong><p>No sensitive discussion should continue on the original call.</p></div>`);
}

async function deriveKey(privateKey, publicJwk, transcriptHash) {
  const publicKey = await crypto.subtle.importKey("jwk", publicJwk, { name: "X25519" }, false, []);
  const bits = await crypto.subtle.deriveBits({ name: "X25519", public: publicKey }, privateKey, 256);
  const material = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: transcriptHash, info: encoder.encode("securecommunicationapp/browser/v1") }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function startSession() {
  const ephemeral = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const now = new Date();
  const payload = { protocolVersion: 1, sessionId: random(), challenge: random(32), requesterIdentityId: people.bob.identityId, expectedRecipientIdentityId: people.alice.identityId, requesterEphemeralPublicKey: await crypto.subtle.exportKey("jwk", ephemeral.publicKey), communicationMode: "text", issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + 90_000).toISOString() };
  const invitation = { payload, signature: await signPayload(payload, people.bob.keys.privateKey) };
  people.bob.pending = { invitation, ephemeralPrivateKey: ephemeral.privateKey };
  await request("/api/invitations", { method: "POST", body: JSON.stringify(invitation) });
  document.querySelector("#start-action").remove();
  document.querySelector("#alice-panel").innerHTML += `<div class="detail" style="margin-top:18px"><label>Authentication request</label><strong>Bob Jones requests encrypted text</strong><p>Expected company identity: Bob Jones<br>Expires in 90 seconds</p></div><div class="action"><button id="accept-session">Review and approve</button><button class="secondary" id="reject-session">Reject</button></div>`;
  log("Bob signed a one-use invitation addressed specifically to Alice.");
}

async function acceptSession() {
  const invitations = await request(`/api/invitations?recipient=${encodeURIComponent(people.alice.identityId)}`);
  if (!invitations.length) throw new Error("No pending invitation");
  const invitation = invitations[0];
  const identities = await request("/api/identities");
  const bobCredential = identities.find((item) => item.identityId === invitation.payload.requesterIdentityId);
  if (!bobCredential || bobCredential.revokedAt) throw new Error("Bob's credential is unavailable or revoked");
  if (invitation.payload.expectedRecipientIdentityId !== people.alice.identityId || Date.parse(invitation.payload.expiresAt) <= Date.now()) throw new Error("Invitation identity or expiry check failed");
  if (!await verifyPayload(invitation.payload, invitation.signature, bobCredential.signingPublicKey)) throw new Error("Bob's invitation signature is invalid");
  const ephemeral = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const payload = { protocolVersion: 1, sessionId: invitation.payload.sessionId, requestHash: b64(await digest(invitation)), requesterIdentityId: people.bob.identityId, recipientIdentityId: people.alice.identityId, requesterEphemeralPublicKey: invitation.payload.requesterEphemeralPublicKey, recipientEphemeralPublicKey: await crypto.subtle.exportKey("jwk", ephemeral.publicKey), communicationMode: "text", acceptedAt: new Date().toISOString() };
  const acceptance = { payload, signature: await signPayload(payload, people.alice.keys.privateKey) };
  await request(`/api/sessions/${payload.sessionId}/acceptance`, { method: "POST", body: JSON.stringify(acceptance) });
  const transcriptHash = await digest({ invitation, response: acceptance });
  people.alice.session = { sessionId: payload.sessionId, key: await deriveKey(ephemeral.privateKey, invitation.payload.requesterEphemeralPublicKey, transcriptHash), phrase: phrase(transcriptHash) };
  await completeForBob(invitation, acceptance, transcriptHash);
  log("Alice verified Bob, signed the complete transcript, and contributed a fresh encryption key.");
  showConfirmation();
}

async function completeForBob(invitation, acceptance, transcriptHash) {
  const identities = await request("/api/identities");
  const aliceCredential = identities.find((item) => item.identityId === people.alice.identityId);
  if (!aliceCredential || aliceCredential.revokedAt || !await verifyPayload(acceptance.payload, acceptance.signature, aliceCredential.signingPublicKey)) throw new Error("Alice's credential or signature is invalid");
  if (acceptance.payload.requestHash !== b64(await digest(invitation))) throw new Error("Acceptance does not bind Bob's invitation");
  people.bob.session = { sessionId: invitation.payload.sessionId, key: await deriveKey(people.bob.pending.ephemeralPrivateKey, acceptance.payload.recipientEphemeralPublicKey, transcriptHash), phrase: phrase(transcriptHash) };
}

function phrase(hash) { return `${words[hash[0] % words.length]} ${words[hash[1] % words.length]} ${String(((hash[2] << 8) | hash[3]) % 100).padStart(2, "0")}`; }

function showConfirmation() {
  steps(2);
  for (const name of ["bob", "alice"]) {
    document.querySelector(`#${name}-panel`).innerHTML = `<div class="detail"><label>Mutual authentication</label><strong>${name === "bob" ? "Alice" : "Bob"}'s registered credential approved</strong><p>Compare this phrase over the existing call. It must match on both screens.</p></div><div class="phrase">${people[name].session.phrase}</div><div class="action"><button data-confirm="${name}">Phrase matches</button></div>`;
  }
  log("Both devices derived the same transcript-bound safety phrase and encryption key.");
}

function confirm(name) {
  people[name].confirmed = true;
  document.querySelector(`[data-confirm="${name}"]`).disabled = true;
  document.querySelector(`[data-confirm="${name}"]`).textContent = "Confirmed";
  if (people.alice.confirmed && people.bob.confirmed) showChat();
}

function chatMarkup(name) { return `<div class="detail"><label>Session status</label><strong style="color:var(--green)">Mutually authenticated · encrypted</strong><p>${people[name].session.phrase}<br>Continue sensitive communication here.</p></div><div class="chat" id="${name}-chat"></div><form class="composer" data-chat="${name}"><input aria-label="Encrypted message" maxlength="1000" placeholder="Write an encrypted message…" required><button>Send</button></form>`; }
function showChat() { steps(3); document.querySelector("#bob-panel").innerHTML = chatMarkup("bob"); document.querySelector("#alice-panel").innerHTML = chatMarkup("alice"); log("Mutual phrase confirmation complete. Secure text session is ready."); }

async function sendMessage(name, text) {
  const person = people[name];
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = encoder.encode(canonical({ sessionId: person.session.sessionId, senderIdentityId: person.identityId, sequence: person.sequence }));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, person.session.key, encoder.encode(text)));
  const ciphertext = sealed.slice(0, -16), tag = sealed.slice(-16);
  await request(`/api/sessions/${person.session.sessionId}/messages`, { method: "POST", body: JSON.stringify({ sessionId: person.session.sessionId, senderIdentityId: person.identityId, sequence: person.sequence++, nonce: b64(nonce), ciphertext: b64(ciphertext), tag: b64(tag) }) });
  bubble(name, text, true);
  await receive(name === "bob" ? "alice" : "bob");
}

async function receive(name) {
  const person = people[name];
  const envelopes = await request(`/api/sessions/${person.session.sessionId}/messages?sender=${encodeURIComponent(person.identityId)}&after=${person.seen}`);
  for (const item of envelopes) {
    const aad = encoder.encode(canonical({ sessionId: item.sessionId, senderIdentityId: item.senderIdentityId, sequence: item.sequence }));
    const sealed = new Uint8Array([...unb64(item.ciphertext), ...unb64(item.tag)]);
    const clear = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(item.nonce), additionalData: aad, tagLength: 128 }, person.session.key, sealed);
    bubble(name, decoder.decode(clear), false); person.seen = Math.max(person.seen, item.sequence);
  }
  log(`Relay stored and delivered an encrypted envelope; only the participant devices decrypted it.`);
}

function bubble(name, text, mine) { const node = document.createElement("div"); node.className = `bubble ${mine ? "mine" : ""}`; node.textContent = text; const small = document.createElement("small"); small.textContent = mine ? "sent encrypted" : "decrypted locally"; node.append(small); document.querySelector(`#${name}-chat`).append(node); }

document.addEventListener("click", async (event) => {
  try {
    if (event.target.dataset.enrol) await enrol(event.target.dataset.enrol);
    if (event.target.id === "start-session") await startSession();
    if (event.target.id === "accept-session") await acceptSession();
    if (event.target.id === "reject-session") { event.target.closest(".action").remove(); log("Alice rejected the authentication request.", "bad"); }
    if (event.target.dataset.confirm) confirm(event.target.dataset.confirm);
  } catch (error) { log(error.message, "bad"); }
});
document.addEventListener("submit", async (event) => { if (!event.target.dataset.chat) return; event.preventDefault(); const input = event.target.querySelector("input"); const value = input.value; input.value = ""; try { await sendMessage(event.target.dataset.chat, value); } catch (error) { log(error.message, "bad"); } });

async function boot() {
  try {
    await request("/api/demo/reset", { method: "POST", body: "{}" });
    enrolView("bob"); enrolView("alice");
  } catch (error) {
    log(`Unable to initialise demonstration: ${error.message}`, "bad");
  }
}

boot();
