import {
  CredentialRegistry,
  acceptSession,
  completeSession,
  confirmSession,
  createIdentity,
  createSessionRequest,
  decryptMessage,
  encryptMessage,
} from "../../packages/protocol/src/index.js";

const registry = new CredentialRegistry();
const alice = createIdentity("alice@example.com", "Alice Smith");
const bob = createIdentity("bob@example.com", "Bob Jones");
registry.register(alice);
registry.register(bob);

const { invitation, requesterEphemeralPrivateKey } = createSessionRequest(bob, alice.identityId);
const accepted = acceptSession(invitation, alice, registry);
const completed = completeSession(
  invitation,
  accepted.response,
  requesterEphemeralPrivateKey,
  registry,
);
const bobSession = completed.session;
const aliceSession = confirmSession(accepted.pendingSession, completed.requesterConfirmation);

console.log("Mutually authenticated encrypted text session");
console.log(`Bob sees:   ${bobSession.safetyPhrase}`);
console.log(`Alice sees: ${aliceSession.safetyPhrase}`);
console.log("Move the sensitive conversation into this app; the original channel remains untrusted.\n");

const envelope = encryptMessage(
  aliceSession,
  "The conference system has a critical configuration issue.",
);
console.log("Relay receives:", JSON.stringify(envelope, null, 2));
console.log("Bob decrypts:", decryptMessage(bobSession, envelope));
