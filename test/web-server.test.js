import assert from "node:assert/strict";
import test from "node:test";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createAppServer } from "../apps/web/server.js";

function canonical(v){if(Array.isArray(v))return`[${v.map(canonical).join(",")}]`;if(v&&typeof v==="object")return`{${Object.keys(v).sort().map(k=>`${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;return JSON.stringify(v)}
function signed(payload,key){return{payload,signature:sign(null,Buffer.from(canonical(payload)),key).toString("base64url")}}
function digest(value){return createHash("sha256").update(canonical(value)).digest("base64url")}

async function withServer(run){const server=createAppServer({aliceEnrollmentToken:"alice-code",bobEnrollmentToken:"bob-code",adminToken:"admin-code"});await new Promise(r=>server.listen(0,"127.0.0.1",r));try{await run(`http://127.0.0.1:${server.address().port}`)}finally{await new Promise(r=>server.close(r))}}
async function call(base,path,{token,...options}={}){const response=await fetch(base+path,{...options,headers:{"content-type":"application/json",...(token?{authorization:`Bearer ${token}`}:{})}});return{status:response.status,body:await response.json()}}
async function enrol(base,identityId,enrollmentToken){const keys=generateKeyPairSync("ed25519"),signingPublicKey=keys.publicKey.export({format:"jwk"});const response=await call(base,"/api/enrol",{method:"POST",body:JSON.stringify({identityId,enrollmentToken,signingPublicKey})});assert.equal(response.status,201);return{...keys,token:response.body.deviceToken,identityId}}
function invitationFor(bob){const now=new Date(),payload={protocolVersion:2,sessionId:`session-${crypto.randomUUID()}`,challenge:"challenge",requesterIdentityId:"bob@example.com",expectedRecipientIdentityId:"alice@example.com",requesterEphemeralPublicKey:{kty:"OKP",crv:"X25519",x:"request-key"},communicationMode:"text",issuedAt:now.toISOString(),expiresAt:new Date(now.getTime()+90_000).toISOString()};return signed(payload,bob.privateKey)}
function acceptanceFor(invitation,alice){const payload={protocolVersion:2,sessionId:invitation.payload.sessionId,requestHash:digest(invitation),requesterIdentityId:"bob@example.com",recipientIdentityId:"alice@example.com",requesterEphemeralPublicKey:invitation.payload.requesterEphemeralPublicKey,recipientEphemeralPublicKey:{kty:"OKP",crv:"X25519",x:"recipient-key"},communicationMode:"text",acceptedAt:new Date().toISOString(),recipientKeyConfirmation:"proof"};return signed(payload,alice.privateKey)}

test("requires identity-bound one-time enrolment authorization",()=>withServer(async base=>{
  const keys=generateKeyPairSync("ed25519"),body=JSON.stringify({identityId:"alice@example.com",enrollmentToken:"wrong",signingPublicKey:keys.publicKey.export({format:"jwk"})});
  assert.equal((await call(base,"/api/enrol",{method:"POST",body})).status,403);
  await enrol(base,"alice@example.com","alice-code");
  assert.equal((await call(base,"/api/enrol",{method:"POST",body:JSON.stringify({identityId:"alice@example.com",enrollmentToken:"alice-code",signingPublicKey:keys.publicKey.export({format:"jwk"})})})).status,403);
}));

test("rejects unauthenticated, forged, misaddressed, and cross-role operations",()=>withServer(async base=>{
  const alice=await enrol(base,"alice@example.com","alice-code"),bob=await enrol(base,"bob@example.com","bob-code"),invitation=invitationFor(bob);
  assert.equal((await call(base,"/api/directory")).status,401);
  const forged=structuredClone(invitation);forged.payload.challenge="modified";
  assert.equal((await call(base,"/api/invitations",{token:bob.token,method:"POST",body:JSON.stringify(forged)})).status,403);
  assert.equal((await call(base,"/api/invitations",{token:alice.token,method:"POST",body:JSON.stringify(invitation)})).status,403);
  assert.equal((await call(base,"/api/invitations",{token:bob.token,method:"POST",body:JSON.stringify(invitation)})).status,201);
  const acceptance=acceptanceFor(invitation,alice);
  assert.equal((await call(base,`/api/sessions/${invitation.payload.sessionId}/acceptance`,{token:bob.token,method:"POST",body:JSON.stringify(acceptance)})).status,403);
  const altered=structuredClone(acceptance);altered.payload.recipientIdentityId="bob@example.com";
  assert.equal((await call(base,`/api/sessions/${invitation.payload.sessionId}/acceptance`,{token:alice.token,method:"POST",body:JSON.stringify(altered)})).status,403);
}));

test("authorizes a signed session and enforces sender, recipient, and sequence",()=>withServer(async base=>{
  const alice=await enrol(base,"alice@example.com","alice-code"),bob=await enrol(base,"bob@example.com","bob-code"),invitation=invitationFor(bob);
  await call(base,"/api/invitations",{token:bob.token,method:"POST",body:JSON.stringify(invitation)});const acceptance=acceptanceFor(invitation,alice);
  assert.equal((await call(base,`/api/sessions/${invitation.payload.sessionId}/acceptance`,{token:alice.token,method:"POST",body:JSON.stringify(acceptance)})).status,201);
  const message={sessionId:invitation.payload.sessionId,senderIdentityId:"alice@example.com",recipientIdentityId:"bob@example.com",sequence:0,nonce:"nonce",ciphertext:"ciphertext",tag:"tag"};
  assert.equal((await call(base,`/api/sessions/${invitation.payload.sessionId}/messages`,{token:alice.token,method:"POST",body:JSON.stringify(message)})).status,201);
  assert.equal((await call(base,`/api/sessions/${invitation.payload.sessionId}/messages`,{token:bob.token,method:"POST",body:JSON.stringify(message)})).status,403);
  assert.equal((await call(base,`/api/sessions/${invitation.payload.sessionId}/messages`,{token:alice.token,method:"POST",body:JSON.stringify(message)})).status,409);
  const received=await call(base,`/api/sessions/${invitation.payload.sessionId}/messages?after=-1`,{token:bob.token});assert.equal(received.body.length,1);assert.equal(received.body[0].senderIdentityId,"alice@example.com");
}));

test("admin revocation requires separate authorization and invalidates device access",()=>withServer(async base=>{
  const alice=await enrol(base,"alice@example.com","alice-code");
  assert.equal((await call(base,"/api/admin/identities/alice@example.com/revoke",{token:alice.token,method:"POST",body:"{}"})).status,403);
  assert.equal((await call(base,"/api/admin/identities/alice@example.com/revoke",{token:"admin-code",method:"POST",body:"{}"})).status,200);
  assert.equal((await call(base,"/api/directory",{token:alice.token})).status,403);
}));

test("serves CSP-protected browser application",()=>withServer(async base=>{const response=await fetch(base);assert.equal(response.status,200);assert.match(response.headers.get("content-security-policy"),/default-src 'self'/);assert.match(await response.text(),/separate participant device/i)}));
