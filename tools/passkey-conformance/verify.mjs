// Verifies Keylet's output with @simplewebauthn/server. Usage: node verify.mjs cases.json
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import {
  verifyRegistrationResponse,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';

const cases = JSON.parse(readFileSync(process.argv[2], 'utf8'));
let failures = 0;

const flipByte = (b64u) => {
  const b = Buffer.from(b64u, 'base64url');
  b[b.length - 1] ^= 0x01;
  return b.toString('base64url');
};

for (const c of cases) {
  try {
    const reg = await verifyRegistrationResponse({
      response: c.registration,
      expectedChallenge: c.challengeCreate,
      expectedOrigin: c.origin,
      expectedRPID: c.rpId,
      requireUserVerification: true,
    });
    assert.equal(reg.verified, true, 'registration not verified');
    const info = reg.registrationInfo;
    assert.equal(info.fmt, 'none');
    assert.equal(info.aaguid, c.aaguid);
    assert.equal(info.credentialDeviceType, 'multiDevice');
    assert.equal(info.credentialBackedUp, true);
    assert.equal(info.userVerified, true);

    const authOpts = (response) => ({
      response,
      expectedChallenge: c.challengeGet,
      expectedOrigin: c.origin,
      expectedRPID: c.rpId,
      credential: { id: info.credential.id, publicKey: info.credential.publicKey, counter: 0 },
      requireUserVerification: true,
    });
    const auth = await verifyAuthenticationResponse(authOpts(c.authentication));
    assert.equal(auth.verified, true, 'authentication not verified');
    const ai = auth.authenticationInfo;
    assert.equal(ai.credentialDeviceType, 'multiDevice');
    assert.equal(ai.credentialBackedUp, true);
    assert.equal(ai.userVerified, true);

    const bad = structuredClone(c.authentication);
    bad.response.signature = flipByte(bad.response.signature);
    let rejected = false;
    try {
      rejected = (await verifyAuthenticationResponse(authOpts(bad))).verified === false;
    } catch {
      rejected = true;
    }
    assert.ok(rejected, 'tampered signature was accepted');
    console.log(`PASS simplewebauthn ${c.name}`);
  } catch (e) {
    failures++;
    console.log(`FAIL simplewebauthn ${c.name}: ${e.message}`);
  }
}
process.exit(failures ? 1 : 0);
