/**
 * Unit tests for testnet/lib.mjs helpers.
 *
 * Run with: node --test
 *
 * Cross-check notes (Rust mirror):
 *   - base64url vectors mirror b64url_encode_32() in src/test.rs line ~106
 *   - buildClientDataJson field order mirrors make_assertion() in src/test.rs line ~175
 *   - buildAuthenticatorData layout mirrors make_auth_data() in src/test.rs line ~52
 *   - signAssertion message construction mirrors P256TestKey::make_assertion()
 *     src/test.rs lines ~175-200 (SHA-256(authenticatorData || SHA-256(clientDataJSON)))
 *   - low-S normalisation mirrors sig.normalize_s() in src/test.rs line ~207
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createVerify, createSign } from 'node:crypto';

import {
  base64url,
  buildClientDataJson,
  buildAuthenticatorData,
  signAssertion,
  normalizeS,
  derToRaw,
  uncompressedPublicKey,
  generateP256KeyPair,
} from '../lib.mjs';

// ---------------------------------------------------------------------------
// P-256 group order
// ---------------------------------------------------------------------------
const P256_N = BigInt(
  '0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',
);
const P256_N_HALF = P256_N >> 1n;

function bufToBigInt(buf) {
  let result = 0n;
  for (const byte of buf) result = (result << 8n) | BigInt(byte);
  return result;
}

// Raw 64-byte r||s → DER for Node.js verify (helper used in tests only)
function rawToDer(raw) {
  const r = ensurePositive(raw.subarray(0, 32));
  const s = ensurePositive(raw.subarray(32, 64));
  const seq = Buffer.concat([
    Buffer.from([0x02]),
    Buffer.from([r.length]),
    r,
    Buffer.from([0x02]),
    Buffer.from([s.length]),
    s,
  ]);
  return Buffer.concat([
    Buffer.from([0x30]),
    Buffer.from([seq.length]),
    seq,
  ]);
}

function ensurePositive(buf) {
  if (buf[0] & 0x80) {
    return Buffer.concat([Buffer.from([0x00]), buf]);
  }
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0 && !(buf[start + 1] & 0x80)) {
    start++;
  }
  return buf.subarray(start);
}

// ---------------------------------------------------------------------------
// 1. base64url
// ---------------------------------------------------------------------------

describe('base64url', () => {
  it('empty input returns empty string', () => {
    assert.equal(base64url(Buffer.alloc(0)), '');
  });

  it('single zero byte encodes to "AA"', () => {
    assert.equal(base64url(Buffer.from([0x00])), 'AA');
  });

  it('32 zero bytes → 43 "A" chars (Rust test fixture)', () => {
    // This is the challenge used in make_client_data_json() in src/test.rs line ~72:
    // "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" (43 A's)
    const result = base64url(Buffer.alloc(32, 0x00));
    assert.equal(result, 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
    assert.equal(result.length, 43);
  });

  it('no padding characters in output', () => {
    for (let len = 1; len <= 50; len++) {
      const result = base64url(Buffer.alloc(len, len));
      assert.ok(
        !result.includes('='),
        `length ${len}: base64url must not contain padding`,
      );
    }
  });

  it('uses URL-safe alphabet (- and _ not + and /)', () => {
    // Find a byte sequence that would produce + or / in standard base64
    // 0xFB → standard: '+' (pos 62); 0xFF → standard: '/' (pos 63)
    const result = base64url(Buffer.from([0xfb, 0xff]));
    assert.ok(!result.includes('+'), 'must not contain +');
    assert.ok(!result.includes('/'), 'must not contain /');
    assert.ok(result.includes('-') || result.includes('_'), 'must use - or _');
  });

  it('round-trip: encodes then decodes to original bytes', () => {
    const original = Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x01, 0x23]);
    const encoded = base64url(original);
    const decoded = Buffer.from(encoded, 'base64url');
    assert.deepEqual(decoded, original);
  });

  it('known vector: [0x01] → "AQ"', () => {
    assert.equal(base64url(Buffer.from([0x01])), 'AQ');
  });

  it('known vector: [0x00, 0x00, 0x01] → "AAAB"', () => {
    assert.equal(base64url(Buffer.from([0x00, 0x00, 0x01])), 'AAAB');
  });

  it('round-trip 200 random 32-byte values', () => {
    for (let i = 0; i < 200; i++) {
      const bytes = Buffer.alloc(32);
      for (let j = 0; j < 32; j++) bytes[j] = (i * 7 + j * 13) & 0xff;
      const encoded = base64url(bytes);
      const decoded = Buffer.from(encoded, 'base64url');
      assert.deepEqual(decoded, bytes, `round-trip failed at i=${i}`);
    }
  });
});

// ---------------------------------------------------------------------------
// 2. buildClientDataJson
// ---------------------------------------------------------------------------

describe('buildClientDataJson', () => {
  it('produces exact field order: type, challenge, origin, crossOrigin', () => {
    // Mirrors make_assertion() in src/test.rs line ~175:
    //   {\"type\":\"webauthn.get\",\"challenge\":\"...\",\"origin\":\"...\",\"crossOrigin\":false}
    const result = buildClientDataJson({
      challenge: 'TEST',
      origin: 'https://example.com',
    });
    const str = result.toString('utf8');
    assert.equal(
      str,
      '{"type":"webauthn.get","challenge":"TEST","origin":"https://example.com","crossOrigin":false}',
    );
  });

  it('returns a Buffer', () => {
    const result = buildClientDataJson({ challenge: 'x', origin: 'https://a.com' });
    assert.ok(Buffer.isBuffer(result));
  });

  it('default type is webauthn.get', () => {
    const result = buildClientDataJson({ challenge: 'c', origin: 'https://o.com' });
    const json = JSON.parse(result.toString('utf8'));
    assert.equal(json.type, 'webauthn.get');
  });

  it('custom type overrides default', () => {
    const result = buildClientDataJson({
      challenge: 'c',
      origin: 'https://o.com',
      type: 'webauthn.create',
    });
    const str = result.toString('utf8');
    assert.ok(str.startsWith('{"type":"webauthn.create"'));
  });

  it('crossOrigin is always false', () => {
    const result = buildClientDataJson({ challenge: 'c', origin: 'https://o.com' });
    const json = JSON.parse(result.toString('utf8'));
    assert.equal(json.crossOrigin, false);
  });

  it('Rust mirror: 32-zero-byte challenge produces the fixture used in src/test.rs', () => {
    // src/test.rs make_client_data_json() uses
    // "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" for all-zero challenge
    const challenge = base64url(Buffer.alloc(32, 0));
    const result = buildClientDataJson({
      challenge,
      origin: 'https://app.example.com',
    });
    const str = result.toString('utf8');
    assert.ok(
      str.includes('"challenge":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"'),
      'challenge encoding must match Rust fixture',
    );
    assert.ok(str.includes('"origin":"https://app.example.com"'));
  });
});

// ---------------------------------------------------------------------------
// 3. buildAuthenticatorData
// ---------------------------------------------------------------------------

describe('buildAuthenticatorData', () => {
  const fakeRpIdHash = Buffer.alloc(32, 0xab);

  it('returns exactly 37 bytes', () => {
    const result = buildAuthenticatorData({ rpIdHash: fakeRpIdHash, counter: 0 });
    assert.equal(result.length, 37);
  });

  it('first 32 bytes are the rpIdHash', () => {
    const result = buildAuthenticatorData({ rpIdHash: fakeRpIdHash, counter: 1 });
    assert.deepEqual(result.subarray(0, 32), fakeRpIdHash);
  });

  it('byte 32 is flags 0x05 by default (UP + UV)', () => {
    // Mirrors make_auth_data() in src/test.rs line ~56: buf[32] = 0x05
    const result = buildAuthenticatorData({ rpIdHash: fakeRpIdHash, counter: 0 });
    assert.equal(result[32], 0x05);
  });

  it('custom flags are stored at byte 32', () => {
    const result = buildAuthenticatorData({
      rpIdHash: fakeRpIdHash,
      flags: 0x01,
      counter: 0,
    });
    assert.equal(result[32], 0x01);
  });

  it('counter=0 → bytes 33-36 are all zero', () => {
    const result = buildAuthenticatorData({ rpIdHash: fakeRpIdHash, counter: 0 });
    assert.equal(result[33], 0);
    assert.equal(result[34], 0);
    assert.equal(result[35], 0);
    assert.equal(result[36], 0);
  });

  it('counter=1 → bytes 33-36 are 0x00 0x00 0x00 0x01 (big-endian)', () => {
    // Mirrors src/test.rs make_auth_data() big-endian encoding lines ~57-60
    const result = buildAuthenticatorData({ rpIdHash: fakeRpIdHash, counter: 1 });
    assert.equal(result[33], 0);
    assert.equal(result[34], 0);
    assert.equal(result[35], 0);
    assert.equal(result[36], 1);
  });

  it('counter=0x01020304 → bytes 33-36 are 0x01 0x02 0x03 0x04', () => {
    const result = buildAuthenticatorData({
      rpIdHash: fakeRpIdHash,
      counter: 0x01020304,
    });
    assert.equal(result[33], 0x01);
    assert.equal(result[34], 0x02);
    assert.equal(result[35], 0x03);
    assert.equal(result[36], 0x04);
  });

  it('counter=0xffffffff (u32 max) encodes correctly', () => {
    const result = buildAuthenticatorData({
      rpIdHash: fakeRpIdHash,
      counter: 0xffffffff,
    });
    assert.equal(result[33], 0xff);
    assert.equal(result[34], 0xff);
    assert.equal(result[35], 0xff);
    assert.equal(result[36], 0xff);
  });

  it('throws if rpIdHash is not 32 bytes', () => {
    assert.throws(
      () => buildAuthenticatorData({ rpIdHash: Buffer.alloc(16), counter: 0 }),
      /rpIdHash must be 32 bytes/,
    );
  });
});

// ---------------------------------------------------------------------------
// 4. signAssertion + low-S normalisation
// ---------------------------------------------------------------------------

describe('signAssertion', () => {
  it('returns a 64-byte Buffer', () => {
    const { privateKey } = generateP256KeyPair();
    const authData = buildAuthenticatorData({
      rpIdHash: Buffer.alloc(32),
      counter: 1,
    });
    const cdj = buildClientDataJson({
      challenge: base64url(Buffer.alloc(32, 1)),
      origin: 'https://example.com',
    });
    const sig = signAssertion({ privateKey, authenticatorData: authData, clientDataJson: cdj });
    assert.equal(sig.length, 64);
    assert.ok(Buffer.isBuffer(sig));
  });

  it('signature verifies with Node crypto.verify', () => {
    const { privateKey, publicKey } = generateP256KeyPair();
    const authData = buildAuthenticatorData({
      rpIdHash: Buffer.alloc(32, 0x11),
      counter: 1,
    });
    const cdj = buildClientDataJson({
      challenge: base64url(Buffer.alloc(32, 0x22)),
      origin: 'https://example.com',
    });
    const sig = signAssertion({ privateKey, authenticatorData: authData, clientDataJson: cdj });

    // Reconstruct the signed message for verification
    const clientDataHash = createHash('sha256').update(cdj).digest();
    const signedMsg = Buffer.concat([authData, clientDataHash]);

    const verifier = createVerify('SHA256');
    verifier.update(signedMsg);
    // Convert raw 64-byte back to DER for Node verify
    const derBack = rawToDer(sig);
    const ok = verifier.verify(
      { key: publicKey, dsaEncoding: 'der' },
      derBack,
    );
    assert.ok(ok, 'signature must verify');
  });

  it('s <= n/2 for 200 random keys and messages (low-S normalisation)', () => {
    for (let i = 0; i < 200; i++) {
      const { privateKey } = generateP256KeyPair();
      const authData = buildAuthenticatorData({
        rpIdHash: Buffer.alloc(32, i & 0xff),
        counter: i,
      });
      const payload = Buffer.alloc(32, (i * 7) & 0xff);
      const cdj = buildClientDataJson({
        challenge: base64url(payload),
        origin: 'https://example.com',
      });
      const sig = signAssertion({ privateKey, authenticatorData: authData, clientDataJson: cdj });
      const s = bufToBigInt(sig.subarray(32, 64));
      assert.ok(
        s <= P256_N_HALF,
        `i=${i}: s must be <= n/2 (low-S), got ${s.toString(16)}`,
      );
    }
  });

  it('different messages produce different signatures', () => {
    const { privateKey } = generateP256KeyPair();
    const authData1 = buildAuthenticatorData({ rpIdHash: Buffer.alloc(32), counter: 1 });
    const authData2 = buildAuthenticatorData({ rpIdHash: Buffer.alloc(32), counter: 2 });
    const cdj = buildClientDataJson({ challenge: 'abc', origin: 'https://x.com' });
    const sig1 = signAssertion({ privateKey, authenticatorData: authData1, clientDataJson: cdj });
    const sig2 = signAssertion({ privateKey, authenticatorData: authData2, clientDataJson: cdj });
    assert.notDeepEqual(sig1, sig2);
  });
});

// ---------------------------------------------------------------------------
// 4b. normalizeS (unit tested separately)
// ---------------------------------------------------------------------------

describe('normalizeS', () => {
  it('leaves low-S unchanged', () => {
    const r = Buffer.alloc(32, 0x01);
    const s = Buffer.alloc(32, 0x01); // s = 1, well below n/2
    const raw = Buffer.concat([r, s]);
    const result = normalizeS(raw);
    assert.deepEqual(result, raw);
  });

  it('normalises high-S to n - s', () => {
    // Use s = n - 1 (highest possible s, definitely high-S)
    const r = Buffer.alloc(32, 0x01);
    const sHigh = BigInt(
      '0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550',
    ); // n - 1
    const sBuf = Buffer.alloc(32, 0);
    let v = sHigh;
    for (let i = 31; i >= 0; i--) {
      sBuf[i] = Number(v & 0xffn);
      v >>= 8n;
    }
    const raw = Buffer.concat([r, sBuf]);
    const result = normalizeS(raw);
    // After normalisation, s should be n - (n-1) = 1
    const sNorm = bufToBigInt(result.subarray(32, 64));
    assert.equal(sNorm, 1n);
  });

  it('result always has s <= n/2 (100 real signatures)', () => {
    for (let trial = 0; trial < 100; trial++) {
      const { privateKey } = generateP256KeyPair();
      const signer = createSign('SHA256');
      signer.update(Buffer.alloc(32, trial));
      const der = signer.sign({ key: privateKey, dsaEncoding: 'der' });
      const raw = derToRaw(der); // may be high-S
      const normalised = normalizeS(raw);
      const s = bufToBigInt(normalised.subarray(32, 64));
      assert.ok(s <= P256_N_HALF, `trial ${trial}: s must be <= n/2`);
    }
  });
});

// ---------------------------------------------------------------------------
// 5. uncompressedPublicKey
// ---------------------------------------------------------------------------

describe('uncompressedPublicKey', () => {
  it('returns exactly 65 bytes', () => {
    const { publicKey } = generateP256KeyPair();
    const result = uncompressedPublicKey(publicKey);
    assert.equal(result.length, 65);
  });

  it('first byte is 0x04 (uncompressed point marker)', () => {
    const { publicKey } = generateP256KeyPair();
    const result = uncompressedPublicKey(publicKey);
    assert.equal(result[0], 0x04);
  });

  it('X and Y coordinates are non-zero (random key)', () => {
    const { publicKey } = generateP256KeyPair();
    const result = uncompressedPublicKey(publicKey);
    const x = result.subarray(1, 33);
    const y = result.subarray(33, 65);
    assert.ok(x.some((b) => b !== 0), 'X must be non-zero');
    assert.ok(y.some((b) => b !== 0), 'Y must be non-zero');
  });

  it('two different keys produce different public key bytes', () => {
    const kp1 = generateP256KeyPair();
    const kp2 = generateP256KeyPair();
    assert.notDeepEqual(kp1.publicKeyBytes, kp2.publicKeyBytes);
  });

  it('generateP256KeyPair().publicKeyBytes matches uncompressedPublicKey', () => {
    const { publicKey, publicKeyBytes } = generateP256KeyPair();
    const direct = uncompressedPublicKey(publicKey);
    assert.deepEqual(publicKeyBytes, direct);
  });
});

// ---------------------------------------------------------------------------
// 6. Cross-check: JS and Rust encodings agree
//
// Verifies the structure and properties match what P256TestKey::make_assertion()
// in src/test.rs produces. The Rust test uses origin "https://app.example.com"
// and TEST_RP_ID_HASH (SHA-256 of "app.example.com", src/test.rs ~line 220).
// ---------------------------------------------------------------------------

describe('cross-check with Rust encoding (src/test.rs P256TestKey::make_assertion)', () => {
  // TEST_RP_ID_HASH from src/test.rs — SHA-256 of "app.example.com"
  const TEST_RP_ID_HASH = Buffer.from(
    '576f2e64a01b2a2b619dce50a45a26f4088e09d492c4c24f2e0b9e62e4f3526a',
    'hex',
  );
  const ORIGIN = 'https://app.example.com';

  it('clientDataJSON field order matches Rust make_assertion() line ~175', () => {
    // Rust: b"{\"type\":\"webauthn.get\",\"challenge\":\"" + b64 + b"\",\"origin\":\"" + origin + b"\",\"crossOrigin\":false}"
    const payload = Buffer.alloc(32, 0x42);
    const challenge = base64url(payload);
    const cdj = buildClientDataJson({ challenge, origin: ORIGIN });
    const str = cdj.toString('utf8');
    assert.ok(
      str.startsWith('{"type":"webauthn.get","challenge":"'),
      'must start with type then challenge',
    );
    assert.ok(
      str.endsWith('","crossOrigin":false}'),
      'must end with crossOrigin:false',
    );
  });

  it('authenticatorData rpIdHash and flags match src/test.rs TEST_RP_ID_HASH', () => {
    const authData = buildAuthenticatorData({
      rpIdHash: TEST_RP_ID_HASH,
      counter: 1,
    });
    assert.deepEqual(authData.subarray(0, 32), TEST_RP_ID_HASH);
    assert.equal(authData[32], 0x05); // UP + UV flags matching Rust buf[32] = 0x05
  });

  it('signAssertion message construction matches Rust step 3-4', () => {
    // Rust step 3: signed_msg = authenticatorData || SHA-256(clientDataJSON)
    // Rust step 4: sig = ECDSA-P256(SHA-256(signed_msg)), normalised low-S
    const { privateKey, publicKey } = generateP256KeyPair();
    const payload = Buffer.alloc(32, 0x11);
    const challenge = base64url(payload);
    const cdj = buildClientDataJson({ challenge, origin: ORIGIN });
    const authData = buildAuthenticatorData({
      rpIdHash: TEST_RP_ID_HASH,
      counter: 1,
    });

    const cdjHash = createHash('sha256').update(cdj).digest();
    const signedMsg = Buffer.concat([authData, cdjHash]);

    const sig = signAssertion({ privateKey, authenticatorData: authData, clientDataJson: cdj });

    // Verify against SHA-256(signedMsg) — same as what the Rust test does
    const verifier = createVerify('SHA256');
    verifier.update(signedMsg);
    const ok = verifier.verify(
      { key: publicKey, dsaEncoding: 'der' },
      rawToDer(sig),
    );
    assert.ok(ok, 'JS signature must verify against Rust-equivalent signed message');

    // Confirm low-S
    const s = bufToBigInt(sig.subarray(32, 64));
    assert.ok(s <= P256_N_HALF, 's must be normalised (low-S)');
  });

  it('base64url of 32-byte payload matches Rust b64url_encode_32()', () => {
    // The Rust test fixture uses all-zero payload → 43 A chars
    const allZero = base64url(Buffer.alloc(32, 0));
    assert.equal(allZero.length, 43);
    assert.equal(allZero, 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
  });
});
