/**
 * Offline helpers for building and signing WebAuthn-style assertions against
 * the soroban-passkey-account contract.
 *
 * All functions in this file are pure (no network calls). They mirror exactly
 * the encoding used by the Rust test helper `P256TestKey::make_assertion` in
 * src/test.rs. Any divergence will produce a ChallengeMismatch or signature
 * verification failure on-chain.
 */

import { createHash, createSign, createVerify, generateKeyPairSync } from 'node:crypto';

// ---------------------------------------------------------------------------
// P-256 group order n (big-endian, 32 bytes)
// NIST P-256 order: 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
// ---------------------------------------------------------------------------
const P256_N = BigInt(
  '0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',
);
const P256_N_HALF = P256_N >> 1n;

// ---------------------------------------------------------------------------
// base64url(bytes) — no padding, URL-safe alphabet
//
// Mirrors b64url_encode_32() in src/test.rs (the Rust version works the same
// for any length, not just 32 bytes). The contract's
// verify_challenge_in_client_data_json expects base64url with no padding.
// ---------------------------------------------------------------------------

const B64_CHARS =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/**
 * Encode `bytes` (Buffer or Uint8Array) as base64url without padding.
 * @param {Buffer|Uint8Array} bytes
 * @returns {string}
 */
export function base64url(bytes) {
  let acc = 0;
  let bits = 0;
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc << 8) | bytes[i];
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += B64_CHARS[(acc >> bits) & 0x3f];
    }
  }
  if (bits > 0) {
    out += B64_CHARS[(acc << (6 - bits)) & 0x3f];
  }
  return out;
}

// ---------------------------------------------------------------------------
// buildClientDataJson({challenge, origin, type})
//
// Produces exactly the byte sequence the contract scans for fields in
// extract_type_from_client_data_json, verify_challenge_in_client_data_json,
// and extract_origin_from_client_data_json (src/lib.rs).
//
// Field order is fixed: type, challenge, origin, crossOrigin.
// This matches what make_assertion() in src/test.rs produces.
// ---------------------------------------------------------------------------

/**
 * Build the clientDataJSON byte string exactly as a browser would.
 * @param {{ challenge: string, origin: string, type?: string }} opts
 * @returns {Buffer}
 */
export function buildClientDataJson({ challenge, origin, type = 'webauthn.get' }) {
  const json =
    `{"type":"${type}","challenge":"${challenge}","origin":"${origin}","crossOrigin":false}`;
  return Buffer.from(json, 'utf8');
}

// ---------------------------------------------------------------------------
// buildAuthenticatorData({rpIdHash, flags, counter})
//
// Layout (37 bytes minimum, matching make_auth_data() in src/test.rs):
//   [0..32]  rpIdHash — 32-byte SHA-256 of the RP ID (not checked by contract)
//   [32]     flags    — 0x05: user-present (bit 0) + user-verified (bit 2)
//   [33..37] counter  — big-endian uint32
// ---------------------------------------------------------------------------

/**
 * Build a 37-byte authenticatorData buffer.
 * @param {{ rpIdHash: Buffer, flags?: number, counter: number }} opts
 * @returns {Buffer}
 */
export function buildAuthenticatorData({ rpIdHash, flags = 0x05, counter }) {
  if (rpIdHash.length !== 32) {
    throw new RangeError(`rpIdHash must be 32 bytes, got ${rpIdHash.length}`);
  }
  const buf = Buffer.alloc(37);
  rpIdHash.copy(buf, 0);
  buf[32] = flags & 0xff;
  buf.writeUInt32BE(counter >>> 0, 33);
  return buf;
}

// ---------------------------------------------------------------------------
// signAssertion({privateKey, authenticatorData, clientDataJson})
//
// Computes and signs the WebAuthn message:
//   signedMsg  = authenticatorData || SHA-256(clientDataJson)
//   msgHash    = SHA-256(signedMsg)
//   signature  = ECDSA-P256(msgHash)  → normalised to low-S, raw 64-byte r||s
//
// This mirrors P256TestKey::make_assertion() in src/test.rs steps 3–4.
// Soroban's secp256r1_verify (soroban-env-host ecdsa_signature_from_bytes)
// rejects high-S signatures. We normalise: if s > n/2, replace s with n - s.
// ---------------------------------------------------------------------------

/**
 * Sign a WebAuthn assertion with a P-256 private key.
 * @param {{ privateKey: KeyObject, authenticatorData: Buffer, clientDataJson: Buffer }} opts
 * @returns {Buffer} 64-byte raw r||s signature (low-S normalised)
 */
export function signAssertion({ privateKey, authenticatorData, clientDataJson }) {
  // Step 1: SHA-256(clientDataJson)
  const clientDataHash = createHash('sha256').update(clientDataJson).digest();

  // Step 2: signedMsg = authenticatorData || clientDataHash
  const signedMsg = Buffer.concat([authenticatorData, clientDataHash]);

  // Step 3: msgHash = SHA-256(signedMsg)
  const msgHash = createHash('sha256').update(signedMsg).digest();

  // Step 4: sign with ECDSA-P256 using prehashed message
  // Node's crypto.sign with 'SHA256' would re-hash; we use the 'id-ecPublicKey' +
  // null algorithm to sign the raw hash without re-hashing.
  const signer = createSign('SHA256');
  signer.update(signedMsg); // signs SHA-256(signedMsg) = msgHash
  const derSig = signer.sign({ key: privateKey, dsaEncoding: 'der' });

  // Step 5: convert DER to raw 64-byte r||s
  const rawSig = derToRaw(derSig);

  // Step 6: low-S normalisation
  return normalizeS(rawSig);
}

/**
 * Convert a DER-encoded ECDSA signature to raw 64-byte r||s.
 * DER format: 0x30 len 0x02 rLen r 0x02 sLen s
 * r and s are big-endian and may have a leading 0x00 padding byte (sign bit).
 * @param {Buffer} der
 * @returns {Buffer} 64 bytes
 */
export function derToRaw(der) {
  let offset = 0;
  if (der[offset++] !== 0x30) throw new Error('Not a DER SEQUENCE');
  // Skip length (may be short or long form)
  const seqLen = der[offset++];
  if (seqLen & 0x80) {
    // long form — skip additional length bytes
    offset += seqLen & 0x7f;
  }
  if (der[offset++] !== 0x02) throw new Error('Expected INTEGER for r');
  const rLen = der[offset++];
  const rBytes = der.subarray(offset, offset + rLen);
  offset += rLen;

  if (der[offset++] !== 0x02) throw new Error('Expected INTEGER for s');
  const sLen = der[offset++];
  const sBytes = der.subarray(offset, offset + sLen);

  // Pad or trim to exactly 32 bytes each
  return Buffer.concat([
    padTo32(rBytes),
    padTo32(sBytes),
  ]);
}

/** Remove leading zero padding then right-pad to 32 bytes if needed. */
function padTo32(bytes) {
  // Strip leading zeros that were added as sign-extension
  let start = 0;
  while (start < bytes.length - 32 && bytes[start] === 0) start++;
  const stripped = bytes.subarray(start);
  if (stripped.length === 32) return Buffer.from(stripped);
  if (stripped.length < 32) {
    const out = Buffer.alloc(32, 0);
    stripped.copy(out, 32 - stripped.length);
    return out;
  }
  // Should not happen for valid ECDSA-P256 signatures
  return Buffer.from(stripped.subarray(stripped.length - 32));
}

/**
 * Normalise s to low-S form. If s > n/2, replace with n - s.
 * Required by Soroban's secp256r1_verify host function.
 * @param {Buffer} rawSig 64-byte r||s
 * @returns {Buffer} 64-byte r||s with s <= n/2
 */
export function normalizeS(rawSig) {
  const r = rawSig.subarray(0, 32);
  const sBuf = rawSig.subarray(32, 64);
  const s = bufToBigInt(sBuf);
  if (s > P256_N_HALF) {
    const sNorm = P256_N - s;
    return Buffer.concat([Buffer.from(r), bigIntToBuf32(sNorm)]);
  }
  return rawSig;
}

function bufToBigInt(buf) {
  let result = 0n;
  for (const byte of buf) {
    result = (result << 8n) | BigInt(byte);
  }
  return result;
}

function bigIntToBuf32(n) {
  const buf = Buffer.alloc(32, 0);
  let v = n;
  for (let i = 31; i >= 0; i--) {
    buf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return buf;
}

// ---------------------------------------------------------------------------
// uncompressedPublicKey(keyObject)
//
// Extract the 65-byte uncompressed P-256 public key (0x04 || X || Y) from a
// Node.js KeyObject. This is the format the contract stores in Credential.
// ---------------------------------------------------------------------------

/**
 * Return the 65-byte uncompressed public key (0x04 || X || Y).
 * @param {KeyObject} publicKey
 * @returns {Buffer}
 */
export function uncompressedPublicKey(publicKey) {
  // Export as uncompressed point in DER SubjectPublicKeyInfo, then extract the
  // 65-byte bit-string. DER SPKI for P-256 ends with the raw point bytes.
  const der = publicKey.export({ type: 'spki', format: 'der' });
  // The last 65 bytes are always the uncompressed point for SPKI P-256.
  if (der.length < 65) throw new Error('SPKI export too short');
  const point = der.subarray(der.length - 65);
  if (point[0] !== 0x04) {
    throw new Error(`Expected uncompressed point (0x04 prefix), got 0x${point[0].toString(16)}`);
  }
  return Buffer.from(point);
}

// ---------------------------------------------------------------------------
// generateP256KeyPair()
//
// Convenience wrapper: returns { privateKey, publicKey } as Node KeyObjects
// and also the 65-byte uncompressed public key buffer.
// ---------------------------------------------------------------------------

/**
 * Generate a fresh throwaway P-256 key pair.
 * @returns {{ privateKey: KeyObject, publicKey: KeyObject, publicKeyBytes: Buffer }}
 */
export function generateP256KeyPair() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  return { privateKey, publicKey, publicKeyBytes: uncompressedPublicKey(publicKey) };
}

// ---------------------------------------------------------------------------
// buildWebAuthnAssertionScVal(opts)
//
// Build the XDR ScVal representation of WebAuthnAssertion for use in the
// Soroban auth entry credentials field.
//
// The contract defines WebAuthnAssertion as a #[contracttype] struct with
// fields (src/types.rs):
//   credential_id:      Bytes
//   authenticator_data: Bytes
//   client_data_json:   Bytes
//   signature:          BytesN<64>
//
// Soroban encodes #[contracttype] structs as ScMap with ScSymbol keys,
// sorted lexicographically. Sorted order:
//   authenticator_data, client_data_json, credential_id, signature
// ---------------------------------------------------------------------------

/**
 * Build an ScVal (scvMap) for WebAuthnAssertion.
 * @param {{ xdr: object, credentialId: Buffer, authenticatorData: Buffer,
 *           clientDataJson: Buffer, signature: Buffer }} opts
 * @returns {xdr.ScVal}
 */
export function buildWebAuthnAssertionScVal({
  xdr,
  credentialId,
  authenticatorData,
  clientDataJson,
  signature,
}) {
  if (signature.length !== 64) {
    throw new RangeError(`signature must be 64 bytes, got ${signature.length}`);
  }
  // Fields in lexicographic order (Soroban ScMap requirement)
  const entries = [
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('authenticator_data'),
      val: xdr.ScVal.scvBytes(authenticatorData),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('client_data_json'),
      val: xdr.ScVal.scvBytes(clientDataJson),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('credential_id'),
      val: xdr.ScVal.scvBytes(credentialId),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('signature'),
      val: xdr.ScVal.scvBytes(signature),
    }),
  ];
  return xdr.ScVal.scvMap(entries);
}

// ---------------------------------------------------------------------------
// Simulation auth helpers
//
// In @stellar/stellar-sdk 13.3.0 a parsed successful simulation result
// (returned by server.simulateTransaction) keeps authorization entries at
// sim.result.auth  (type SimulateHostFunctionResult.auth, api.d.ts:226),
// NOT at a top-level sim.auth property.  assembleTransaction also reads from
// success.result.auth  (transaction.js:49).  Using sim.auth directly gives
// undefined and causes "simulation returned no auth entries".
// ---------------------------------------------------------------------------

/**
 * Return the array of Soroban authorization entries from a parsed successful
 * simulation result.
 *
 * Always reads from `sim.result.auth` — never from a top-level `sim.auth`.
 * Returns an empty array when `sim.result` is absent or when `auth` is absent
 * inside it, so callers can distinguish "no entries" from an error.
 *
 * @param {object} sim  parsed SimulateTransactionSuccessResponse
 * @returns {xdr.SorobanAuthorizationEntry[]}
 */
export function getSimAuth(sim) {
  return sim?.result?.auth ?? [];
}

/**
 * Return a copy of `sim` where `result.auth` has been replaced by `entries`.
 *
 * Every other field of `sim` and of `sim.result` (including `retval`) is
 * preserved unchanged.  The original object is not mutated.
 *
 * assembleTransaction reads `success.result.auth` (transaction.js:49), so
 * this is the only correct way to inject signed auth entries into a
 * simulation object before passing it to assembleTransaction.
 *
 * @param {object} sim      parsed SimulateTransactionSuccessResponse
 * @param {xdr.SorobanAuthorizationEntry[]} entries  signed entries to inject
 * @returns {object}  shallow-copied sim with result.auth replaced
 */
export function withSimAuth(sim, entries) {
  return {
    ...sim,
    result: {
      ...sim.result,
      auth: entries,
    },
  };
}
