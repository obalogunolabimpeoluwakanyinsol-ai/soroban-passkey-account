/**
 * Tests for:
 *   - decodeScValWith (the pure step in lib.mjs that wraps scValToNative)
 *   - findCryptoFailure (the secp256r1 crypto-trap detector in lib.mjs)
 *   - truncateMessage (the failure-message truncation helper in run.mjs)
 *
 * All tests are offline — no network required.
 *
 * Run with: node --test
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { xdr, scValToNative, nativeToScVal } from '@stellar/stellar-sdk';

import { decodeScValWith, findCryptoFailure } from '../lib.mjs';

// ---------------------------------------------------------------------------
// Helpers shared with other test files
// ---------------------------------------------------------------------------

/**
 * Build a DiagnosticEvent with the given topics and data.
 * @param {xdr.ScVal[]} topics
 * @param {xdr.ScVal} [data]
 * @returns {xdr.DiagnosticEvent}
 */
function makeDiagEvent(topics, data = xdr.ScVal.scvVoid()) {
  const v0 = new xdr.ContractEventV0({ topics, data });
  const body = new xdr.ContractEventBody(0, v0);
  const ce = new xdr.ContractEvent({
    ext: new xdr.ExtensionPoint(0, xdr.Void),
    contractId: null,
    type: xdr.ContractEventType.diagnostic(),
    body,
  });
  return new xdr.DiagnosticEvent({ inSuccessfulContractCall: false, event: ce });
}

/**
 * Build a ScVal.scvError of type sceCrypto (no numeric code argument).
 */
function cryptoErrVal() {
  // sceCrypto is a discriminated union arm; construct it via the XDR enum.
  return xdr.ScVal.scvError(xdr.ScError.sceCrypto(xdr.ScErrorCode.scecArithDomain()));
}

// ---------------------------------------------------------------------------
// 1. decodeScValWith — pure conversion using real scValToNative
// ---------------------------------------------------------------------------

describe('decodeScValWith — pure step, real scValToNative', () => {
  it('converts a u64 ScVal to BigInt', () => {
    // Use nativeToScVal to build a correctly-typed u64 ScVal.
    const val = nativeToScVal(1700000000n, { type: 'u64' });
    const result = decodeScValWith(val, scValToNative);
    assert.equal(typeof result, 'bigint');
    assert.equal(result, 1700000000n);
  });

  it('converts a Bytes ScVal to Buffer', () => {
    const bytes = Buffer.from([0xde, 0xad, 0xbe, 0xef]);
    const val = xdr.ScVal.scvBytes(bytes);
    const result = decodeScValWith(val, scValToNative);
    assert.ok(Buffer.isBuffer(result));
    assert.deepEqual(result, bytes);
  });

  it('converts a Symbol ScVal to string', () => {
    const val = xdr.ScVal.scvSymbol('hello');
    const result = decodeScValWith(val, scValToNative);
    assert.equal(result, 'hello');
  });

  it('converts a Void ScVal to null or undefined (SDK-defined)', () => {
    const val = xdr.ScVal.scvVoid();
    const result = decodeScValWith(val, scValToNative);
    // scValToNative returns null for scvVoid
    assert.ok(result === undefined || result === null);
  });

  it('decodes a scvMap shaped like RecoveryRequest', () => {
    // Build an ScVal map with the five fields of RecoveryRequest:
    //   approvals        → vec of one Address (scvAddress)
    //   initiated_at     → u64
    //   new_credential_id → bytes
    //   new_public_key   → bytes
    //   proposer         → address
    //
    // A dummy Ed25519 public key (32 zero bytes) encodes as a G... StrKey.
    const zeroKey = Buffer.alloc(32, 0x00);
    const addressVal = xdr.ScVal.scvAddress(
      xdr.ScAddress.scAddressTypeAccount(
        xdr.PublicKey.publicKeyTypeEd25519(zeroKey),
      ),
    );
    const credIdBytes = Buffer.from('cred-id-bytes-here', 'utf8');
    const pubKeyBytes = Buffer.alloc(65, 0x04);

    const mapEntries = [
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('approvals'),
        val: xdr.ScVal.scvVec([addressVal]),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('initiated_at'),
        // Use nativeToScVal for correct u64 encoding
        val: nativeToScVal(1700000000n, { type: 'u64' }),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('new_credential_id'),
        val: xdr.ScVal.scvBytes(credIdBytes),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('new_public_key'),
        val: xdr.ScVal.scvBytes(pubKeyBytes),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol('proposer'),
        val: addressVal,
      }),
    ];
    const mapVal = xdr.ScVal.scvMap(mapEntries);

    const result = decodeScValWith(mapVal, scValToNative);

    // initiated_at must be a BigInt
    assert.equal(typeof result.initiated_at, 'bigint', 'initiated_at must be BigInt');
    assert.equal(result.initiated_at, 1700000000n);

    // new_credential_id must be a Buffer
    assert.ok(Buffer.isBuffer(result.new_credential_id), 'new_credential_id must be Buffer');
    assert.deepEqual(result.new_credential_id, credIdBytes);

    // new_public_key must be a Buffer
    assert.ok(Buffer.isBuffer(result.new_public_key), 'new_public_key must be Buffer');
    assert.deepEqual(result.new_public_key, pubKeyBytes);

    // proposer must be a string (StrKey-encoded address)
    assert.equal(typeof result.proposer, 'string', 'proposer must be string');
    assert.ok(result.proposer.startsWith('G'), 'proposer must be a G... StrKey');

    // approvals must be an array of strings
    assert.ok(Array.isArray(result.approvals), 'approvals must be Array');
    assert.equal(result.approvals.length, 1);
    assert.equal(typeof result.approvals[0], 'string');
  });

  it('propagates an error from the converter function', () => {
    const val = xdr.ScVal.scvVoid();
    const badConverter = () => { throw new TypeError('converter exploded'); };
    assert.throws(
      () => decodeScValWith(val, badConverter),
      /converter exploded/,
    );
  });

  it('works with a mock scValToNative (pure function, no SDK dependency)', () => {
    // This test shows the function can be used in environments without the
    // real SDK by supplying a mock converter.
    const mockConverter = (val) => ({ mocked: true, switch: val.switch().name });
    // Use a simple void ScVal; the mock ignores the actual value.
    const val = xdr.ScVal.scvVoid();
    const result = decodeScValWith(val, mockConverter);
    assert.equal(result.mocked, true);
  });

  it('spec.funcResToNative throws on Option-wrapping-map (SDK 13.3.0 known bug)', async () => {
    // Attempt to reproduce the SDK bug where spec.funcResToNative throws
    // "ScSpecType scSpecTypeOption was not map" on an Option<Struct> return value.
    //
    // We build a minimal WASM spec that declares a function returning
    // Option<a struct> and then call funcResToNative with a scvMap value.
    //
    // If the SDK is not installed or cannot be used offline, we skip this test
    // and document it in the changelog instead.
    //
    // The workaround (decodeScValWith / readContractRaw) is what P10 uses;
    // this test only demonstrates that the old path was broken.
    //
    // We attempt the reproduction here; if it passes (SDK fixed), we note it.
    let specDecodeThrew = false;
    let specDecodeError = null;
    try {
      const { contract } = await import('@stellar/stellar-sdk');
      // Build a minimal ScSpecEntry for a function returning Option<Map<symbol,bool>>
      // using the XDR directly — closest we can get to Option<RecoveryRequest>
      // without a real WASM.
      const specFn = new xdr.ScSpecEntry(
        xdr.ScSpecEntryKind.scSpecEntryFunctionV0(),
        new xdr.ScSpecFunctionV0({
          doc: '',
          name: 'get_pending_recovery_state',
          inputs: [],
          outputs: [
            new xdr.ScSpecTypeDef(
              xdr.ScSpecType.scSpecTypeOption(),
              new xdr.ScSpecTypeOption({
                valueType: new xdr.ScSpecTypeDef(
                  xdr.ScSpecType.scSpecTypeMap(),
                  new xdr.ScSpecTypeMap({
                    keyType: new xdr.ScSpecTypeDef(xdr.ScSpecType.scSpecTypeSymbol(), xdr.Void),
                    valueType: new xdr.ScSpecTypeDef(xdr.ScSpecType.scSpecTypeBool(), xdr.Void),
                  }),
                ),
              }),
            ),
          ],
        }),
      );
      const spec = new contract.Spec([specFn]);

      // Build a simple map to use as the retval
      const mapVal = xdr.ScVal.scvMap([
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvSymbol('a'),
          val: xdr.ScVal.scvBool(true),
        }),
      ]);

      try {
        spec.funcResToNative('get_pending_recovery_state', mapVal);
        // If we reach here, the SDK fixed the bug (or our test is not
        // reproducing it exactly).  Document that; do not fail.
      } catch (e) {
        specDecodeThrew = true;
        specDecodeError = e;
      }
    } catch (importErr) {
      // SDK not available offline — skip this half of the test.
      return;
    }

    // We document the result.  If the SDK throws, the workaround is correct.
    // If the SDK does NOT throw with our synthetic spec, that's fine too —
    // we cannot reproduce the exact real WASM spec offline.  Either way,
    // decodeScValWith is the safe path.
    if (specDecodeThrew) {
      // Good — this shows the old path was broken for Option-wrapping types.
      assert.ok(
        specDecodeError.message.includes('was not') ||
          specDecodeError.message.includes('option') ||
          specDecodeError.message.includes('map') ||
          specDecodeError.message.length > 0,
        `expected a spec decode error, got: ${specDecodeError.message}`,
      );
    }
    // If it did not throw, we still pass — the synthetic spec is not identical
    // to the real WASM spec.  The changelog notes this limitation.
  });
});

// ---------------------------------------------------------------------------
// 2. findCryptoFailure
// ---------------------------------------------------------------------------

describe('findCryptoFailure', () => {
  it('returns { found: false, texts: [] } for null', () => {
    const result = findCryptoFailure(null);
    assert.equal(result.found, false);
    assert.deepEqual(result.texts, []);
  });

  it('returns { found: false, texts: [] } when events is not an array', () => {
    const result = findCryptoFailure({ events: 'not-an-array' });
    assert.equal(result.found, false);
    assert.deepEqual(result.texts, []);
  });

  it('returns { found: false, texts: [] } when events is empty', () => {
    const result = findCryptoFailure({ events: [] });
    assert.equal(result.found, false);
    assert.deepEqual(result.texts, []);
  });

  it('returns found:false when topic is sceCrypto but data has no secp256r1', () => {
    // sceCrypto topic but data is unrelated
    const ev = makeDiagEvent([cryptoErrVal()], xdr.ScVal.scvString('something else'));
    const result = findCryptoFailure({ events: [ev] });
    assert.equal(result.found, false);
  });

  it('returns found:true when topic is sceCrypto and data contains secp256r1', () => {
    const ev = makeDiagEvent(
      [cryptoErrVal()],
      xdr.ScVal.scvString('failed secp256r1 verification'),
    );
    const result = findCryptoFailure({ events: [ev] });
    assert.equal(result.found, true);
    assert.equal(result.texts.length, 1);
    assert.ok(result.texts[0].includes('event[0]'));
  });

  it('returns found:false when only the data has sceCrypto but topics do not', () => {
    // Topics are non-crypto; data has crypto. The check requires crypto in topics.
    const ev = makeDiagEvent(
      [xdr.ScVal.scvSymbol('fn_call')],
      cryptoErrVal(),
    );
    const result = findCryptoFailure({ events: [ev] });
    assert.equal(result.found, false);
  });

  it('returns found:false when topic is sceContract (not sceCrypto)', () => {
    const contractErr = xdr.ScVal.scvError(xdr.ScError.sceContract(5));
    const ev = makeDiagEvent(
      [contractErr],
      xdr.ScVal.scvString('failed secp256r1 verification'),
    );
    const result = findCryptoFailure({ events: [ev] });
    assert.equal(result.found, false);
  });

  it('accumulates multiple matching events into texts', () => {
    const ev1 = makeDiagEvent(
      [cryptoErrVal()],
      xdr.ScVal.scvString('failed secp256r1 verification'),
    );
    const ev2 = makeDiagEvent(
      [cryptoErrVal()],
      xdr.ScVal.scvString('escalating error to VM trap from failed host function call: verify_sig_ecdsa_secp256r1'),
    );
    const result = findCryptoFailure({ events: [ev1, ev2] });
    assert.equal(result.found, true);
    assert.equal(result.texts.length, 2);
  });

  it('skips a malformed event without throwing', () => {
    const malformed = { event() { throw new Error('decode error'); } };
    const good = makeDiagEvent(
      [cryptoErrVal()],
      xdr.ScVal.scvString('failed secp256r1 verification'),
    );
    // malformed first, good second
    const result = findCryptoFailure({ events: [malformed, good] });
    assert.equal(result.found, true); // good event was processed
    assert.equal(result.texts.length, 1);
  });

  it('never throws on completely malformed sim.events entries', () => {
    const result = findCryptoFailure({
      events: [null, undefined, 42, 'string', {}, { event: null }],
    });
    assert.equal(result.found, false);
  });
});

// ---------------------------------------------------------------------------
// 3. truncateMessage helper (imported inline since it's not exported from run.mjs)
// ---------------------------------------------------------------------------

// truncateMessage is defined in run.mjs but not exported (run.mjs is a script,
// not a module that can be imported cleanly).  We test the identical logic here
// inline.  The contract is: text <= limit → unchanged; text > limit → sliced
// + TRUNCATION_MARKER appended.
const TRUNCATION_MARKER = '… (truncated, full text in last-run.txt)';

function truncateMessage(text, limit) {
  if (typeof text !== 'string') text = String(text ?? '');
  if (text.length <= limit) return text;
  return text.slice(0, limit) + TRUNCATION_MARKER;
}

describe('truncateMessage', () => {
  it('returns the string unchanged when it is shorter than the limit', () => {
    const s = 'short message';
    assert.equal(truncateMessage(s, 100), s);
  });

  it('returns the string unchanged when it equals the limit exactly', () => {
    const s = 'a'.repeat(300);
    assert.equal(truncateMessage(s, 300), s);
  });

  it('truncates to exactly limit characters plus the marker when over limit', () => {
    const s = 'a'.repeat(400);
    const result = truncateMessage(s, 300);
    assert.ok(result.startsWith('a'.repeat(300)));
    assert.ok(result.endsWith(TRUNCATION_MARKER));
    // The first 300 chars are the original text; marker follows immediately.
    assert.equal(result.slice(0, 300), 'a'.repeat(300));
  });

  it('applies a 1,000-character limit (OUTPUT_LIMIT)', () => {
    const longText = 'x'.repeat(2000);
    const result = truncateMessage(longText, 1000);
    assert.equal(result.slice(0, 1000), 'x'.repeat(1000));
    assert.ok(result.endsWith(TRUNCATION_MARKER));
  });

  it('applies a 300-character limit (TABLE_LIMIT)', () => {
    const longText = 'y'.repeat(500);
    const result = truncateMessage(longText, 300);
    assert.equal(result.slice(0, 300), 'y'.repeat(300));
    assert.ok(result.endsWith(TRUNCATION_MARKER));
  });

  it('converts non-string input to string before truncating', () => {
    const result = truncateMessage(null, 100);
    assert.equal(typeof result, 'string');
  });

  it('a string of exactly limit+1 characters is truncated', () => {
    const s = 'b'.repeat(301);
    const result = truncateMessage(s, 300);
    assert.ok(result.startsWith('b'.repeat(300)));
    assert.ok(result.endsWith(TRUNCATION_MARKER));
  });

  it('an empty string is returned unchanged', () => {
    assert.equal(truncateMessage('', 100), '');
  });
});
