/**
 * Tests for extractContractErrorCodes, AUTH_ERROR_NAMES, and judgeRejection
 * (testnet/lib.mjs + testnet/run.mjs helpers).
 *
 * All tests are offline — no network required.
 *
 * Run with: node --test
 *
 * Background: When a custom account's __check_auth returns a contract error
 * the Soroban host wraps it in a generic Error(Auth, InvalidAction) at the
 * top level.  The real contract error code appears only in the diagnostic
 * events (sim.events: xdr.DiagnosticEvent[]) as an ScVal of type scvError
 * with ScError.sceContract.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { xdr } from '@stellar/stellar-sdk';

import { extractContractErrorCodes, AUTH_ERROR_NAMES } from '../lib.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(__dirname, '..', '..');
const TYPES_RS = join(REPO_ROOT, 'src', 'types.rs');

// ---------------------------------------------------------------------------
// DiagnosticEvent builder helpers
// ---------------------------------------------------------------------------

/**
 * Build an xdr.DiagnosticEvent whose ContractEvent body has the given
 * topics array and optional data ScVal.
 *
 * @param {xdr.ScVal[]} topics
 * @param {xdr.ScVal}   data  (defaults to scvVoid)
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
 * Build an ScVal.scvError for a contract error with the given numeric code.
 * @param {number} code
 * @returns {xdr.ScVal}
 */
function contractErrVal(code) {
  return xdr.ScVal.scvError(xdr.ScError.sceContract(code));
}

// A sim whose top-level error contains only a generic auth error (no contract code).
const AUTH_ONLY_SIM = {
  error: 'HostError: Error(Auth, InvalidAction)',
  events: [],
};

// ---------------------------------------------------------------------------
// AUTH_ERROR_NAMES map
// ---------------------------------------------------------------------------

describe('AUTH_ERROR_NAMES', () => {
  it('is a Map', () => {
    assert.ok(AUTH_ERROR_NAMES instanceof Map, 'must be a Map');
  });

  it('has 18 entries (matching src/types.rs AccountError)', () => {
    assert.equal(AUTH_ERROR_NAMES.size, 18);
  });

  it('maps known codes to their names', () => {
    assert.equal(AUTH_ERROR_NAMES.get(1), 'AlreadyInitialized');
    assert.equal(AUTH_ERROR_NAMES.get(2), 'CredentialNotFound');
    assert.equal(AUTH_ERROR_NAMES.get(3), 'CounterNotIncreased');
    assert.equal(AUTH_ERROR_NAMES.get(4), 'OriginMismatch');
    assert.equal(AUTH_ERROR_NAMES.get(5), 'InvalidSignature');
    assert.equal(AUTH_ERROR_NAMES.get(16), 'ChallengeMismatch');
    assert.equal(AUTH_ERROR_NAMES.get(17), 'InvalidType');
    assert.equal(AUTH_ERROR_NAMES.get(18), 'CredentialExists');
  });

  it('map matches src/types.rs AccountError enum (parse-and-compare)', () => {
    // Parse the Rust source: find lines like `Variant = N,`
    const src = readFileSync(TYPES_RS, 'utf8');
    // Extract lines inside the AccountError enum block
    const enumMatch = src.match(/#\[contracterror\][^}]+?pub enum AccountError \{([^}]+)\}/s);
    assert.ok(enumMatch, 'could not find AccountError enum in src/types.rs');

    const enumBody = enumMatch[1];
    // Match lines like: "    VariantName = 42," (with optional doc comment above)
    const variantRe = /^\s*(\w+)\s*=\s*(\d+)\s*,/gm;
    const rustEntries = new Map();
    let m;
    while ((m = variantRe.exec(enumBody)) !== null) {
      rustEntries.set(Number(m[2]), m[1]);
    }

    assert.ok(rustEntries.size > 0, 'no variants found in AccountError enum');
    assert.equal(
      rustEntries.size,
      AUTH_ERROR_NAMES.size,
      `Rust AccountError has ${rustEntries.size} variants but AUTH_ERROR_NAMES has ${AUTH_ERROR_NAMES.size}. ` +
        'Update AUTH_ERROR_NAMES in lib.mjs.',
    );

    for (const [code, name] of rustEntries) {
      assert.equal(
        AUTH_ERROR_NAMES.get(code),
        name,
        `code ${code}: Rust says "${name}", AUTH_ERROR_NAMES says "${AUTH_ERROR_NAMES.get(code)}". ` +
          'Update AUTH_ERROR_NAMES in lib.mjs.',
      );
    }
  });
});

// ---------------------------------------------------------------------------
// extractContractErrorCodes — from sim.error string
// ---------------------------------------------------------------------------

describe('extractContractErrorCodes — from sim.error string', () => {
  it('finds a code embedded in a typical HostError string', () => {
    const sim = {
      error:
        'HostError: Error(Contract, #3) Event log (newest first):\n   0: ...',
      events: [],
    };
    const { codes, texts } = extractContractErrorCodes(sim);
    assert.deepEqual(codes, [3]);
  });

  it('returns empty codes for Error(Auth, InvalidAction) with no events', () => {
    const { codes, texts } = extractContractErrorCodes(AUTH_ONLY_SIM);
    assert.deepEqual(codes, []);
    // texts is empty (no events)
    assert.deepEqual(texts, []);
  });

  it('returns empty codes when sim is null', () => {
    const { codes, texts } = extractContractErrorCodes(null);
    assert.deepEqual(codes, []);
    assert.deepEqual(texts, []);
  });

  it('returns empty codes when sim has no error or events', () => {
    const { codes } = extractContractErrorCodes({});
    assert.deepEqual(codes, []);
  });
});

// ---------------------------------------------------------------------------
// extractContractErrorCodes — from diagnostic events
// ---------------------------------------------------------------------------

describe('extractContractErrorCodes — from diagnostic events', () => {
  it('finds code in an event topic', () => {
    const ev = makeDiagEvent([contractErrVal(4)]);
    const { codes } = extractContractErrorCodes({ error: 'HostError: Error(Auth, InvalidAction)', events: [ev] });
    assert.deepEqual(codes, [4]);
  });

  it('finds code in event data', () => {
    const ev = makeDiagEvent([xdr.ScVal.scvSymbol('error')], contractErrVal(16));
    const { codes } = extractContractErrorCodes({ error: 'HostError: Error(Auth, InvalidAction)', events: [ev] });
    assert.deepEqual(codes, [16]);
  });

  it('finds code nested inside a vec in a topic', () => {
    const inner = contractErrVal(17);
    const vecVal = xdr.ScVal.scvVec([xdr.ScVal.scvVoid(), inner]);
    const ev = makeDiagEvent([vecVal]);
    const { codes } = extractContractErrorCodes({ error: '', events: [ev] });
    assert.deepEqual(codes, [17]);
  });

  it('finds code nested inside a map value in a topic', () => {
    const inner = contractErrVal(2);
    const mapEntry = new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('err'),
      val: inner,
    });
    const mapVal = xdr.ScVal.scvMap([mapEntry]);
    const ev = makeDiagEvent([mapVal]);
    const { codes } = extractContractErrorCodes({ error: '', events: [ev] });
    assert.deepEqual(codes, [2]);
  });

  it('finds code nested inside a map key', () => {
    const inner = contractErrVal(6);
    const mapEntry = new xdr.ScMapEntry({
      key: inner,
      val: xdr.ScVal.scvVoid(),
    });
    const mapVal = xdr.ScVal.scvMap([mapEntry]);
    const ev = makeDiagEvent([mapVal]);
    const { codes } = extractContractErrorCodes({ error: '', events: [ev] });
    assert.deepEqual(codes, [6]);
  });

  it('returns two different codes in order of first appearance', () => {
    // First event has code 3 in topic, second has code 5 in data.
    const ev1 = makeDiagEvent([contractErrVal(3)]);
    const ev2 = makeDiagEvent([xdr.ScVal.scvVoid()], contractErrVal(5));
    const { codes } = extractContractErrorCodes({ error: '', events: [ev1, ev2] });
    assert.deepEqual(codes, [3, 5]);
  });

  it('deduplicates the same code appearing in multiple events', () => {
    const ev1 = makeDiagEvent([contractErrVal(3)]);
    const ev2 = makeDiagEvent([contractErrVal(3)]);
    const { codes } = extractContractErrorCodes({ error: '', events: [ev1, ev2] });
    assert.deepEqual(codes, [3]);
  });

  it('a malformed event is skipped without throwing; other events still processed', () => {
    const malformed = { event() { throw new Error('decode error'); } };
    const good = makeDiagEvent([contractErrVal(7)]);
    // malformed first, good second
    const { codes, texts } = extractContractErrorCodes({ error: '', events: [malformed, good] });
    assert.deepEqual(codes, [7]);
    // The malformed event note must be in texts
    const hasNote = texts.some((t) => t.includes('decode error'));
    assert.ok(hasNote, `expected decode-error note in texts, got: ${JSON.stringify(texts)}`);
  });

  it('produces human-readable event texts', () => {
    const ev = makeDiagEvent([xdr.ScVal.scvSymbol('error'), contractErrVal(3)]);
    const { texts } = extractContractErrorCodes({ error: '', events: [ev] });
    assert.equal(texts.length, 1);
    assert.ok(texts[0].includes('event[0]'), 'must include event index');
    // The contract error should be rendered as CounterNotIncreased
    assert.ok(texts[0].includes('CounterNotIncreased'), `expected CounterNotIncreased in: ${texts[0]}`);
    assert.ok(texts[0].length <= 300, 'must be capped at 300 chars');
  });
});

// ---------------------------------------------------------------------------
// extractContractErrorCodes — combined sources
// ---------------------------------------------------------------------------

describe('extractContractErrorCodes — combined sources', () => {
  it('code from error string + code from event: both returned, deduped', () => {
    const ev = makeDiagEvent([contractErrVal(5)]);
    const sim = {
      error: 'HostError: Error(Contract, #3) blah',
      events: [ev],
    };
    const { codes } = extractContractErrorCodes(sim);
    // 3 from string first, then 5 from event
    assert.deepEqual(codes, [3, 5]);
  });

  it('same code in string and event is deduped to one entry', () => {
    const ev = makeDiagEvent([contractErrVal(3)]);
    const sim = {
      error: 'HostError: Error(Contract, #3)',
      events: [ev],
    };
    const { codes } = extractContractErrorCodes(sim);
    assert.deepEqual(codes, [3]);
  });
});

// ---------------------------------------------------------------------------
// Strict-match scenario: expected 3 but found 5
// ---------------------------------------------------------------------------

describe('judgeRejection scenario (strict match)', () => {
  // Reproduce the judgeRejection logic inline so this test is fully offline
  // (judgeRejection is a module-internal helper in run.mjs, not exported).
  // We test the semantics by calling extractContractErrorCodes and asserting
  // what judgeRejection would conclude.

  it('when expected=#3 and event has #5, codes does not include 3', () => {
    const ev = makeDiagEvent([contractErrVal(5)]);
    const sim = {
      error: 'HostError: Error(Auth, InvalidAction)',
      events: [ev],
    };
    const { codes } = extractContractErrorCodes(sim);
    assert.deepEqual(codes, [5]);
    // judgeRejection(sim, 3, ...) would return ok: false because 3 not in [5]
    assert.ok(!codes.includes(3), 'code 3 (CounterNotIncreased) must not be found');
    assert.ok(codes.includes(5), 'code 5 (InvalidSignature) must be found');
    // This confirms a strict match failure would name CounterNotIncreased and InvalidSignature
    assert.equal(AUTH_ERROR_NAMES.get(3), 'CounterNotIncreased');
    assert.equal(AUTH_ERROR_NAMES.get(5), 'InvalidSignature');
  });

  it('when expected=#4 and found in events, codes includes 4', () => {
    const ev = makeDiagEvent([contractErrVal(4)]);
    const sim = {
      error: 'HostError: Error(Auth, InvalidAction)',
      events: [ev],
    };
    const { codes } = extractContractErrorCodes(sim);
    assert.ok(codes.includes(4), 'code 4 (OriginMismatch) must be found in events');
  });

  it('generic auth error with no events gives codes=[], no codes to satisfy any check', () => {
    const { codes, texts } = extractContractErrorCodes(AUTH_ONLY_SIM);
    assert.deepEqual(codes, []);
    // A judgeRejection call would fail: "no contract error code found"
    // The diagnostic events summary would be "(no diagnostic events)"
    assert.deepEqual(texts, []);
  });
});
