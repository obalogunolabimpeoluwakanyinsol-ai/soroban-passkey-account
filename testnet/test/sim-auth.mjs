/**
 * Tests for getSimAuth and withSimAuth (testnet/lib.mjs).
 *
 * All tests are offline — no network required.
 *
 * Run with: node --test
 *
 * Background: in @stellar/stellar-sdk 13.3.0 a parsed successful simulation
 * keeps authorization entries at sim.result.auth, NOT at sim.auth.
 * assembleTransaction reads success.result.auth (transaction.js:49).
 * Using sim.auth directly gives undefined, causing "no auth entries".
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
  Keypair,
  TransactionBuilder,
  Networks,
  Operation,
  Account,
  xdr,
  SorobanDataBuilder,
} from '@stellar/stellar-sdk';
import { rpc as SorobanRpc } from '@stellar/stellar-sdk';

import { getSimAuth, withSimAuth } from '../lib.mjs';

// ---------------------------------------------------------------------------
// Minimal fake simulation helpers
// ---------------------------------------------------------------------------

/**
 * Build a parsed-simulation-shaped object (the shape that
 * server.simulateTransaction() returns in SDK 13.3.0).
 *
 * isSimulationSuccess checks for 'transactionData' in sim (api.js:20-22).
 */
function makeParsedSim({ auth, retval, extraTopLevel } = {}) {
  const base = {
    _parsed: true,
    id: '1',
    latestLedger: 100,
    events: [],
    transactionData: new SorobanDataBuilder(),
    minResourceFee: '100',
  };
  if (auth !== undefined || retval !== undefined) {
    base.result = {
      auth: auth ?? [],
      retval: retval ?? xdr.ScVal.scvVoid(),
    };
  }
  if (extraTopLevel) {
    Object.assign(base, extraTopLevel);
  }
  return base;
}

// A dummy auth entry we can use as an identity sentinel.
const ENTRY_A = { _id: 'A' };
const ENTRY_B = { _id: 'B' };
const ENTRY_C = { _id: 'C' };

// ---------------------------------------------------------------------------
// getSimAuth
// ---------------------------------------------------------------------------

describe('getSimAuth', () => {
  it('returns entries from sim.result.auth', () => {
    const sim = makeParsedSim({ auth: [ENTRY_A, ENTRY_B] });
    const result = getSimAuth(sim);
    assert.deepEqual(result, [ENTRY_A, ENTRY_B]);
  });

  it('returns an empty array when sim.result is absent', () => {
    // No result at all — e.g. extendFootprintTtl sim
    const sim = makeParsedSim(); // no auth/retval → no result property
    assert.ok(!('result' in sim), 'precondition: no result field');
    const result = getSimAuth(sim);
    assert.deepEqual(result, []);
  });

  it('returns an empty array when sim.result.auth is absent', () => {
    const sim = {
      ...makeParsedSim(),
      result: { retval: xdr.ScVal.scvVoid() }, // auth missing
    };
    const result = getSimAuth(sim);
    assert.deepEqual(result, []);
  });

  it('does NOT read a top-level sim.auth — a sim with only top-level auth gives empty array', () => {
    // This is the wrong shape the harness used to look at.
    const sim = {
      ...makeParsedSim(),
      auth: [ENTRY_A, ENTRY_B], // wrong top-level location
      // no result property at all
    };
    const result = getSimAuth(sim);
    assert.deepEqual(result, [], 'must ignore top-level sim.auth');
  });

  it('returns empty array for a null/undefined sim gracefully', () => {
    assert.deepEqual(getSimAuth(null), []);
    assert.deepEqual(getSimAuth(undefined), []);
  });
});

// ---------------------------------------------------------------------------
// withSimAuth
// ---------------------------------------------------------------------------

describe('withSimAuth', () => {
  it('replaces result.auth with the given entries', () => {
    const sim = makeParsedSim({ auth: [ENTRY_A], retval: xdr.ScVal.scvVoid() });
    const updated = withSimAuth(sim, [ENTRY_B, ENTRY_C]);
    assert.deepEqual(updated.result.auth, [ENTRY_B, ENTRY_C]);
  });

  it('keeps result.retval unchanged', () => {
    const retval = xdr.ScVal.scvI32(42);
    const sim = makeParsedSim({ auth: [ENTRY_A], retval });
    const updated = withSimAuth(sim, []);
    assert.strictEqual(updated.result.retval, retval, 'retval must be the same object reference');
  });

  it('keeps all other top-level fields (latestLedger, transactionData, minResourceFee, etc.)', () => {
    const sim = makeParsedSim({ auth: [ENTRY_A] });
    const updated = withSimAuth(sim, [ENTRY_B]);
    assert.equal(updated.latestLedger, sim.latestLedger);
    assert.equal(updated.minResourceFee, sim.minResourceFee);
    assert.strictEqual(updated.transactionData, sim.transactionData);
    assert.strictEqual(updated._parsed, sim._parsed);
  });

  it('does not mutate the original sim object', () => {
    const original = makeParsedSim({ auth: [ENTRY_A] });
    const originalAuthRef = original.result.auth;
    withSimAuth(original, [ENTRY_B]);
    assert.strictEqual(original.result.auth, originalAuthRef, 'original result.auth must be unchanged');
    assert.deepEqual(original.result.auth, [ENTRY_A]);
  });

  it('does not mutate the original result sub-object', () => {
    const original = makeParsedSim({ auth: [ENTRY_A], retval: xdr.ScVal.scvVoid() });
    const origResult = original.result;
    withSimAuth(original, [ENTRY_B]);
    assert.strictEqual(original.result, origResult, 'original.result reference must not change');
  });

  it('the returned object passes isSimulationSuccess (has transactionData)', () => {
    const sim = makeParsedSim({ auth: [ENTRY_A] });
    const updated = withSimAuth(sim, [ENTRY_B]);
    assert.ok(SorobanRpc.Api.isSimulationSuccess(updated));
  });
});

// ---------------------------------------------------------------------------
// Integration: assembleTransaction reads from result.auth via withSimAuth
//
// This builds a real transaction offline, constructs a minimal parsed sim
// object (shape confirmed by isSimulationSuccess check in api.js:20-22), and
// verifies that signed entries injected via withSimAuth appear in the
// assembled operation's auth array.
//
// The test does NOT need a network connection: assembleTransaction only uses
// sim.transactionData (a SorobanDataBuilder), sim.minResourceFee, and
// sim.result.auth — all of which are constructable offline.
// ---------------------------------------------------------------------------

describe('assembleTransaction reads result.auth (via withSimAuth)', () => {
  it('signed entries injected by withSimAuth appear in op.auth of the assembled tx', () => {
    const kp = Keypair.random();
    const acct = new Account(kp.publicKey(), '0');

    const tx = new TransactionBuilder(acct, {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.invokeContractFunction({
          // A valid-looking contract address (all-zero strkey)
          contract: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAITA4',
          function: 'test',
          args: [],
        }),
      )
      .setTimeout(300)
      .build();

    const sentinelEntry = { _signed: true, id: 'sentinel' };

    // Build a minimal parsed simulation: isSimulationSuccess checks 'transactionData' in sim.
    const sim = makeParsedSim({
      auth: [], // original has no auth
      retval: xdr.ScVal.scvVoid(),
    });

    // Inject our sentinel via withSimAuth (the correct path).
    const simWithSigned = withSimAuth(sim, [sentinelEntry]);

    // assembleTransaction reads success.result.auth (transaction.js:49).
    const assembled = SorobanRpc.assembleTransaction(tx, simWithSigned).build();
    const op = assembled.operations[0];

    assert.ok(Array.isArray(op.auth), 'op.auth must be an array');
    assert.equal(op.auth.length, 1, 'must have exactly one auth entry');
    assert.strictEqual(
      op.auth[0],
      sentinelEntry,
      'the sentinel entry must be the same object reference in op.auth',
    );
  });

  it('a top-level auth spread ({ ...sim, auth: [...] }) is silently ignored by assembleTransaction', () => {
    // This documents the bug that existed before: spreading auth onto the top
    // level of the sim object does NOT affect what assembleTransaction uses.
    const kp = Keypair.random();
    const acct = new Account(kp.publicKey(), '0');

    const tx = new TransactionBuilder(acct, {
      fee: '100',
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(
        Operation.invokeContractFunction({
          contract: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAITA4',
          function: 'test',
          args: [],
        }),
      )
      .setTimeout(300)
      .build();

    const sentinelEntry = { _signed: true, id: 'old-spread' };

    const sim = makeParsedSim({
      auth: [],
      retval: xdr.ScVal.scvVoid(),
    });

    // The old (broken) pattern: spread auth at the top level.
    const brokenSim = { ...sim, auth: [sentinelEntry] };

    // assembleTransaction reads success.result.auth, which is still [].
    const assembled = SorobanRpc.assembleTransaction(tx, brokenSim).build();
    const op = assembled.operations[0];

    // The sentinel must NOT be in op.auth — confirming the top-level spread was silently ignored.
    const found = (op.auth ?? []).some((e) => e === sentinelEntry);
    assert.ok(!found, 'top-level auth spread must be silently ignored by assembleTransaction');
  });
});
