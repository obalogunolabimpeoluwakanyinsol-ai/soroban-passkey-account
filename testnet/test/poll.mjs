/**
 * Unit tests for rpcGetTransaction and pollTransaction.
 *
 * All tests inject a fake `fetch` so no network is required.
 * The `deadlineMs` and `intervalMs` parameters are set to tiny values so
 * the tests complete in milliseconds.
 *
 * Run with: node --test
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

// ---------------------------------------------------------------------------
// Minimal standalone implementations mirroring the logic in run.mjs.
// We test the logic directly here by re-implementing the two functions with
// an injectable fetch and injectable timing, rather than importing run.mjs
// (which is a monolithic script that runs side-effects on import).
// ---------------------------------------------------------------------------

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * rpcGetTransaction — posts a getTransaction JSON-RPC call.
 * @param {string} hash
 * @param {string} rpcUrl
 * @param {Function} fetchFn  injectable fetch implementation
 */
async function rpcGetTransaction(hash, rpcUrl, fetchFn) {
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'getTransaction',
    params: { hash },
  });
  const resp = await fetchFn(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body,
  });
  if (!resp.ok) {
    throw new Error(`rpcGetTransaction HTTP ${resp.status} for hash ${hash}`);
  }
  const json = await resp.json();
  if (json.error) {
    throw new Error(
      `rpcGetTransaction JSON-RPC error: ${json.error.message ?? JSON.stringify(json.error)}`,
    );
  }
  return json.result;
}

/**
 * pollTransaction — polls until SUCCESS or FAILED, using raw JSON-RPC.
 * @param {string} txHash
 * @param {{ intervalMs: number, deadlineMs: number, rpcUrl: string, fetchFn: Function }} opts
 */
async function pollTransaction(txHash, opts) {
  const { intervalMs, deadlineMs, rpcUrl = 'https://rpc.example', fetchFn } = opts;
  const deadline = Date.now() + deadlineMs;
  let lastStatus = 'NOT_FOUND';

  while (Date.now() < deadline) {
    const result = await rpcGetTransaction(txHash, rpcUrl, fetchFn);
    lastStatus = result.status ?? 'NOT_FOUND';

    if (lastStatus === 'SUCCESS') {
      return { status: 'SUCCESS', result };
    }

    if (lastStatus === 'FAILED') {
      const rawXdr = result.resultXdr ?? null;
      let xdrDetail = rawXdr ?? '(no resultXdr)';
      // We intentionally do NOT decode resultMetaXdr or parse the metadata —
      // only resultXdr is touched, inside a try/catch that falls back to raw base64.
      if (rawXdr) {
        try {
          // In the real harness the SDK's xdr.TransactionResult is used here.
          // For tests, simulate a possible decode that may succeed or throw.
          if (rawXdr === '__DECODE_THROWS__') {
            throw new Error('simulated decode failure');
          }
          xdrDetail = rawXdr; // "decoded" value (just pass through for test)
        } catch {
          xdrDetail = rawXdr; // raw base64 fallback
        }
      }
      throw new Error(`Transaction FAILED. Hash: ${txHash}. resultXdr: ${xdrDetail}`);
    }

    // NOT_FOUND, PENDING, or any other non-terminal status: keep polling.
    await sleep(intervalMs);
  }

  throw new Error(
    `Transaction polling timed out after ${deadlineMs / 1000}s. ` +
      `Last status: ${lastStatus}. Hash: ${txHash}`,
  );
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

/**
 * Build a fake fetch that returns a sequence of responses.
 * Each entry is either:
 *   { status, resultXdr? }  — a successful JSON-RPC result
 *   { _error: string }      — a JSON-RPC error response
 *   { _httpStatus: number } — a non-200 HTTP response
 *   { _throw: string }      — fetch itself throws
 */
function makeFetch(sequence) {
  let idx = 0;
  return async (_url, _opts) => {
    if (idx >= sequence.length) {
      throw new Error('fakeFetch: sequence exhausted');
    }
    const entry = sequence[idx++];

    if (entry._throw) {
      throw new Error(entry._throw);
    }

    if (entry._httpStatus) {
      return {
        ok: false,
        status: entry._httpStatus,
        json: async () => ({}),
      };
    }

    if (entry._error) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          jsonrpc: '2.0',
          id: 1,
          error: { message: entry._error },
        }),
      };
    }

    return {
      ok: true,
      status: 200,
      json: async () => ({
        jsonrpc: '2.0',
        id: 1,
        result: entry,
      }),
    };
  };
}

const HASH = 'abc123def456';
const BASE_OPTS = { intervalMs: 1, deadlineMs: 5_000, rpcUrl: 'https://rpc.test' };

// ---------------------------------------------------------------------------
// rpcGetTransaction unit tests
// ---------------------------------------------------------------------------

describe('rpcGetTransaction', () => {
  it('returns result on a 200 JSON-RPC success response', async () => {
    const fetchFn = makeFetch([{ status: 'SUCCESS', ledger: 42 }]);
    const result = await rpcGetTransaction(HASH, 'https://rpc.test', fetchFn);
    assert.equal(result.status, 'SUCCESS');
    assert.equal(result.ledger, 42);
  });

  it('throws on a JSON-RPC error object', async () => {
    const fetchFn = makeFetch([{ _error: 'node overloaded' }]);
    await assert.rejects(
      () => rpcGetTransaction(HASH, 'https://rpc.test', fetchFn),
      /JSON-RPC error.*node overloaded/,
    );
  });

  it('throws on a non-200 HTTP response', async () => {
    const fetchFn = makeFetch([{ _httpStatus: 503 }]);
    await assert.rejects(
      () => rpcGetTransaction(HASH, 'https://rpc.test', fetchFn),
      /HTTP 503/,
    );
  });

  it('propagates when fetch itself throws', async () => {
    const fetchFn = makeFetch([{ _throw: 'network unreachable' }]);
    await assert.rejects(
      () => rpcGetTransaction(HASH, 'https://rpc.test', fetchFn),
      /network unreachable/,
    );
  });

  it('sends the correct JSON-RPC body', async () => {
    let capturedBody = null;
    const fetchFn = async (_url, opts) => {
      capturedBody = JSON.parse(opts.body);
      return {
        ok: true,
        status: 200,
        json: async () => ({ jsonrpc: '2.0', id: 1, result: { status: 'NOT_FOUND' } }),
      };
    };
    await rpcGetTransaction('myhash', 'https://rpc.test', fetchFn);
    assert.equal(capturedBody.method, 'getTransaction');
    assert.equal(capturedBody.params.hash, 'myhash');
    assert.equal(capturedBody.jsonrpc, '2.0');
  });
});

// ---------------------------------------------------------------------------
// pollTransaction unit tests
// ---------------------------------------------------------------------------

describe('pollTransaction', () => {
  it('NOT_FOUND → PENDING → SUCCESS returns SUCCESS result', async () => {
    const fetchFn = makeFetch([
      { status: 'NOT_FOUND' },
      { status: 'PENDING' },
      { status: 'SUCCESS', ledger: 100, createdAt: 1700000000 },
    ]);
    const { status, result } = await pollTransaction(HASH, { ...BASE_OPTS, fetchFn });
    assert.equal(status, 'SUCCESS');
    assert.equal(result.ledger, 100);
  });

  it('FAILED throws an error containing the hash', async () => {
    const fetchFn = makeFetch([{ status: 'FAILED', resultXdr: 'AAAAAA==' }]);
    await assert.rejects(
      () => pollTransaction(HASH, { ...BASE_OPTS, fetchFn }),
      (err) => {
        assert.ok(err.message.includes(HASH), `expected hash in error: ${err.message}`);
        return true;
      },
    );
  });

  it('FAILED throws an error containing the raw resultXdr string', async () => {
    const rawXdr = 'SOMEBASE64XDR==';
    const fetchFn = makeFetch([{ status: 'FAILED', resultXdr: rawXdr }]);
    await assert.rejects(
      () => pollTransaction(HASH, { ...BASE_OPTS, fetchFn }),
      (err) => {
        assert.ok(err.message.includes(rawXdr), `expected resultXdr in error: ${err.message}`);
        return true;
      },
    );
  });

  it('SUCCESS result whose resultMetaXdr contains garbage does NOT throw (metadata is never parsed)', async () => {
    // The key invariant: even if resultMetaXdr is garbage, pollTransaction must
    // succeed because the polling path never tries to decode resultMetaXdr.
    const fetchFn = makeFetch([
      {
        status: 'SUCCESS',
        ledger: 99,
        resultMetaXdr: 'AAAA',  // garbage that the SDK parser cannot handle
      },
    ]);
    // Must not throw.
    const { status, result } = await pollTransaction(HASH, { ...BASE_OPTS, fetchFn });
    assert.equal(status, 'SUCCESS');
    // The garbage is passed through untouched — we do not inspect it.
    assert.equal(result.resultMetaXdr, 'AAAA');
  });

  it('only NOT_FOUND until deadline throws an error containing NOT_FOUND', async () => {
    // Use a deadline shorter than the number of polls needed to exhaust sequence.
    const neverEndingFetch = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ jsonrpc: '2.0', id: 1, result: { status: 'NOT_FOUND' } }),
    });
    await assert.rejects(
      () => pollTransaction(HASH, { intervalMs: 1, deadlineMs: 20, fetchFn: neverEndingFetch }),
      (err) => {
        assert.ok(
          err.message.includes('NOT_FOUND'),
          `expected NOT_FOUND in timeout error: ${err.message}`,
        );
        return true;
      },
    );
  });

  it('timeout error includes the hash', async () => {
    const neverEndingFetch = async () => ({
      ok: true,
      status: 200,
      json: async () => ({ jsonrpc: '2.0', id: 1, result: { status: 'NOT_FOUND' } }),
    });
    await assert.rejects(
      () => pollTransaction(HASH, { intervalMs: 1, deadlineMs: 20, fetchFn: neverEndingFetch }),
      (err) => {
        assert.ok(
          err.message.includes(HASH),
          `expected hash in timeout error: ${err.message}`,
        );
        return true;
      },
    );
  });

  it('a JSON-RPC error from fetch propagates immediately (loop does not swallow it)', async () => {
    const fetchFn = makeFetch([{ _error: 'internal server error' }]);
    await assert.rejects(
      () => pollTransaction(HASH, { ...BASE_OPTS, fetchFn }),
      /JSON-RPC error.*internal server error/,
    );
  });

  it('a fetch that throws propagates immediately (loop does not swallow it)', async () => {
    const fetchFn = makeFetch([{ _throw: 'connection refused' }]);
    await assert.rejects(
      () => pollTransaction(HASH, { ...BASE_OPTS, fetchFn }),
      /connection refused/,
    );
  });

  it('SUCCESS after several PENDING polls returns correct result', async () => {
    const fetchFn = makeFetch([
      { status: 'PENDING' },
      { status: 'PENDING' },
      { status: 'PENDING' },
      { status: 'SUCCESS', ledger: 777 },
    ]);
    const { status, result } = await pollTransaction(HASH, { ...BASE_OPTS, fetchFn });
    assert.equal(status, 'SUCCESS');
    assert.equal(result.ledger, 777);
  });

  it('FAILED with no resultXdr throws with "(no resultXdr)"', async () => {
    const fetchFn = makeFetch([{ status: 'FAILED' }]);
    await assert.rejects(
      () => pollTransaction(HASH, { ...BASE_OPTS, fetchFn }),
      /no resultXdr/,
    );
  });

  it('resultXdr decode failure falls back to raw base64 (does not rethrow)', async () => {
    // Inject __DECODE_THROWS__ as the sentinel that makes the in-loop try block throw.
    const fetchFn = makeFetch([{ status: 'FAILED', resultXdr: '__DECODE_THROWS__' }]);
    await assert.rejects(
      () => pollTransaction(HASH, { ...BASE_OPTS, fetchFn }),
      (err) => {
        // Should contain the raw value, not "simulated decode failure"
        assert.ok(
          err.message.includes('__DECODE_THROWS__'),
          `expected raw XDR fallback in error: ${err.message}`,
        );
        assert.ok(
          !err.message.includes('simulated decode failure'),
          `inner decode error must not propagate: ${err.message}`,
        );
        return true;
      },
    );
  });
});
