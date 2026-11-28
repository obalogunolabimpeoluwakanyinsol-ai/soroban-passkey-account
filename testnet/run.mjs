/**
 * Testnet harness for soroban-passkey-account.
 *
 * Deploys the contract fresh on each run to Stellar testnet and executes a
 * deterministic sequence of checks (P1–P11).  All keys are generated in
 * memory and never written to disk.
 *
 * Usage:
 *   node run.mjs               # full live run (requires network)
 *   node run.mjs --preflight   # offline checks only (no network required)
 *
 * See docs/testnet.md for full prerequisites and explanation.
 */

import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, createWriteStream, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  Keypair,
  xdr,
  Operation,
  TransactionBuilder,
  Networks,
  hash,
  Address,
  StrKey,
} from '@stellar/stellar-sdk';

import { rpc as SorobanRpc, contract, scValToNative } from '@stellar/stellar-sdk';

import {
  base64url,
  buildClientDataJson,
  buildAuthenticatorData,
  signAssertion,
  uncompressedPublicKey,
  generateP256KeyPair,
  buildWebAuthnAssertionScVal,
  getSimAuth,
  withSimAuth,
  extractContractErrorCodes,
  findCryptoFailure,
  decodeScValWith,
  AUTH_ERROR_NAMES,
} from './lib.mjs';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = join(__dirname, '..');

const TESTNET_RPC_URL = 'https://soroban-testnet.stellar.org';
const TESTNET_PASSPHRASE = Networks.TESTNET;
const FRIENDBOT_URL = 'https://friendbot.stellar.org';
const EXPLORER_BASE = 'https://stellar.expert/explorer/testnet';

const WASM_PATH = join(REPO_ROOT, 'target', 'wasm32v1-none', 'release', 'soroban_passkey_account.wasm');

// Allowed origin for this run — not a real RP; the contract only checks the string.
const ALLOWED_ORIGIN = 'https://passkey-testnet.example.com';

// A fake rpIdHash: 32 zero bytes. The contract does NOT check rpIdHash.
const RP_ID_HASH = Buffer.alloc(32, 0x00);

// Ledger margin for signatureExpirationLedger
const EXPIRY_MARGIN = 100; // ledgers

// Polling
const POLL_INTERVAL_MS = 3_000;
const POLL_DEADLINE_MS = 120_000;

// Debug switch: when HARNESS_DEBUG_SIM=1, print the raw simulation error
// string and the base64 of each diagnostic event for every rejection check.
// Off by default.  Does NOT change pass/fail logic — pure observability.
const HARNESS_DEBUG_SIM = process.env.HARNESS_DEBUG_SIM === '1';

// ---------------------------------------------------------------------------
// Rejection matching: decide pass/fail from the codes the simulation reports.
//
// When __check_auth returns a contract error the host wraps it in a generic
// Error(Auth, InvalidAction) at the top level; the real contract code appears
// only in the diagnostic events.  extractContractErrorCodes collects codes
// from both sim.error text and sim.events.
// ---------------------------------------------------------------------------

/**
 * Build a human-readable name list from numeric codes.
 * @param {number[]} codes
 * @returns {string}  e.g. "#3 (CounterNotIncreased), #5 (InvalidSignature)"
 */
function describeCodes(codes) {
  if (!codes || codes.length === 0) return '(none found)';
  return codes.map((c) => `#${c} (${AUTH_ERROR_NAMES.get(c) ?? 'unknown'})`).join(', ');
}

/**
 * Log the raw simulation error and base64 of every diagnostic event when
 * HARNESS_DEBUG_SIM=1.  Pure observability; never changes outcomes.
 *
 * @param {string} label  check label, e.g. "P4 add_signer"
 * @param {object} sim    the failed (parsed) simulation response
 */
function debugDumpSim(label, sim) {
  if (!HARNESS_DEBUG_SIM) return;
  log(`    [HARNESS_DEBUG_SIM] ${label}: raw sim.error: ${sim?.error ?? '(none)'}`);
  if (Array.isArray(sim?.events)) {
    if (sim.events.length === 0) {
      log(`    [HARNESS_DEBUG_SIM] ${label}: no diagnostic events`);
    }
    for (let i = 0; i < sim.events.length; i++) {
      try {
        const b64 = Buffer.from(sim.events[i].toXDR('base64')).toString('utf8');
        log(`    [HARNESS_DEBUG_SIM] ${label}: event[${i}] xdr(b64): ${b64}`);
      } catch (e) {
        log(`    [HARNESS_DEBUG_SIM] ${label}: event[${i}] (undecodable: ${String(e.message ?? e)})`);
      }
    }
  } else {
    log(`    [HARNESS_DEBUG_SIM] ${label}: sim.events is not an array`);
  }
}

/**
 * Shared rejection verdict.
 *
 * Rules:
 *   - The expected contract code MUST appear in extractContractErrorCodes(sim).codes.
 *   - A rejection with NO contract code found (e.g. bare
 *     "HostError: Error(Auth, InvalidAction)") is a FAIL, not a pass.
 *   - A rejection with a different contract code is a FAIL; the message
 *     names both codes.
 *
 * @param {object} sim  the failed (parsed) simulation response
 * @param {number} expectedCode  the AccountError code the check expects
 * @param {string} label  check label, for messages
 * @returns {{ ok: boolean, message: string, codes: number[], texts: string[] }}
 */
function judgeRejection(sim, expectedCode, label) {
  const { codes, texts } = extractContractErrorCodes(sim);
  const expectedName = AUTH_ERROR_NAMES.get(expectedCode) ?? `#${expectedCode}`;

  const evidence = [
    `expected ${expectedName} (#${expectedCode})`,
    `found ${describeCodes(codes)}`,
  ].join('; ');

  const eventSummary = texts.length > 0 ? texts.join(' | ') : '(no diagnostic events)';

  if (codes.length === 0) {
    return {
      ok: false,
      message:
        `${label}: rejected but no contract error code found — cannot confirm ` +
        `${expectedName} (#${expectedCode}). This usually means the host ` +
        `reported a generic auth error (e.g. Error(Auth, InvalidAction)) and ` +
        `the contract error appeared only in diagnostic events, or the ` +
        `signature failed at the host crypto layer before __check_auth ` +
        `returned a typed error. ` +
        `top-level error: "${String(sim?.error ?? '').slice(0, 200)}". ` +
        `diagnostic events: ${eventSummary}`,
      codes,
      texts,
    };
  }

  if (!codes.includes(expectedCode)) {
    return {
      ok: false,
      message:
        `${label}: rejected with a different contract error than expected. ` +
        `${evidence}. ` +
        `top-level error: "${String(sim?.error ?? '').slice(0, 200)}". ` +
        `diagnostic events: ${eventSummary}`,
      codes,
      texts,
    };
  }

  return { ok: true, message: evidence, codes, texts };
}

// ---------------------------------------------------------------------------
// Output tee: write to stdout AND last-run.txt
// ---------------------------------------------------------------------------

const LOG_PATH = join(__dirname, 'last-run.txt');
let _logStream = null;
function initLog() {
  _logStream = createWriteStream(LOG_PATH, { flags: 'w' });
}
function log(...args) {
  const line = args.join(' ');
  process.stdout.write(line + '\n');
  if (_logStream) _logStream.write(line + '\n');
}
function logErr(...args) {
  const line = args.join(' ');
  process.stderr.write(line + '\n');
  if (_logStream) _logStream.write('[ERR] ' + line + '\n');
}

// ---------------------------------------------------------------------------
// Check registry
// ---------------------------------------------------------------------------

// Truncation limits for failure messages.
// The full text is always stored in last-run.txt via _logStream.
// The summary table uses TABLE_LIMIT; the main console output uses OUTPUT_LIMIT.
const TABLE_LIMIT = 300;
const OUTPUT_LIMIT = 1000;
const TRUNCATION_MARKER = '… (truncated, full text in last-run.txt)';

/**
 * Truncate `text` to at most `limit` characters, appending the truncation
 * marker when the text was actually truncated.
 *
 * @param {string} text
 * @param {number} limit
 * @returns {string}
 */
export function truncateMessage(text, limit) {
  if (typeof text !== 'string') text = String(text ?? '');
  if (text.length <= limit) return text;
  return text.slice(0, limit) + TRUNCATION_MARKER;
}

let _checks = [];
function registerCheck(id, label) {
  _checks.push({ id, label, status: 'PENDING', detail: '' });
}
function pass(id, detail = '') {
  const c = _checks.find((x) => x.id === id);
  if (c) { c.status = 'PASS'; c.detail = detail; }
  log(`  ${id}: PASS${detail ? ' — ' + detail : ''}`);
}
function fail(id, reason) {
  const c = _checks.find((x) => x.id === id);
  // Store the full text so last-run.txt gets it.
  if (c) { c.status = 'FAIL'; c.detail = reason; }
  // Print a truncated version to stdout (1,000 characters).
  log(`  ${id}: FAIL — ${truncateMessage(reason, OUTPUT_LIMIT)}`);
}
function skip(id, reason) {
  const c = _checks.find((x) => x.id === id);
  if (c) { c.status = 'SKIPPED'; c.detail = reason; }
  log(`  ${id}: SKIPPED (${reason})`);
}

// ---------------------------------------------------------------------------
// Preflight checks (all offline)
// ---------------------------------------------------------------------------

function runPreflight() {
  log('=== PREFLIGHT ===');
  let ok = true;

  // Node version >= 20
  const nodeMajor = parseInt(process.versions.node.split('.')[0], 10);
  if (nodeMajor < 20) {
    log(`  FAIL: Node.js >= 20 required, got ${process.versions.node}`);
    ok = false;
  } else {
    log(`  OK: Node.js ${process.versions.node}`);
  }

  // WASM artifact exists
  if (!existsSync(WASM_PATH)) {
    log(`  FAIL: WASM not found at ${WASM_PATH}`);
    log(`        Run: cargo build --target wasm32v1-none --release --locked`);
    ok = false;
  } else {
    const size = readFileSync(WASM_PATH).length;
    log(`  OK: WASM found at ${WASM_PATH} (${size} bytes)`);
  }

  // SDK importable
  try {
    const sdkPkg = JSON.parse(
      readFileSync(join(__dirname, 'node_modules', '@stellar', 'stellar-sdk', 'package.json'), 'utf8'),
    );
    log(`  OK: @stellar/stellar-sdk ${sdkPkg.version}`);
  } catch {
    log('  FAIL: @stellar/stellar-sdk not found in node_modules — run: npm ci');
    ok = false;
  }

  // lib.mjs importable (already imported above, so this always passes here)
  log('  OK: lib.mjs helpers imported');

  if (ok) {
    log('PREFLIGHT: all checks passed');
  } else {
    log('PREFLIGHT: FAILED — fix the above before running live');
    process.exit(1);
  }
}

// ---------------------------------------------------------------------------
// RPC helpers
// ---------------------------------------------------------------------------

/**
 * Call the getTransaction JSON-RPC method directly, bypassing the SDK parser
 * that cannot handle current testnet transaction metadata (SDK 13.3.0 compat).
 *
 * Returns the raw `result` object from the JSON-RPC response:
 *   { status, ledger?, createdAt?, resultXdr? }
 *
 * Throws a hard error if the JSON-RPC response contains an `error` field.
 *
 * @param {string} hash  - transaction hash (hex)
 * @param {string} [rpcUrl]  - RPC endpoint (defaults to TESTNET_RPC_URL)
 * @returns {Promise<object>}  raw result
 */
async function rpcGetTransaction(hash, rpcUrl = TESTNET_RPC_URL) {
  const body = JSON.stringify({
    jsonrpc: '2.0',
    id: 1,
    method: 'getTransaction',
    params: { hash },
  });
  const resp = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body,
  });
  if (!resp.ok) {
    throw new Error(`rpcGetTransaction HTTP ${resp.status} for hash ${hash}`);
  }
  const json = await resp.json();
  if (json.error) {
    throw new Error(`rpcGetTransaction JSON-RPC error: ${json.error.message ?? JSON.stringify(json.error)}`);
  }
  return json.result;
}

/**
 * Poll getTransaction via raw JSON-RPC until SUCCESS or FAILED.
 *
 * NOT_FOUND and PENDING (and any other non-terminal status) keep polling.
 * On timeout, throws with the last status seen.
 * On FAILED, throws with the hash and the raw resultXdr string; falls back to
 * printing the raw base64 if XDR decoding fails.
 *
 * Returns { status: 'SUCCESS', result } on success.
 *
 * @param {string} txHash
 * @param {{ intervalMs?: number, deadlineMs?: number }} [opts]
 */
async function pollTransaction(txHash, opts = {}) {
  const intervalMs = opts.intervalMs ?? POLL_INTERVAL_MS;
  const deadlineMs = opts.deadlineMs ?? POLL_DEADLINE_MS;
  const deadline = Date.now() + deadlineMs;
  let lastStatus = 'NOT_FOUND';

  while (Date.now() < deadline) {
    // Raw JSON-RPC call: never touches the SDK's broken parser for tx metadata.
    const result = await rpcGetTransaction(txHash);
    lastStatus = result.status ?? 'NOT_FOUND';

    if (lastStatus === 'SUCCESS') {
      return { status: 'SUCCESS', result };
    }

    if (lastStatus === 'FAILED') {
      const rawXdr = result.resultXdr ?? null;
      let xdrDetail = rawXdr ?? '(no resultXdr)';
      if (rawXdr) {
        try {
          // Attempt a human-readable decode; fall back to raw base64 if SDK throws.
          const decoded = xdr.TransactionResult.fromXDR(rawXdr, 'base64');
          xdrDetail = decoded.result().switch().name;
        } catch {
          xdrDetail = rawXdr; // raw base64 fallback — do not rethrow
        }
      }
      throw new Error(`Transaction FAILED. Hash: ${txHash}. resultXdr: ${xdrDetail}`);
    }

    // NOT_FOUND, PENDING, or unknown: keep polling (non-terminal).
    await sleep(intervalMs);
  }

  throw new Error(
    `Transaction polling timed out after ${deadlineMs / 1000}s. ` +
      `Last status: ${lastStatus}. Hash: ${txHash}`,
  );
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Submit a transaction and poll to completion.
 * Returns the final raw result or throws on FAILED/TIMEOUT.
 *
 * pollTransaction now uses raw JSON-RPC and throws on FAILED or TIMEOUT,
 * so callers that want to read returnValue must use simulation, not this.
 *
 * @param {SorobanRpc.Server} server
 * @param {Transaction} tx  signed transaction envelope
 * @param {string} label    for log output
 */
async function submitAndPoll(server, tx, label) {
  log(`  Submitting ${label}…`);
  const sendResult = await server.sendTransaction(tx);

  if (sendResult.status === 'ERROR') {
    throw new Error(
      `sendTransaction ERROR for ${label}: ${JSON.stringify(sendResult.errorResult ?? sendResult)}`,
    );
  }
  if (sendResult.status === 'DUPLICATE') {
    throw new Error(`sendTransaction DUPLICATE for ${label} — sequence number collision`);
  }

  const txHash = sendResult.hash;
  log(`  Submitted ${label} → hash: ${txHash}`);
  log(`  Explorer: ${EXPLORER_BASE}/tx/${txHash}`);

  if (sendResult.status === 'TRY_AGAIN_LATER') {
    // Transient congestion; wait and retry once.
    log('  TRY_AGAIN_LATER — waiting 5 s and re-submitting…');
    await sleep(5_000);
    const retry = await server.sendTransaction(tx);
    if (retry.status === 'ERROR') {
      throw new Error(`Re-submit ERROR for ${label}: ${JSON.stringify(retry.errorResult ?? retry)}`);
    }
  }

  // pollTransaction uses raw JSON-RPC; throws on FAILED or timeout.
  const { status, result } = await pollTransaction(txHash);

  // status is always 'SUCCESS' here — FAILED and TIMEOUT already threw.
  log(`  ${label}: SUCCESS (hash: ${txHash})`);
  return { txHash, result };
}

// ---------------------------------------------------------------------------
// Account funding
// ---------------------------------------------------------------------------

async function fundAccount(publicKey) {
  const url = `${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`;
  const resp = await fetch(url);
  if (!resp.ok) {
    const body = await resp.text();
    throw new Error(`Friendbot failed for ${publicKey}: HTTP ${resp.status} — ${body}`);
  }
  return resp.json();
}

// ---------------------------------------------------------------------------
// WASM upload
// ---------------------------------------------------------------------------

async function uploadWasm(server, payerKeypair) {
  const wasm = readFileSync(WASM_PATH);
  log(`  Uploading WASM (${wasm.length} bytes)…`);

  const account = await server.getAccount(payerKeypair.publicKey());

  const uploadOp = Operation.uploadContractWasm({ wasm });
  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(uploadOp)
    .setTimeout(300)
    .build();

  // Simulate to get resources
  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`WASM upload simulation error: ${sim.error}`);
  }

  const assembled = SorobanRpc.assembleTransaction(tx, sim).build();
  assembled.sign(payerKeypair);

  const { txHash, result } = await submitAndPoll(server, assembled, 'WASM upload');

  // The raw poll result does not include a decoded returnValue (by design — the
  // SDK 13.3.0 parser is broken for current testnet metadata).  The WASM hash
  // is the SHA-256 of the uploaded WASM bytes, which the host always uses.
  // Compute it locally rather than reading it from the transaction result.
  const wasmHash = createHash('sha256').update(wasm).digest('hex');
  log(`  WASM upload confirmed (hash: ${txHash})`);
  log(`  WASM hash: ${wasmHash}`);
  return wasmHash;
}

// ---------------------------------------------------------------------------
// Contract deployment
// ---------------------------------------------------------------------------

async function deployContract(server, payerKeypair, wasmHash, constructorArgs) {
  const salt = randomBytes(32);
  log(`  Deploying contract (salt: ${salt.toString('hex')})…`);

  const account = await server.getAccount(payerKeypair.publicKey());

  // address must be an Address object (the deployer's account address)
  const deployerAddress = new Address(payerKeypair.publicKey());

  const deployOp = Operation.createCustomContract({
    wasmHash: Buffer.from(wasmHash, 'hex'),
    address: deployerAddress,
    salt,
    constructorArgs,
  });

  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(deployOp)
    .setTimeout(300)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`Deploy simulation error: ${sim.error}`);
  }

  const assembled = SorobanRpc.assembleTransaction(tx, sim).build();
  assembled.sign(payerKeypair);

  const { txHash: deployTxHash } = await submitAndPoll(server, assembled, 'contract deploy');

  // The SDK 13.3.0 parser cannot read current testnet transaction metadata, so
  // we cannot rely on the parsed returnValue from the transaction result.
  // Instead, derive the contract ID deterministically from the deployer address
  // and salt, which is exactly what the Soroban host does:
  //
  //   contractId = SHA-256(
  //     HashIdPreimage::contractId {
  //       network_id: SHA-256(passphrase),
  //       contract_id_preimage: contractId {
  //         from_address: { address: deployerAddress, salt: salt }
  //       }
  //     }
  //   )
  const networkId = hash(Buffer.from(TESTNET_PASSPHRASE));
  const preimageContractId = xdr.HashIdPreimage.envelopeTypeContractId(
    new xdr.HashIdPreimageContractId({
      networkId,
      contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
        new xdr.ContractIdPreimageFromAddress({
          address: xdr.ScAddress.scAddressTypeAccount(
            xdr.PublicKey.publicKeyTypeEd25519(
              StrKey.decodeEd25519PublicKey(payerKeypair.publicKey()),
            ),
          ),
          salt,
        }),
      ),
    }),
  );
  const contractIdBytes = hash(preimageContractId.toXDR());
  const contractId = StrKey.encodeContract(contractIdBytes);

  return { contractId, deployTxHash };
}

// ---------------------------------------------------------------------------
// Load contract spec from WASM custom section
//
// The SDK's contract.Spec() expects XDR ScSpecEntry[] not raw WASM bytes.
// We use WebAssembly.Module.customSections to extract the 'contractspecv0'
// section and parse it with @stellar/stellar-base's XdrReader.
// ---------------------------------------------------------------------------

/**
 * Parse the contractspecv0 custom section from WASM and return a Spec.
 * @param {Buffer} wasm
 * @returns {Promise<contract.Spec>}
 */
async function loadContractSpec(wasm) {
  const mod = await WebAssembly.compile(wasm);
  const sections = WebAssembly.Module.customSections(mod, 'contractspecv0');
  if (!sections || sections.length === 0) {
    throw new Error('contractspecv0 custom section not found in WASM');
  }
  const buffer = Buffer.from(sections[0]);
  // Import @stellar/stellar-base for XdrReader (a dependency of the SDK)
  const stellarBase = await import('@stellar/stellar-base');
  const cereal = stellarBase.cereal ?? stellarBase.default?.cereal;
  if (!cereal) {
    throw new Error('Could not find @stellar/stellar-base cereal module');
  }
  const reader = new cereal.XdrReader(buffer);
  const entries = [];
  while (!reader.eof) {
    entries.push(xdr.ScSpecEntry.read(reader));
  }
  if (entries.length === 0) {
    throw new Error('contractspecv0 section parsed to zero entries');
  }
  return new contract.Spec(entries);
}

/**
 * Build the signed auth entry credentials for a passkey-authorised call.
 *
 * @param {object} opts
 * @param {xdr.SorobanAuthorizationEntry} opts.entry  - auth entry from simulation
 * @param {number} opts.currentLedger                 - latest ledger sequence
 * @param {object} opts.keyPair                       - { privateKey, credentialIdBuf }
 * @param {number} opts.counter                       - WebAuthn counter to use
 * @returns {xdr.SorobanAuthorizationEntry}  signed entry
 */
async function signAuthEntry({ entry, currentLedger, keyPair, counter }) {
  const expirationLedger = currentLedger + EXPIRY_MARGIN;

  // Clone the entry and set the expiration ledger
  // The entry credentials must be of type sorobanCredentialsSourceAccount or
  // sorobanCredentialsAddress.  For custom accounts, it's sorobanCredentialsAddress.
  const credentials = entry.credentials();
  if (credentials.switch().name !== 'sorobanCredentialsAddress') {
    throw new Error(
      `Expected sorobanCredentialsAddress, got ${credentials.switch().name}`,
    );
  }

  const addrCreds = credentials.address();
  addrCreds.signatureExpirationLedger(expirationLedger);

  // Build the HashIdPreimage for envelopeTypeSorobanAuthorization:
  //   networkId (32 bytes SHA-256 of passphrase) | nonce (i64) | expirationLedger (u32) | invocation
  const nonce = addrCreds.nonce();

  const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
    new xdr.HashIdPreimageSorobanAuthorization({
      networkId: hash(Buffer.from(TESTNET_PASSPHRASE)),
      nonce,
      signatureExpirationLedger: expirationLedger,
      invocation: entry.rootInvocation(),
    }),
  );

  // The 32-byte payload is SHA-256(preimage XDR)
  const payloadBytes = createHash('sha256')
    .update(preimage.toXDR())
    .digest();

  // Build the WebAuthn structures
  const challenge = base64url(payloadBytes);
  const clientDataJson = buildClientDataJson({ challenge, origin: ALLOWED_ORIGIN });
  const authenticatorData = buildAuthenticatorData({ rpIdHash: RP_ID_HASH, counter });
  const signature = signAssertion({
    privateKey: keyPair.privateKey,
    authenticatorData,
    clientDataJson,
  });

  // Build the WebAuthnAssertion ScVal
  const assertionScVal = buildWebAuthnAssertionScVal({
    xdr,
    credentialId: keyPair.credentialIdBuf,
    authenticatorData,
    clientDataJson,
    signature,
  });

  // Set the signature into the credentials
  addrCreds.signature(assertionScVal);

  return entry;
}

// ---------------------------------------------------------------------------
// Build and submit a passkey-authorised contract call
// ---------------------------------------------------------------------------

/**
 * Build, simulate, sign with passkey, re-simulate (enforcing), and submit
 * a contract call that requires custom account auth.
 *
 * @param {object} opts
 * @param {SorobanRpc.Server} opts.server
 * @param {Keypair} opts.payerKeypair
 * @param {string} opts.contractId
 * @param {Spec} opts.spec
 * @param {string} opts.method
 * @param {any[]} opts.args
 * @param {object} opts.keyPair  - { privateKey, credentialIdBuf }
 * @param {number} opts.counter  - WebAuthn counter for this call
 * @param {string} opts.label
 */
async function callWithPasskeyAuth({
  server,
  payerKeypair,
  contractId,
  spec,
  method,
  args,
  keyPair,
  counter,
  label,
}) {
  const account = await server.getAccount(payerKeypair.publicKey());

  const invokeArgs = spec.funcArgsToScVals(method, args);
  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: method,
        args: invokeArgs,
      }),
    )
    .setTimeout(300)
    .build();

  // Step 1: simulate to get the auth entries
  const sim1 = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim1)) {
    throw new Error(`${label} simulation error: ${sim1.error}`);
  }
  const authEntries = getSimAuth(sim1);
  if (authEntries.length === 0) {
    // SDK 13.3.0: parsed success sims keep auth at sim.result.auth.
    throw new Error(
      `${label}: simulation returned no auth entries for method "${method}". ` +
        `sim.result present: ${sim1.result !== undefined}. ` +
        `(SDK 13.3.0 keeps the entries at sim.result.auth; a missing ` +
        `sim.result means the simulation produced no invocation result.)`,
    );
  }

  const latestLedger = sim1.latestLedger;

  // Step 2: sign the contract auth entry with the passkey
  const signedEntries = [];
  for (const entry of authEntries) {
    if (
      entry.credentials().switch().name === 'sorobanCredentialsAddress' &&
      entry
        .credentials()
        .address()
        .address()
        .switch()
        .name === 'scAddressTypeContract'
    ) {
      // This is the custom-account auth entry — sign with passkey
      const signed = await signAuthEntry({ entry, currentLedger: latestLedger, keyPair, counter });
      signedEntries.push(signed);
    } else {
      // Source-account auth or other — leave as-is
      signedEntries.push(entry);
    }
  }

  // Step 3: re-assemble with signed auth entries and re-simulate (enforcing)
  const assembled1 = SorobanRpc.assembleTransaction(tx, sim1);
  // Replace auth in the transaction
  const builtTx1 = assembled1.build();

  // We need to inject our signed auth entries into the soroban data
  // Build a new tx with the signed entries applied.
  const account2 = await server.getAccount(payerKeypair.publicKey());
  const tx2 = new TransactionBuilder(account2, {
    fee: '1000000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: method,
        args: invokeArgs,
      }),
    )
    .setTimeout(300)
    .build();

  // Clone original tx soroban data and inject signed auth
  const sim2Input = SorobanRpc.assembleTransaction(tx2, withSimAuth(sim1, signedEntries)).build();

  // Step 4: final simulate in enforcing mode (verify the auth works before submitting)
  const sim2 = await server.simulateTransaction(sim2Input);
  if (SorobanRpc.Api.isSimulationError(sim2)) {
    throw new Error(`${label} re-simulation (enforcing) error: ${sim2.error}`);
  }

  const finalTx = SorobanRpc.assembleTransaction(sim2Input, sim2).build();
  finalTx.sign(payerKeypair);

  return submitAndPoll(server, finalTx, label);
}

// ---------------------------------------------------------------------------
// Simulation-only rejection check (never reaches chain)
// ---------------------------------------------------------------------------

/**
 * Simulate a passkey-authorised call and expect a specific contract error code.
 *
 * The expected contract code MUST appear in extractContractErrorCodes(sim).codes.
 * A generic "Error(Auth, InvalidAction)" with no contract code is a failure, not a pass.
 * Returns { passed: true } if and only if the expected code is confirmed.
 */
async function expectSimulationError({
  server,
  payerKeypair,
  contractId,
  spec,
  method,
  args,
  keyPair,
  counter,
  label,
  expectedErrorCode,
}) {
  let account;
  try {
    account = await server.getAccount(payerKeypair.publicKey());
  } catch (e) {
    throw new Error(`${label}: getAccount failed: ${e.message}`);
  }

  const invokeArgs = spec.funcArgsToScVals(method, args);
  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: method,
        args: invokeArgs,
      }),
    )
    .setTimeout(300)
    .build();

  const sim1 = await server.simulateTransaction(tx);

  if (SorobanRpc.Api.isSimulationError(sim1)) {
    // The error came from the top-level contract function, not from __check_auth.
    // This is fine for some rejection checks (e.g., CredentialExists in initiate_recovery).
    debugDumpSim(label, sim1);
    const verdict = judgeRejection(sim1, expectedErrorCode, label);
    if (verdict.ok) {
      log(`    ${label}: rejected at simulation top-level — ${verdict.message}`);
      return { passed: true, codes: verdict.codes, texts: verdict.texts };
    }
    throw new Error(`${label}: simulation failed but code not confirmed: ${verdict.message}`);
  }

  // If we got auth entries, sign them (possibly with the wrong key/data) and re-simulate.
  const authEntries = getSimAuth(sim1);
  if (authEntries.length === 0) {
    throw new Error(
      `${label}: simulation returned no auth entries — cannot test rejection. ` +
        `Method: "${method}". sim.result present: ${sim1.result !== undefined}.`,
    );
  }

  const latestLedger = sim1.latestLedger;
  const signedEntries = [];

  for (const entry of authEntries) {
    if (
      entry.credentials().switch().name === 'sorobanCredentialsAddress' &&
      entry
        .credentials()
        .address()
        .address()
        .switch()
        .name === 'scAddressTypeContract'
    ) {
      const signed = await signAuthEntry({ entry, currentLedger: latestLedger, keyPair, counter });
      signedEntries.push(signed);
    } else {
      signedEntries.push(entry);
    }
  }

  const account2 = await server.getAccount(payerKeypair.publicKey());
  const tx2 = new TransactionBuilder(account2, {
    fee: '1000000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: method,
        args: invokeArgs,
      }),
    )
    .setTimeout(300)
    .build();

  const sim2Input = SorobanRpc.assembleTransaction(tx2, withSimAuth(sim1, signedEntries)).build();

  const sim2 = await server.simulateTransaction(sim2Input);

  if (!SorobanRpc.Api.isSimulationError(sim2)) {
    throw new Error(
      `${label}: expected simulation rejection (${AUTH_ERROR_NAMES.get(expectedErrorCode) ?? `#${expectedErrorCode}`}) but got SUCCESS.`,
    );
  }

  debugDumpSim(label, sim2);
  const verdict = judgeRejection(sim2, expectedErrorCode, label);
  if (!verdict.ok) {
    throw new Error(verdict.message);
  }

  log(`    ${label}: rejected in simulation (no transaction) — ${verdict.message}`);
  return { passed: true, codes: verdict.codes, texts: verdict.texts };
}

// ---------------------------------------------------------------------------
// Guardian-authorised call helper
// A guardian function (e.g. initiate_recovery) uses guardian.require_auth()
// which is standard Stellar account auth — the payer signs it.
// ---------------------------------------------------------------------------

async function callWithGuardianAuth({
  server,
  guardianKeypair,
  payerKeypair,
  contractId,
  spec,
  method,
  args,
  label,
}) {
  // The guardian signs as the SOURCE account of the transaction. This makes
  // `proposer.require_auth()` (a plain Stellar account auth) satisfied by the
  // envelope signature. The guardian is funded, so it can also pay the fee.
  const guardian = guardianKeypair ?? payerKeypair;
  const account = await server.getAccount(guardian.publicKey());
  const invokeArgs = spec.funcArgsToScVals(method, args);

  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: method,
        args: invokeArgs,
      }),
    )
    .setTimeout(300)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`${label} simulation error: ${sim.error}`);
  }

  const assembled = SorobanRpc.assembleTransaction(tx, sim).build();
  // The source account (the guardian) signs the envelope.
  assembled.sign(guardian);

  return submitAndPoll(server, assembled, label);
}

// ---------------------------------------------------------------------------
// Simple read call
// ---------------------------------------------------------------------------

async function readCall({ server, payerKeypair, contractId, spec, method, args }) {
  const account = await server.getAccount(payerKeypair.publicKey());
  const invokeArgs = spec.funcArgsToScVals(method, args);

  const tx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: method,
        args: invokeArgs,
      }),
    )
    .setTimeout(300)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`${method} read simulation error: ${sim.error}`);
  }

  // Parse the return value using the spec
  const retval = sim.result?.retval;
  if (retval === undefined) return null;
  return spec.funcResToNative(method, retval);
}

// ---------------------------------------------------------------------------
// Raw read call — bypasses the spec decoder, uses scValToNative directly.
//
// Use this for methods whose return type is Option<Struct> (e.g.
// get_pending_recovery_state).  The spec decoder throws
// "ScSpecType scSpecTypeOption was not map" when it encounters an Option
// wrapping a struct map.  scValToNative converts the XDR directly:
//   - scvU64        → BigInt
//   - scvBytes      → Buffer
//   - scvAddress    → string (StrKey-encoded)
//   - scvVec        → Array
//   - scvMap        → plain JS object (symbol keys become string property names)
//   - scvOption(None) → null
//
// Do not use this for get_counter, list_credentials, or get_allowed_origin —
// those already work via readCall/spec and must not be changed.
// ---------------------------------------------------------------------------

async function readContractRaw({ server, payerKeypair, contractId, spec, method, args }) {
  const account = await server.getAccount(payerKeypair.publicKey());
  const invokeArgs = spec.funcArgsToScVals(method, args);

  const tx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: method,
        args: invokeArgs,
      }),
    )
    .setTimeout(300)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`${method} raw read simulation error: ${sim.error}`);
  }

  const retval = sim.result?.retval;
  if (retval === undefined) return null;
  // decodeScValWith is the pure step exported from lib.mjs; scValToNative is
  // the SDK function imported at the top of this file.
  return decodeScValWith(retval, scValToNative);
}

// ---------------------------------------------------------------------------
// Guardian call that expects rejection
// ---------------------------------------------------------------------------

async function expectGuardianSimulationError({
  server,
  payerKeypair,
  contractId,
  spec,
  method,
  args,
  label,
  expectedErrorCode,
}) {
  const account = await server.getAccount(payerKeypair.publicKey());
  const invokeArgs = spec.funcArgsToScVals(method, args);

  const tx = new TransactionBuilder(account, {
    fee: '1000000',
    networkPassphrase: TESTNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: contractId,
        function: method,
        args: invokeArgs,
      }),
    )
    .setTimeout(300)
    .build();

  const sim = await server.simulateTransaction(tx);

  if (!SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(
      `${label}: expected simulation rejection (${AUTH_ERROR_NAMES.get(expectedErrorCode) ?? `#${expectedErrorCode}`}) but got SUCCESS`,
    );
  }

  debugDumpSim(label, sim);
  const verdict = judgeRejection(sim, expectedErrorCode, label);
  if (!verdict.ok) {
    throw new Error(verdict.message);
  }

  log(`    ${label}: rejected in simulation (no transaction) — ${verdict.message}`);
  return { passed: true, codes: verdict.codes, texts: verdict.texts };
}

// ---------------------------------------------------------------------------
// ScVal conversions for contract args
// ---------------------------------------------------------------------------

function scValBytes(buf) {
  return xdr.ScVal.scvBytes(buf);
}
function scValBytesN(buf) {
  return xdr.ScVal.scvBytes(buf);
}

// ---------------------------------------------------------------------------
// Main run
// ---------------------------------------------------------------------------

async function main() {
  initLog();
  const startTime = Date.now();
  const args = process.argv.slice(2);
  const isPreflightOnly = args.includes('--preflight');

  log('=================================================================');
  log('soroban-passkey-account testnet harness');
  log(`Started: ${new Date().toISOString()}`);
  log('=================================================================');

  // Always run preflight
  runPreflight();
  if (isPreflightOnly) {
    log('\nPreflight-only mode: exiting.');
    return;
  }

  // -------------------------------------------------------------------------
  // Safety check: forbidden contract IDs
  // -------------------------------------------------------------------------
  const forbiddenRaw = process.env.FORBIDDEN_CONTRACT_IDS;
  let forbiddenIds = [];
  if (forbiddenRaw) {
    forbiddenIds = forbiddenRaw
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    log(`\nSafety: FORBIDDEN_CONTRACT_IDS configured (${forbiddenIds.length} entry/entries)`);
  } else {
    log('\nSafety: FORBIDDEN_CONTRACT_IDS not set — forbidden ID check not configured');
  }

  // -------------------------------------------------------------------------
  // Generate fresh throwaway accounts and passkey pairs
  // -------------------------------------------------------------------------
  log('\n=== ACCOUNTS ===');

  const payerKeypair = Keypair.random();
  const guardianKeypair = Keypair.random();
  const guardian2Keypair = Keypair.random();

  log(`  Payer:     ${payerKeypair.publicKey()}`);
  log(`  Guardian1: ${guardianKeypair.publicKey()}`);
  log(`  Guardian2: ${guardian2Keypair.publicKey()}`);

  // P-256 passkey pairs (never written to disk)
  const kp1 = generateP256KeyPair();
  const kp2 = generateP256KeyPair();
  const kpRecovery = generateP256KeyPair();

  // Credential IDs: random 32-byte values
  const credId1 = randomBytes(32);
  const credId2 = randomBytes(32);
  // credId3 is used in P3 (counter=2 accepted step) so it is a known ID.
  // P9 removes both credId1 and credId3, leaving only credId2.
  const credId3 = randomBytes(32);
  const credIdRecovery = randomBytes(32);

  log(`  CredId1 (hex): ${credId1.toString('hex').slice(0, 20)}…`);
  log(`  CredId2 (hex): ${credId2.toString('hex').slice(0, 20)}…`);
  log(`  CredId3 (hex): ${credId3.toString('hex').slice(0, 20)}…`);
  log(`  CredIdRecovery (hex): ${credIdRecovery.toString('hex').slice(0, 20)}…`);
  log(`  PubKey1 (hex): ${kp1.publicKeyBytes.toString('hex').slice(0, 20)}…`);

  // -------------------------------------------------------------------------
  // Fund accounts via Friendbot
  // -------------------------------------------------------------------------
  log('\n=== FUNDING ===');
  log('  Funding payer, guardian1, guardian2 via Friendbot (parallel)…');

  await Promise.all([
    fundAccount(payerKeypair.publicKey()).then(() =>
      log(`  Funded: ${payerKeypair.publicKey()}`),
    ),
    fundAccount(guardianKeypair.publicKey()).then(() =>
      log(`  Funded: ${guardianKeypair.publicKey()}`),
    ),
    fundAccount(guardian2Keypair.publicKey()).then(() =>
      log(`  Funded: ${guardian2Keypair.publicKey()}`),
    ),
  ]);

  // -------------------------------------------------------------------------
  // Connect to RPC
  // -------------------------------------------------------------------------
  const server = new SorobanRpc.Server(TESTNET_RPC_URL, { allowHttp: false });

  // -------------------------------------------------------------------------
  // Upload WASM
  // -------------------------------------------------------------------------
  log('\n=== WASM UPLOAD ===');
  const wasmHash = await uploadWasm(server, payerKeypair);
  log(`  WASM explorer: ${EXPLORER_BASE}/contract?filter=wasm&hash=${wasmHash}`);

  // -------------------------------------------------------------------------
  // Deploy contract with constructor args
  // -------------------------------------------------------------------------
  log('\n=== DEPLOY ===');

  // Build constructor ScVals:
  //   credential_id: Bytes,  public_key: BytesN<65>,  allowed_origin: Bytes
  const constructorArgs = [
    scValBytes(credId1),
    scValBytesN(kp1.publicKeyBytes),
    scValBytes(Buffer.from(ALLOWED_ORIGIN, 'utf8')),
  ];

  const { contractId, deployTxHash } = await deployContract(
    server,
    payerKeypair,
    wasmHash,
    constructorArgs,
  );

  log(`\n  Contract ID:  ${contractId}`);
  log(`  Deploy tx:    ${deployTxHash}`);
  log(`  Explorer:     ${EXPLORER_BASE}/contract/${contractId}`);
  log(`  Deploy tx:    ${EXPLORER_BASE}/tx/${deployTxHash}`);

  // Safety: check against forbidden IDs
  if (forbiddenIds.length > 0) {
    const normalizedId = contractId.toLowerCase();
    for (const fid of forbiddenIds) {
      if (normalizedId === fid || normalizedId.endsWith(fid) || fid.endsWith(normalizedId)) {
        logErr(`\nSAFETY STOP: deployed contract ID ${contractId} matches a forbidden ID (${fid}).`);
        logErr('This run is halting. Check FORBIDDEN_CONTRACT_IDS and redeploy with a different salt.');
        process.exit(2);
      }
    }
  }

  // -------------------------------------------------------------------------
  // Load contract spec
  // -------------------------------------------------------------------------
  const wasm = readFileSync(WASM_PATH);
  const spec = await loadContractSpec(wasm);

  // Key pair objects for signing helpers
  const kp1Signer = { privateKey: kp1.privateKey, credentialIdBuf: credId1 };
  const kp2Signer = { privateKey: kp2.privateKey, credentialIdBuf: credId2 };

  // -------------------------------------------------------------------------
  // Run checks
  // -------------------------------------------------------------------------
  log('\n=== CHECKS ===');

  registerCheck('P1', 'Constructor state');
  registerCheck('P2', 'Passkey-authorised add_signer on-chain');
  registerCheck('P3', 'Counter replay rejected; counter 2 accepted');
  registerCheck('P4', 'Wrong origin rejected (OriginMismatch)');
  registerCheck('P5', 'Wrong key rejected (host secp256r1 verification failure)');
  registerCheck('P6', 'Wrong challenge rejected (ChallengeMismatch)');
  registerCheck('P7', 'Wrong type rejected (InvalidType)');
  registerCheck('P8', 'Unknown credential rejected (CredentialNotFound)');
  registerCheck('P9', 'Second credential authorises remove_signer');
  registerCheck('P10', 'Recovery on real ledger time');
  registerCheck('P11', 'Recovery cannot replace existing credential');

  // -----------------------------------------------------------------------
  // P1: Constructor check
  // -----------------------------------------------------------------------
  log('\n--- P1: Constructor state ---');
  try {
    const origin = await readCall({
      server,
      payerKeypair,
      contractId,
      spec,
      method: 'get_allowed_origin',
      args: {},
    });
    const creds = await readCall({
      server,
      payerKeypair,
      contractId,
      spec,
      method: 'list_credentials',
      args: {},
    });
    const counter0 = await readCall({
      server,
      payerKeypair,
      contractId,
      spec,
      method: 'get_counter',
      args: { credential_id: credId1 },
    });

    const originStr = Buffer.isBuffer(origin)
      ? origin.toString('utf8')
      : typeof origin === 'string'
      ? origin
      : Buffer.from(origin).toString('utf8');

    if (originStr !== ALLOWED_ORIGIN) {
      fail('P1', `origin mismatch: got "${originStr}", expected "${ALLOWED_ORIGIN}"`);
    } else if (!Array.isArray(creds) || creds.length !== 1) {
      fail('P1', `credential list length ${creds?.length}, expected 1`);
    } else if (counter0 !== 0) {
      fail('P1', `counter=${counter0}, expected 0`);
    } else {
      pass('P1', `origin="${originStr}", credentials=1, counter=0`);
    }
  } catch (e) {
    fail('P1', `exception: ${e.message}`);
  }

  // -----------------------------------------------------------------------
  // P2: Passkey-authorised add_signer on-chain
  // -----------------------------------------------------------------------
  log('\n--- P2: Passkey-authorised add_signer on-chain ---');
  let p2Passed = false;
  let p2TxHash = null;
  try {
    const { txHash } = await callWithPasskeyAuth({
      server,
      payerKeypair,
      contractId,
      spec,
      method: 'add_signer',
      args: {
        credential_id: credId2,
        public_key: kp2.publicKeyBytes,
      },
      keyPair: kp1Signer,
      counter: 1,
      label: 'P2 add_signer',
    });
    p2TxHash = txHash;

    // Verify post-state
    const creds = await readCall({
      server, payerKeypair, contractId, spec,
      method: 'list_credentials', args: {},
    });
    const counter1 = await readCall({
      server, payerKeypair, contractId, spec,
      method: 'get_counter', args: { credential_id: credId1 },
    });

    const credCount = Array.isArray(creds) ? creds.length : -1;
    if (credCount !== 2) {
      fail('P2', `expected 2 credentials, got ${credCount}`);
    } else if (counter1 !== 1) {
      fail('P2', `expected counter=1 for cred1, got ${counter1}`);
    } else {
      pass(
        'P2',
        `SUCCESS tx: ${txHash} — ${EXPLORER_BASE}/tx/${txHash} — credentials=2, counter=1`,
      );
      p2Passed = true;
    }
  } catch (e) {
    fail('P2', `exception: ${e.message}`);
  }

  // -----------------------------------------------------------------------
  // P3: Counter replay rejected; counter 2 accepted
  // -----------------------------------------------------------------------
  log('\n--- P3: Counter replay (counter=1 again) rejected; counter=2 accepted ---');
  // Tracks whether the counter=2 step (which registers credId3) completed.
  // P9 depends on credId3 being registered: it removes credId1 AND credId3.
  let p3CredId3Registered = false;
  if (!p2Passed) {
    skip('P3', 'P2 did not pass — cannot test counter replay');
  } else {
    try {
      // First: attempt replay with counter=1 (must reject: CounterNotIncreased = #3)
      // Confirmed by check_auth_counter_replay... tests in src/test.rs.
      await expectSimulationError({
        server,
        payerKeypair,
        contractId,
        spec,
        method: 'add_signer',
        args: { credential_id: randomBytes(32), public_key: kp2.publicKeyBytes },
        keyPair: kp1Signer,
        counter: 1, // replay — same as last used
        label: 'P3 replay counter=1',
        expectedErrorCode: 3, // CounterNotIncreased
      });

      // Second: counter=2 must be accepted.
      // NOTE: this step registers credId3 — P9 depends on it (P9 removes
      // credId1 and credId3, leaving only credId2). If this step fails,
      // P9 must be SKIPPED, not run (it would hit WasmVm/InvalidAction on
      // an unregistered credential).
      const { txHash } = await callWithPasskeyAuth({
        server,
        payerKeypair,
        contractId,
        spec,
        method: 'add_signer',
        args: { credential_id: credId3, public_key: kp2.publicKeyBytes },
        keyPair: kp1Signer,
        counter: 2,
        label: 'P3 counter=2',
      });
      p3CredId3Registered = true; // credId3 is now on-chain; P9 can clean it up

      const counter2 = await readCall({
        server, payerKeypair, contractId, spec,
        method: 'get_counter', args: { credential_id: credId1 },
      });

      if (counter2 !== 2) {
        fail('P3', `expected counter=2 after counter=2 call, got ${counter2}`);
      } else {
        pass('P3', `replay rejected (#3 CounterNotIncreased); counter=2 accepted (${txHash})`);
      }
    } catch (e) {
      fail('P3', `exception: ${e.message}`);
    }
  }

  // -----------------------------------------------------------------------
  // P4: Wrong origin rejected (OriginMismatch = #4)
  // -----------------------------------------------------------------------
  log('\n--- P4: Wrong origin rejected ---');
  if (!p2Passed) {
    skip('P4', 'P2 did not pass');
  } else {
    try {
      // Build a custom signer that uses the wrong origin in clientDataJson
      const wrongOriginSigner = {
        privateKey: kp1.privateKey,
        credentialIdBuf: credId1,
        // We'll override origin inside the sign step — handled by injecting a
        // custom signAuthEntry below.
      };

      // We need to inject a wrong-origin clientDataJSON. We override the
      // buildClientDataJson call by using a one-off approach: monkey-patch via
      // a wrapper that builds the assertion with the wrong origin.
      const wrongOriginSign = async ({ entry, currentLedger, keyPair, counter }) => {
        const expirationLedger = currentLedger + EXPIRY_MARGIN;
        const credentials = entry.credentials();
        const addrCreds = credentials.address();
        addrCreds.signatureExpirationLedger(expirationLedger);
        const nonce = addrCreds.nonce();

        const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
          new xdr.HashIdPreimageSorobanAuthorization({
            networkId: hash(Buffer.from(TESTNET_PASSPHRASE)),
            nonce,
            signatureExpirationLedger: expirationLedger,
            invocation: entry.rootInvocation(),
          }),
        );
        const payloadBytes = createHash('sha256').update(preimage.toXDR()).digest();
        const challenge = base64url(payloadBytes);
        // *** Wrong origin ***
        const clientDataJson = buildClientDataJson({
          challenge,
          origin: 'https://evil.example.com',
        });
        const authenticatorData = buildAuthenticatorData({ rpIdHash: RP_ID_HASH, counter });
        const signature = signAssertion({
          privateKey: keyPair.privateKey,
          authenticatorData,
          clientDataJson,
        });
        const assertionScVal = buildWebAuthnAssertionScVal({
          xdr,
          credentialId: keyPair.credentialIdBuf,
          authenticatorData,
          clientDataJson,
          signature,
        });
        addrCreds.signature(assertionScVal);
        return entry;
      };

      // Use expectSimulationError with a customSigner
      const account = await server.getAccount(payerKeypair.publicKey());
      const invokeArgs = spec.funcArgsToScVals('add_signer', {
        credential_id: randomBytes(32),
        public_key: kp2.publicKeyBytes,
      });
      const tx = new TransactionBuilder(account, {
        fee: '1000000',
        networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(
          Operation.invokeContractFunction({
            contract: contractId,
            function: 'add_signer',
            args: invokeArgs,
          }),
        )
        .setTimeout(300)
        .build();

      const sim1 = await server.simulateTransaction(tx);
      if (SorobanRpc.Api.isSimulationError(sim1)) {
        // sim failure before even signing — that's OK if it's not what we expect
        const errStr = sim1.error ?? '';
        // Could be a different error, let's check
        throw new Error(`P4: unexpected simulation error before signing: ${errStr.slice(0, 300)}`);
      }

      const latestLedger = sim1.latestLedger;
      const p4AuthEntries = getSimAuth(sim1);
      if (p4AuthEntries.length === 0) {
        throw new Error(
          'P4: simulation returned no auth entries for method "add_signer". ' +
            `sim.result present: ${sim1.result !== undefined}.`,
        );
      }
      const signedEntries = [];
      for (const entry of p4AuthEntries) {
        if (
          entry.credentials().switch().name === 'sorobanCredentialsAddress' &&
          entry.credentials().address().address().switch().name === 'scAddressTypeContract'
        ) {
          const signed = await wrongOriginSign({ entry, currentLedger: latestLedger, keyPair: kp1Signer, counter: 3 });
          signedEntries.push(signed);
        } else {
          signedEntries.push(entry);
        }
      }

      const account2 = await server.getAccount(payerKeypair.publicKey());
      const tx2 = new TransactionBuilder(account2, {
        fee: '1000000', networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(Operation.invokeContractFunction({
          contract: contractId, function: 'add_signer', args: invokeArgs,
        }))
        .setTimeout(300)
        .build();

      const sim2Input = SorobanRpc.assembleTransaction(tx2, withSimAuth(sim1, signedEntries)).build();

      const sim2 = await server.simulateTransaction(sim2Input);
      if (!SorobanRpc.Api.isSimulationError(sim2)) {
        fail('P4', 'expected rejection for wrong origin but simulation SUCCEEDED');
      } else {
        // Expected: OriginMismatch = #4 (confirmed by check_auth_wrong_origin_rejected in src/test.rs)
        debugDumpSim('P4', sim2);
        const verdict = judgeRejection(sim2, 4, 'P4');
        if (verdict.ok) {
          pass('P4', `OriginMismatch (#4) — rejected in simulation (no transaction)`);
        } else {
          fail('P4', verdict.message);
        }
      }
    } catch (e) {
      fail('P4', `exception: ${e.message}`);
    }
  }

  // -----------------------------------------------------------------------
  // P5: Wrong key (signature from a different key)
  // -----------------------------------------------------------------------
  log('\n--- P5: Wrong key rejected (host secp256r1 verification failure) ---');
  if (!p2Passed) {
    skip('P5', 'P2 did not pass');
  } else {
    try {
      // Use kp2's private key but claim credId1 (kp1's credential)
      const wrongKeySigner = { privateKey: kp2.privateKey, credentialIdBuf: credId1 };

      const account = await server.getAccount(payerKeypair.publicKey());
      const invokeArgs = spec.funcArgsToScVals('add_signer', {
        credential_id: randomBytes(32),
        public_key: kp2.publicKeyBytes,
      });
      const tx = new TransactionBuilder(account, {
        fee: '1000000', networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(Operation.invokeContractFunction({
          contract: contractId, function: 'add_signer', args: invokeArgs,
        }))
        .setTimeout(300)
        .build();

      const sim1 = await server.simulateTransaction(tx);
      if (SorobanRpc.Api.isSimulationError(sim1)) {
        throw new Error(`P5: unexpected simulation error before signing: ${sim1.error?.slice(0, 300)}`);
      }

      const p5AuthEntries = getSimAuth(sim1);
      if (p5AuthEntries.length === 0) {
        throw new Error(
          'P5: simulation returned no auth entries for method "add_signer". ' +
            `sim.result present: ${sim1.result !== undefined}.`,
        );
      }
      const signedEntries = [];
      for (const entry of p5AuthEntries) {
        if (
          entry.credentials().switch().name === 'sorobanCredentialsAddress' &&
          entry.credentials().address().address().switch().name === 'scAddressTypeContract'
        ) {
          const signed = await signAuthEntry({
            entry,
            currentLedger: sim1.latestLedger,
            keyPair: wrongKeySigner,
            counter: 3,
          });
          signedEntries.push(signed);
        } else {
          signedEntries.push(entry);
        }
      }

      const account2 = await server.getAccount(payerKeypair.publicKey());
      const tx2 = new TransactionBuilder(account2, {
        fee: '1000000', networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(Operation.invokeContractFunction({
          contract: contractId, function: 'add_signer', args: invokeArgs,
        }))
        .setTimeout(300)
        .build();

      const sim2Input = SorobanRpc.assembleTransaction(tx2, withSimAuth(sim1, signedEntries)).build();

      const sim2 = await server.simulateTransaction(sim2Input);
      if (!SorobanRpc.Api.isSimulationError(sim2)) {
        fail('P5', 'expected rejection for wrong key but simulation SUCCEEDED');
      } else {
        // The Soroban host's verify_sig_ecdsa_secp256r1 traps on a bad
        // signature — it does NOT return AccountError::InvalidSignature (#5).
        // The trap surfaces in diagnostic events as an ScError of type
        // sceCrypto.  P5 passes only when all three of the following hold:
        //   1. The simulation was rejected.
        //   2. At least one diagnostic event has an sceCrypto topic AND the
        //      data string contains "secp256r1".
        //   3. No contract error code (Error(Contract, #N)) is present —
        //      confirming that __check_auth never returned a typed error.
        debugDumpSim('P5', sim2);
        const cryptoResult = findCryptoFailure(sim2);
        const { codes } = extractContractErrorCodes(sim2);

        if (!cryptoResult.found) {
          // No crypto failure found in events — something else went wrong.
          const { texts } = extractContractErrorCodes(sim2);
          const eventSummary = texts.length > 0 ? texts.join(' | ') : '(no diagnostic events)';
          fail(
            'P5',
            `rejected but no host secp256r1 crypto failure found in diagnostic events. ` +
              `top-level error: "${String(sim2?.error ?? '').slice(0, 200)}". ` +
              `diagnostic events: ${eventSummary}`,
          );
        } else if (codes.length > 0) {
          // A contract error appeared — unexpected; some other typed error fired.
          const { texts } = extractContractErrorCodes(sim2);
          const eventSummary = texts.length > 0 ? texts.join(' | ') : '(no diagnostic events)';
          fail(
            'P5',
            `rejected with a contract error code (${describeCodes(codes)}) but expected ` +
              `only a host crypto trap — no contract code should appear. ` +
              `diagnostic events: ${eventSummary}`,
          );
        } else {
          pass(
            'P5',
            `Wrong key rejected — host traps with sceCrypto secp256r1 failure. ` +
              `The host's verify_sig_ecdsa_secp256r1 traps before __check_auth returns ` +
              `a typed error; AccountError::InvalidSignature (#5) is NOT returned. ` +
              `Crypto events: ${cryptoResult.texts.join(' | ')}`,
          );
        }
      }
    } catch (e) {
      fail('P5', `exception: ${e.message}`);
    }
  }

  // -----------------------------------------------------------------------
  // P6: Wrong challenge (ChallengeMismatch = #16)
  // -----------------------------------------------------------------------
  log('\n--- P6: Wrong challenge rejected ---');
  if (!p2Passed) {
    skip('P6', 'P2 did not pass');
  } else {
    try {
      // Build assertion with a wrong challenge (all-zero 32 bytes instead of real payload)
      const wrongChallengeFn = async ({ entry, currentLedger, keyPair, counter }) => {
        const expirationLedger = currentLedger + EXPIRY_MARGIN;
        const addrCreds = entry.credentials().address();
        addrCreds.signatureExpirationLedger(expirationLedger);
        const nonce = addrCreds.nonce();

        const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
          new xdr.HashIdPreimageSorobanAuthorization({
            networkId: hash(Buffer.from(TESTNET_PASSPHRASE)),
            nonce,
            signatureExpirationLedger: expirationLedger,
            invocation: entry.rootInvocation(),
          }),
        );
        const _realPayload = createHash('sha256').update(preimage.toXDR()).digest();
        // Use WRONG challenge: hash of some other data
        const wrongChallenge = base64url(createHash('sha256').update('wrong payload').digest());
        const clientDataJson = buildClientDataJson({ challenge: wrongChallenge, origin: ALLOWED_ORIGIN });
        const authenticatorData = buildAuthenticatorData({ rpIdHash: RP_ID_HASH, counter });
        const signature = signAssertion({ privateKey: keyPair.privateKey, authenticatorData, clientDataJson });
        const assertionScVal = buildWebAuthnAssertionScVal({
          xdr, credentialId: keyPair.credentialIdBuf, authenticatorData, clientDataJson, signature,
        });
        addrCreds.signature(assertionScVal);
        return entry;
      };

      const account = await server.getAccount(payerKeypair.publicKey());
      const invokeArgs = spec.funcArgsToScVals('add_signer', {
        credential_id: randomBytes(32),
        public_key: kp2.publicKeyBytes,
      });
      const tx = new TransactionBuilder(account, {
        fee: '1000000', networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(Operation.invokeContractFunction({
          contract: contractId, function: 'add_signer', args: invokeArgs,
        }))
        .setTimeout(300).build();

      const sim1 = await server.simulateTransaction(tx);
      if (SorobanRpc.Api.isSimulationError(sim1)) {
        throw new Error(`P6: sim error before signing: ${sim1.error?.slice(0, 300)}`);
      }

      const p6AuthEntries = getSimAuth(sim1);
      if (p6AuthEntries.length === 0) {
        throw new Error(
          'P6: simulation returned no auth entries for method "add_signer". ' +
            `sim.result present: ${sim1.result !== undefined}.`,
        );
      }
      const signedEntries = [];
      for (const entry of p6AuthEntries) {
        if (
          entry.credentials().switch().name === 'sorobanCredentialsAddress' &&
          entry.credentials().address().address().switch().name === 'scAddressTypeContract'
        ) {
          signedEntries.push(await wrongChallengeFn({ entry, currentLedger: sim1.latestLedger, keyPair: kp1Signer, counter: 3 }));
        } else { signedEntries.push(entry); }
      }

      const account2 = await server.getAccount(payerKeypair.publicKey());
      const tx2 = new TransactionBuilder(account2, {
        fee: '1000000', networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(Operation.invokeContractFunction({
          contract: contractId, function: 'add_signer', args: invokeArgs,
        }))
        .setTimeout(300).build();

      const sim2Input = SorobanRpc.assembleTransaction(tx2, withSimAuth(sim1, signedEntries)).build();
      const sim2 = await server.simulateTransaction(sim2Input);

      if (!SorobanRpc.Api.isSimulationError(sim2)) {
        fail('P6', 'expected ChallengeMismatch but simulation SUCCEEDED');
      } else {
        // Expected: ChallengeMismatch = #16 (confirmed by check_auth_wrong_challenge_rejected in src/test.rs)
        debugDumpSim('P6', sim2);
        const verdict = judgeRejection(sim2, 16, 'P6');
        if (verdict.ok) {
          pass('P6', `ChallengeMismatch (#16) — rejected in simulation (no transaction)`);
        } else {
          fail('P6', verdict.message);
        }
      }
    } catch (e) {
      fail('P6', `exception: ${e.message}`);
    }
  }

  // -----------------------------------------------------------------------
  // P7: Wrong type (webauthn.create) rejected (InvalidType = #17)
  // -----------------------------------------------------------------------
  log('\n--- P7: Wrong type (webauthn.create) rejected ---');
  if (!p2Passed) {
    skip('P7', 'P2 did not pass');
  } else {
    try {
      const wrongTypeFn = async ({ entry, currentLedger, keyPair, counter }) => {
        const expirationLedger = currentLedger + EXPIRY_MARGIN;
        const addrCreds = entry.credentials().address();
        addrCreds.signatureExpirationLedger(expirationLedger);
        const nonce = addrCreds.nonce();

        const preimage = xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
          new xdr.HashIdPreimageSorobanAuthorization({
            networkId: hash(Buffer.from(TESTNET_PASSPHRASE)),
            nonce,
            signatureExpirationLedger: expirationLedger,
            invocation: entry.rootInvocation(),
          }),
        );
        const payloadBytes = createHash('sha256').update(preimage.toXDR()).digest();
        const challenge = base64url(payloadBytes);
        // *** Wrong type ***
        const clientDataJson = buildClientDataJson({ challenge, origin: ALLOWED_ORIGIN, type: 'webauthn.create' });
        const authenticatorData = buildAuthenticatorData({ rpIdHash: RP_ID_HASH, counter });
        const signature = signAssertion({ privateKey: keyPair.privateKey, authenticatorData, clientDataJson });
        const assertionScVal = buildWebAuthnAssertionScVal({
          xdr, credentialId: keyPair.credentialIdBuf, authenticatorData, clientDataJson, signature,
        });
        addrCreds.signature(assertionScVal);
        return entry;
      };

      const account = await server.getAccount(payerKeypair.publicKey());
      const invokeArgs = spec.funcArgsToScVals('add_signer', {
        credential_id: randomBytes(32),
        public_key: kp2.publicKeyBytes,
      });
      const tx = new TransactionBuilder(account, {
        fee: '1000000', networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(Operation.invokeContractFunction({
          contract: contractId, function: 'add_signer', args: invokeArgs,
        }))
        .setTimeout(300).build();

      const sim1 = await server.simulateTransaction(tx);
      if (SorobanRpc.Api.isSimulationError(sim1)) {
        throw new Error(`P7: sim error before signing: ${sim1.error?.slice(0, 300)}`);
      }

      const p7AuthEntries = getSimAuth(sim1);
      if (p7AuthEntries.length === 0) {
        throw new Error(
          'P7: simulation returned no auth entries for method "add_signer". ' +
            `sim.result present: ${sim1.result !== undefined}.`,
        );
      }
      const signedEntries = [];
      for (const entry of p7AuthEntries) {
        if (
          entry.credentials().switch().name === 'sorobanCredentialsAddress' &&
          entry.credentials().address().address().switch().name === 'scAddressTypeContract'
        ) {
          signedEntries.push(await wrongTypeFn({ entry, currentLedger: sim1.latestLedger, keyPair: kp1Signer, counter: 3 }));
        } else { signedEntries.push(entry); }
      }

      const account2 = await server.getAccount(payerKeypair.publicKey());
      const tx2 = new TransactionBuilder(account2, {
        fee: '1000000', networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(Operation.invokeContractFunction({
          contract: contractId, function: 'add_signer', args: invokeArgs,
        }))
        .setTimeout(300).build();

      const sim2Input = SorobanRpc.assembleTransaction(tx2, withSimAuth(sim1, signedEntries)).build();
      const sim2 = await server.simulateTransaction(sim2Input);

      if (!SorobanRpc.Api.isSimulationError(sim2)) {
        fail('P7', 'expected InvalidType but simulation SUCCEEDED');
      } else {
        // Expected: InvalidType = #17 (confirmed by check_auth_wrong_type_rejected in src/test.rs)
        debugDumpSim('P7', sim2);
        const verdict = judgeRejection(sim2, 17, 'P7');
        if (verdict.ok) {
          pass('P7', `InvalidType (#17) — rejected in simulation (no transaction)`);
        } else {
          fail('P7', verdict.message);
        }
      }
    } catch (e) {
      fail('P7', `exception: ${e.message}`);
    }
  }

  // -----------------------------------------------------------------------
  // P8: Unknown credential id rejected (CredentialNotFound = #2)
  // -----------------------------------------------------------------------
  log('\n--- P8: Unknown credential id rejected ---');
  if (!p2Passed) {
    skip('P8', 'P2 did not pass');
  } else {
    try {
      const unknownCredId = randomBytes(32);
      const unknownSigner = { privateKey: kp1.privateKey, credentialIdBuf: unknownCredId };

      const account = await server.getAccount(payerKeypair.publicKey());
      const invokeArgs = spec.funcArgsToScVals('add_signer', {
        credential_id: randomBytes(32),
        public_key: kp2.publicKeyBytes,
      });
      const tx = new TransactionBuilder(account, {
        fee: '1000000', networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(Operation.invokeContractFunction({
          contract: contractId, function: 'add_signer', args: invokeArgs,
        }))
        .setTimeout(300).build();

      const sim1 = await server.simulateTransaction(tx);
      if (SorobanRpc.Api.isSimulationError(sim1)) {
        throw new Error(`P8: sim error before signing: ${sim1.error?.slice(0, 300)}`);
      }

      const p8AuthEntries = getSimAuth(sim1);
      if (p8AuthEntries.length === 0) {
        throw new Error(
          'P8: simulation returned no auth entries for method "add_signer". ' +
            `sim.result present: ${sim1.result !== undefined}.`,
        );
      }
      const signedEntries = [];
      for (const entry of p8AuthEntries) {
        if (
          entry.credentials().switch().name === 'sorobanCredentialsAddress' &&
          entry.credentials().address().address().switch().name === 'scAddressTypeContract'
        ) {
          signedEntries.push(await signAuthEntry({
            entry, currentLedger: sim1.latestLedger, keyPair: unknownSigner, counter: 3,
          }));
        } else { signedEntries.push(entry); }
      }

      const account2 = await server.getAccount(payerKeypair.publicKey());
      const tx2 = new TransactionBuilder(account2, {
        fee: '1000000', networkPassphrase: TESTNET_PASSPHRASE,
      })
        .addOperation(Operation.invokeContractFunction({
          contract: contractId, function: 'add_signer', args: invokeArgs,
        }))
        .setTimeout(300).build();

      const sim2Input = SorobanRpc.assembleTransaction(tx2, withSimAuth(sim1, signedEntries)).build();
      const sim2 = await server.simulateTransaction(sim2Input);

      if (!SorobanRpc.Api.isSimulationError(sim2)) {
        fail('P8', 'expected CredentialNotFound but simulation SUCCEEDED');
      } else {
        // Expected: CredentialNotFound = #2 (confirmed by check_auth_unknown_credential_rejected in src/test.rs)
        debugDumpSim('P8', sim2);
        const verdict = judgeRejection(sim2, 2, 'P8');
        if (verdict.ok) {
          pass('P8', `CredentialNotFound (#2) — rejected in simulation (no transaction)`);
        } else {
          fail('P8', verdict.message);
        }
      }
    } catch (e) {
      fail('P8', `exception: ${e.message}`);
    }
  }

  // -----------------------------------------------------------------------
  // P9: Second credential authorises remove_signer
  // -----------------------------------------------------------------------
  log('\n--- P9: Second credential authorises remove_signer ---');
  let p9Passed = false;
  if (!p2Passed) {
    skip('P9', 'P2 did not pass — credId2 not registered');
  } else if (!p3CredId3Registered) {
    // Knock-on guard: P3's counter=2 step registers credId3; without it,
    // remove_signer(credId3) would fail with a confusing WasmVm/InvalidAction
    // error (unregistered credential), and the account could be left with no
    // signers.  P9 depends on P3 having registered credId3.
    skip('P9', 'P3 did not register credId3 — cannot remove it');
  } else {
    try {
      // After P2: list = [credId1, credId2]
      // After P3: list = [credId1, credId2, credId3]  (credId3 added by P3 counter=2 step)
      // P4-P8 are simulation-only rejections; list unchanged.
      // P9 removes credId1 (kp2 counter=1) and credId3 (kp2 counter=2), leaving [credId2].
      const { txHash: txHash1 } = await callWithPasskeyAuth({
        server,
        payerKeypair,
        contractId,
        spec,
        method: 'remove_signer',
        args: { credential_id: credId1 },
        keyPair: kp2Signer,
        counter: 1,
        label: 'P9 remove_signer(credId1) via kp2',
      });

      const { txHash: txHash2 } = await callWithPasskeyAuth({
        server,
        payerKeypair,
        contractId,
        spec,
        method: 'remove_signer',
        args: { credential_id: credId3 },
        keyPair: kp2Signer,
        counter: 2,
        label: 'P9 remove_signer(credId3) via kp2',
      });

      const creds = await readCall({
        server, payerKeypair, contractId, spec,
        method: 'list_credentials', args: {},
      });

      const credCount = Array.isArray(creds) ? creds.length : -1;
      if (credCount !== 1) {
        fail('P9', `expected 1 credential after remove, got ${credCount}`);
      } else {
        pass('P9', `SUCCESS txs: ${txHash1}, ${txHash2} — credentials=1`);
        p9Passed = true;
      }
    } catch (e) {
      fail('P9', `exception: ${e.message}`);
    }
  }

  // -----------------------------------------------------------------------
  // P10: Recovery on real ledger time
  // -----------------------------------------------------------------------
  log('\n--- P10: Recovery on real ledger time ---');
  if (!p9Passed) {
    skip('P10', 'P9 did not pass — cannot test recovery safely');
  } else {
    try {
      // Step 1: add_guardian via passkey (kp2, counter=3 — kp2's stored counter is 2 after P9)
      await callWithPasskeyAuth({
        server,
        payerKeypair,
        contractId,
        spec,
        method: 'add_guardian',
        args: { guardian: guardianKeypair.publicKey() },
        keyPair: kp2Signer,
        counter: 3,
        label: 'P10 add_guardian',
      });

      // Step 2: set_recovery_timelock to 60 seconds (kp2, counter=4)
      await callWithPasskeyAuth({
        server,
        payerKeypair,
        contractId,
        spec,
        method: 'set_recovery_timelock',
        args: { seconds: BigInt(60) },
        keyPair: kp2Signer,
        counter: 4,
        label: 'P10 set_recovery_timelock',
      });

      // Step 3: initiate_recovery (guardian calls, standard Stellar account auth)
      await callWithGuardianAuth({
        server,
        guardianKeypair,
        payerKeypair,
        contractId,
        spec,
        method: 'initiate_recovery',
        args: {
          proposer: guardianKeypair.publicKey(),
          new_credential_id: credIdRecovery,
          new_public_key: kpRecovery.publicKeyBytes,
        },
        label: 'P10 initiate_recovery',
      });

      // Step 4: execute_recovery immediately — must fail (TimelockNotElapsed = #14)
      await expectGuardianSimulationError({
        server,
        payerKeypair,
        contractId,
        spec,
        method: 'execute_recovery',
        args: {},
        label: 'P10 execute_recovery (too early)',
        expectedErrorCode: 14, // TimelockNotElapsed
      });
      log('    P10: execute_recovery immediately rejected with TimelockNotElapsed (#14) ✓');

      // Step 5: wait for the timelock to elapse.
      // Poll ledger close time until > initiated_at + 60s.
      log('    P10: waiting for 60-second timelock to elapse (polling ledger time)…');
      // Use readContractRaw to avoid the SDK spec decoder bug where
      // spec.funcResToNative throws "ScSpecType scSpecTypeOption was not map"
      // on Option<RecoveryRequest>.  scValToNative returns the struct as a
      // plain JS object with these field types:
      //   initiated_at      → BigInt  (u64 in Rust)
      //   new_credential_id → Buffer  (Bytes in Rust)
      //   new_public_key    → Buffer  (BytesN<65> in Rust)
      //   proposer          → string  (Address, StrKey-encoded)
      //   approvals         → string[] (Vec<Address>)
      const recoveryState = await readContractRaw({
        server, payerKeypair, contractId, spec,
        method: 'get_pending_recovery_state', args: {},
      });
      // initiated_at is a BigInt (scValToNative converts scvU64 → BigInt).
      // Convert to Number for arithmetic; safe because Unix timestamps fit in
      // a 53-bit JS integer (they won't exceed 2^53 until year 285428).
      const initiatedAtRaw = recoveryState?.initiated_at;
      if (initiatedAtRaw === undefined || initiatedAtRaw === null) {
        throw new Error(
          `P10: could not read initiated_at from pending recovery state. ` +
            `recoveryState keys: ${Object.keys(recoveryState ?? {}).join(', ')}`,
        );
      }
      const initiatedAtN = Number(initiatedAtRaw); // BigInt → number
      const timelockEnd = initiatedAtN + 60;

      let elapsed = false;
      const p10Deadline = Date.now() + 180_000; // 3 minutes max
      while (Date.now() < p10Deadline) {
        const ledger = await server.getLatestLedger();
        const nowOnChain = ledger.closeTime ?? ledger.closedAt;
        const closeTimeN = typeof nowOnChain === 'number' ? nowOnChain : Number(nowOnChain);
        log(`    P10: ledger close time = ${closeTimeN}, timelock end = ${timelockEnd}`);
        if (closeTimeN >= timelockEnd) {
          elapsed = true;
          break;
        }
        await sleep(5_000);
      }

      if (!elapsed) {
        fail('P10', 'timelock did not elapse within 3 minutes');
      } else {
        // Step 6: execute_recovery must succeed
        // execute_recovery has no require_auth — anyone can call it once conditions are met.
        const { txHash } = await callWithGuardianAuth({
          server,
          guardianKeypair: payerKeypair,
          payerKeypair,
          contractId,
          spec,
          method: 'execute_recovery',
          args: {},
          label: 'P10 execute_recovery (after timelock)',
        });

        const creds = await readCall({
          server, payerKeypair, contractId, spec,
          method: 'list_credentials', args: {},
        });

        // credIdRecovery should be in the list
        const credList = Array.isArray(creds) ? creds : [];
        const hasRecovery = credList.some((c) => {
          const b = Buffer.isBuffer(c) ? c : Buffer.from(c);
          return b.toString('hex') === credIdRecovery.toString('hex');
        });

        if (!hasRecovery) {
          fail('P10', `execute_recovery succeeded but credIdRecovery not in list (found ${credList.length} creds)`);
        } else {
          pass('P10', `SUCCESS tx: ${txHash} — ${EXPLORER_BASE}/tx/${txHash} — recovery credential added`);
        }
      }
    } catch (e) {
      fail('P10', `exception: ${e.message}`);
    }
  }

  // -----------------------------------------------------------------------
  // P11: Recovery cannot replace existing credential (CredentialExists = #18)
  // -----------------------------------------------------------------------
  log('\n--- P11: Recovery cannot replace existing credential ---');
  if (!p9Passed) {
    skip('P11', 'P9 did not pass — skipping');
  } else {
    try {
      // credId2 is still registered; try to initiate a recovery with it as the target.
      // The guardian must already be configured (from P10 if it ran).
      // If P10 passed, there is a guardian. If P10 was skipped/failed, we cannot test this.
      const p10Check = _checks.find((x) => x.id === 'P10');
      if (!p10Check || p10Check.status !== 'PASS') {
        skip('P11', 'P10 did not pass — guardian may not be configured');
      } else {
        await expectGuardianSimulationError({
          server,
          payerKeypair,
          contractId,
          spec,
          method: 'initiate_recovery',
          args: {
            proposer: guardianKeypair.publicKey(),
            new_credential_id: credId2, // already registered
            new_public_key: kp2.publicKeyBytes,
          },
          label: 'P11 initiate_recovery with existing credId2',
          expectedErrorCode: 18, // CredentialExists
        });
        pass('P11', `CredentialExists (#18) — rejected in simulation (no transaction)`);
      }
    } catch (e) {
      fail('P11', `exception: ${e.message}`);
    }
  }

  // -------------------------------------------------------------------------
  // Final summary
  // -------------------------------------------------------------------------
  const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);
  log('\n=================================================================');
  log('SUMMARY');
  log('=================================================================');
  log(`  Contract ID:  ${contractId}`);
  log(`  Explorer:     ${EXPLORER_BASE}/contract/${contractId}`);
  log(`  Elapsed:      ${elapsed}s`);
  log('');
  log('  ID   Status    Detail');
  log('  ---  --------  ------');

  let anyFail = false;
  for (const c of _checks) {
    const pad = c.status.padEnd(8);
    const detail = c.detail ? truncateMessage(c.detail, TABLE_LIMIT) : '';
    log(`  ${c.id}   ${pad}  ${detail}`);
    if (c.status === 'FAIL') anyFail = true;
  }

  log('');
  if (anyFail) {
    log('RESULT: FAIL — one or more checks failed. See output above.');
    process.exitCode = 1;
  } else {
    log('RESULT: ALL CHECKS PASSED');
  }

  log('\nFull output written to: ' + LOG_PATH);
  if (_logStream) _logStream.end();
}

main().catch((err) => {
  logErr('\nFATAL ERROR:', err.message);
  if (err.stack) logErr(err.stack);
  process.exit(1);
});
