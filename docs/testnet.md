# Testnet harness

## What it does

The harness in `testnet/` deploys the `soroban-passkey-account` contract fresh on every run to Stellar testnet and exercises the full on-chain path with real P-256 signatures produced by a software key (not a hardware authenticator or browser).

**The harness signs with a software P-256 key, not a real device or browser.** Real WebAuthn authenticators are not involved. The harness is a correctness and integration test for the contract, not a security audit of a user-facing application.

### Checks (P1–P11)

| ID  | What it verifies |
|-----|-----------------|
| P1  | Constructor: `get_allowed_origin` returns the configured origin, `list_credentials` has exactly one credential, counter is 0. |
| P2  | Passkey-authorised `add_signer` on-chain: a real assertion is accepted, `list_credentials` grows to 2, `get_counter(credId1)` becomes 1. This is the primary evidence that `__check_auth` works on-chain (including the counter storage write inside `__check_auth`). |
| P3  | Counter replay: re-using counter=1 is rejected with `CounterNotIncreased (#3)`; counter=2 is accepted and stored. |
| P4  | Wrong origin in `clientDataJSON` is rejected with `OriginMismatch (#4)`. Rejected in simulation; no transaction reaches the chain. |
| P5  | Signature from a different key is rejected. The Soroban host's `verify_sig_ecdsa_secp256r1` traps with an `sceCrypto` error; `AccountError::InvalidSignature` (#5) is never returned. The check asserts the host crypto trap is present in the diagnostic events and that no contract error code appears. Rejected in simulation. |
| P6  | Wrong challenge (challenge does not match the signature payload) is rejected with `ChallengeMismatch (#16)`. Rejected in simulation. |
| P7  | Wrong `type` field (`"webauthn.create"`) is rejected with `InvalidType (#17)`. Rejected in simulation. |
| P8  | Unknown credential id is rejected with `CredentialNotFound (#2)`. Rejected in simulation. |
| P9  | The second credential authorises `remove_signer` calls that remove two credentials, leaving only one. |
| P10 | Full recovery on real ledger time: guardian added, 60-second timelock set, recovery initiated, early `execute_recovery` rejected with `TimelockNotElapsed (#14)`, harness polls ledger close time (not wall clock), then `execute_recovery` succeeds once the timelock elapses. |
| P11 | `initiate_recovery` with an already-registered credential id is rejected with `CredentialExists (#18)`. Rejected in simulation. |

### What is NOT covered

- Mainnet deployment.
- Real hardware authenticators (FIDO2 keys, Touch ID, Face ID).
- Real browsers, WebAuthn APIs, or RP servers.
- `rpIdHash` and user-presence/user-verification flags (the contract does not check them).
- Load, concurrent access, or performance.
- Security audit or formal verification.
- Storage archival behaviour under real network TTL pressure.

---

## Prerequisites

```
Node.js >= 20
Rust toolchain as pinned in rust-toolchain.toml
cargo build --target wasm32v1-none --release --locked   # builds the WASM
npm ci (run once inside testnet/)
```

The harness requires a live connection to Stellar testnet:
- RPC: `https://soroban-testnet.stellar.org`
- Friendbot: `https://friendbot.stellar.org`

---

## Exact commands to run

```sh
# 1. Build the WASM (from the repo root):
source ~/.cargo/env   # if cargo is not on your PATH
cargo build --target wasm32v1-none --release --locked

# 2. Install harness dependencies (first run only):
cd testnet && npm ci

# 3. Run offline tests (no network required):
node --test test/*.mjs

# 4. Offline preflight check:
node run.mjs --preflight

# 5. Full live run (requires testnet access):
node run.mjs
```

From the repo root, the equivalent is:
```sh
cargo build --target wasm32v1-none --release --locked
cd testnet && npm ci && node run.mjs
```

The full console output is also written to `testnet/last-run.txt` (git-ignored).

---

## How the assertion is built and signed

Each call to a contract function that uses `env.current_contract_address().require_auth()` requires a `WebAuthnAssertion` to be supplied in the Soroban authorisation entry. The harness builds this in four steps:

### Step 1 — Obtain the signature payload

The harness simulates the transaction to obtain the Soroban `SorobanAuthorizationEntry`. From the entry's credentials it reads:
- `nonce` (i64 assigned by the host per simulation)
- sets `signatureExpirationLedger = latestLedger + 100`

It then builds the `HashIdPreimage` for `envelopeTypeSorobanAuthorization`:

```
HashIdPreimage {
  networkId:               SHA-256(TESTNET_PASSPHRASE),
  nonce:                   <from credentials>,
  signatureExpirationLedger: <latestLedger + 100>,
  invocation:              <rootInvocation from auth entry>,
}
```

The 32-byte `signature_payload` is `SHA-256(preimage.toXDR())`.

This is exactly what the Soroban host passes to `__check_auth` as the `signature_payload` argument.

### Step 2 — Build `clientDataJSON`

```json
{"type":"webauthn.get","challenge":"<base64url(signature_payload)>","origin":"https://passkey-testnet.example.com","crossOrigin":false}
```

Field order is fixed (type → challenge → origin → crossOrigin). This matches what browsers produce and what the contract's byte-scanner in `verify_challenge_in_client_data_json` expects.

### Step 3 — Build `authenticatorData`

A 37-byte buffer:
- bytes 0–31: 32 zero bytes (fake rpIdHash — the contract does not check it)
- byte 32: `0x05` (user-present bit 0 and user-verified bit 2)
- bytes 33–36: big-endian counter (uint32)

The counter starts at 1 for the first real call and increments. The contract enforces `asserted > stored`; re-using a counter value is rejected with `CounterNotIncreased`.

### Step 4 — Sign and normalise

The signed message is `authenticatorData || SHA-256(clientDataJSON)`. The harness computes `SHA-256(signed_message)` (a 32-byte digest) and signs it with the P-256 private key using Node's `crypto.createSign('SHA256')`.

The resulting DER signature is converted to raw 64-byte `r || s`. If `s > n/2` (high-S), `s` is replaced with `n - s` (low-S normalisation). The Soroban host's `secp256r1_verify` requires low-S form.

The 64-byte `r || s` is placed in `WebAuthnAssertion.signature`.

This construction is verified to match the Rust test helper `P256TestKey::make_assertion` in `src/test.rs`; the cross-check test in `testnet/test/helpers.mjs` asserts the same signed message structure.

### ScVal layout

`WebAuthnAssertion` is encoded as an `ScMap` with `ScSymbol` keys in lexicographic order (required by Soroban):

| Key (lexicographic order) | Value type |
|--------------------------|-----------|
| `authenticator_data`     | `Bytes`   |
| `client_data_json`       | `Bytes`   |
| `credential_id`          | `Bytes`   |
| `signature`              | `Bytes` (64 bytes, `BytesN<64>` in contract) |

---

## Expected output format

```
=================================================================
soroban-passkey-account testnet harness
Started: 2026-11-28T10:00:00.000Z
=================================================================
=== PREFLIGHT ===
  OK: Node.js 24.x.x
  OK: WASM found at ...
  ...
PREFLIGHT: all checks passed

=== ACCOUNTS ===
  Payer:     G...
  Guardian1: G...
  ...

=== WASM UPLOAD ===
  Uploading WASM (36243 bytes)…
  Submitted WASM upload → hash: <64-char hash>
  Explorer: https://stellar.expert/explorer/testnet/tx/<hash>
  WASM hash: <64-char hex>

=== DEPLOY ===
  Deploying contract (salt: ...)…
  ...
  Contract ID:  C...
  Explorer:     https://stellar.expert/explorer/testnet/contract/C...

=== CHECKS ===
  P1: PASS — origin="https://passkey-testnet.example.com", credentials=1, counter=0
  P2: PASS — SUCCESS tx: <64-char hash> — https://stellar.expert/explorer/testnet/tx/...
  ...
  P11: PASS — CredentialExists (#18) — rejected in simulation (no transaction)

=================================================================
SUMMARY
=================================================================
  Contract ID:  C...
  WASM hash:    <64-char hex>
  ...
  P1   PASS      ...
  P2   PASS      ...
  ...
RESULT: ALL CHECKS PASSED
```

If a check fails, the script exits non-zero and prints `RESULT: FAIL`.

---

## What a failure means

- `FAIL — exception: ...`: an unexpected JavaScript or SDK error; check the stack trace.
- `FAIL — expected CredentialNotFound but simulation SUCCEEDED`: the contract did not reject a bad assertion; possible regression in `__check_auth`.
- `FAIL — unexpected error: ...`: the rejection happened but with a different error code than expected; the error codes in `AccountError` in `src/types.rs` may have changed.
- `SKIPPED`: a check was skipped because a preceding check did not pass. Skipped is never a pass.
- `PREFLIGHT: FAILED`: WASM not built, Node.js too old, or SDK not installed.

---

## Safety

The harness generates fresh throwaway Stellar accounts via `Keypair.random()` and funds them through Friendbot. These accounts are discarded after the run. Private keys are never written to disk or printed.

The optional environment variable `FORBIDDEN_CONTRACT_IDS` (comma-separated StrKey contract IDs) causes the run to halt if the freshly-deployed contract ID matches any entry. This prevents the harness from accidentally re-testing a fixed contract from a previous run. If the variable is not set, the check is skipped with a printed notice.

---

## Findings — first live run stopped at WASM upload (SDK metadata parse failure)

The first live run stopped immediately after the WASM upload transaction was submitted:

```
Submitted WASM upload → hash: a213fe8d…d0a8
FATAL ERROR: Bad union switch: 4
    at ChildUnion.armForSwitch (@stellar/js-xdr/lib/xdr.js:1753)
    at parseTransactionInfo (@stellar/stellar-sdk/lib/rpc/parsers.js:37)
    at pollTransaction (run.mjs)
```

The pinned SDK (13.3.0) cannot parse the transaction metadata that the current Stellar testnet returns: `server.getTransaction()` throws `Bad union switch: 4` while decoding `resultMetaXdr` through `parseTransactionInfo`. The transaction itself had been submitted; the harness died only when it tried to read the status.

What changed in the harness as a result:

- **Status polling** now goes through a raw JSON-RPC `getTransaction` POST (`rpcGetTransaction`), which returns the raw JSON `result` (status, ledger, createdAt, `resultXdr` string) without ever decoding `resultMetaXdr`, `envelopeXdr` or `resultXdr` in the polling path. `NOT_FOUND` and `PENDING` are non-terminal and keep polling; `SUCCESS` and `FAILED` terminate.
- **Contract state** (`list_credentials`, `get_counter`, `get_allowed_origin`, `get_pending_recovery_state`) is read through read-only `simulateTransaction` calls, which do not use the failing parser.
- **The deployed contract ID** is derived deterministically (deployer address plus salt, per the Soroban contract-ID preimage), not from the parsed transaction result.
- **The WASM hash** is computed locally as SHA-256 of the uploaded bytes, not from a parsed `returnValue`.
- The other SDK RPC calls used by the harness (`sendTransaction`, `simulateTransaction`, `getLatestLedger`, `getLedgerEntries`, `getAccount`) do not parse transaction metadata and are unaffected; `getLedgerEntries` is not used in the harness.
- **The SDK stays pinned at 13.3.0** (upgrading it is deferred; the raw-RPC path removes the dependency on the broken parser).

Unit tests for `pollTransaction` and `rpcGetTransaction` (with an injected fake `fetch`, injectable deadline and interval) live in `testnet/test/poll.mjs`; the garbage-`resultMetaXdr` case proves the metadata is never parsed in the polling path.

---

## Findings — P2 failed: auth entries read from wrong property (fix/sim-auth-shape)

After the polling fix, the second live run attempt reached check P2 (`add_signer`) and failed immediately with:

    P2 add_signer: simulation returned no auth entries

The harness read authorization entries from `sim.auth` (top-level), but in SDK 13.3.0 a parsed successful simulation keeps them at `sim.result.auth` (type `SimulateHostFunctionResult.auth`, `lib/rpc/api.d.ts:226`). `assembleTransaction` also reads from `success.result.auth` (`lib/rpc/transaction.js:49`), so even if the read had not thrown, spreading `{ ...sim, auth: signedEntries }` would have silently been ignored.

What changed:

- Two pure helpers added to `testnet/lib.mjs` and exported: `getSimAuth(sim)` reads from `sim.result.auth`; `withSimAuth(sim, entries)` returns a copy with `result.auth` replaced, keeping `result.retval` and all other fields intact.
- Every `sim1.auth` read and every `{ ...sim1, auth: signedEntries }` spread in `run.mjs` replaced with `getSimAuth(sim1)` and `withSimAuth(sim1, signedEntries)`. The error message when no entries are found now includes the method name and whether `sim.result` was present.
- Tests in `testnet/test/sim-auth.mjs` cover the helpers and include a live `assembleTransaction` integration test (offline) that confirms the signed entries reach `op.auth`, plus a test that documents the old broken spread pattern was silently ignored.
- Duplicate `WASM hash:` log line removed from `main()` (it was already logged inside `uploadWasm`).

The full live run (`node run.mjs`) has not yet passed as of this change; it requires testnet access and is deferred to the owner.

**Result:** the full run passed on 2026-11-28. All 11 checks passed. See [`docs/testnet-run.md`](testnet-run.md) for the complete record.

---

## Findings — rejection checks could not see contract error codes (fix/rejection-error-codes)

After `fix/sim-auth-shape`, P1 and P2 passed live on testnet. P2 proved that a real passkey-signed on-chain transaction was accepted: the signer list went from 1 to 2 and the stored counter became 1.

Every rejection check (P3, P4, P6, P7, P8) then failed in a consistent pattern. The host returned `HostError: Error(Auth, InvalidAction)` with no contract error code in the string. The harness matched on `Error(Contract, #N)` in the top-level error string — which was never there. P5 "passed" only because it accepted any rejection; it was never confirming a typed error.

The root cause: when a custom account's `__check_auth` returns a typed `AccountError`, the Soroban host re-wraps it in a generic `Error(Auth, InvalidAction)` at the simulation top level. The contract error code appears only in the diagnostic events (`sim.events: xdr.DiagnosticEvent[]`), as an `ScVal` of type `scvError` whose `ScError` arm is `sceContract(N)`.

What changed:

- `extractContractErrorCodes(sim)` added to `testnet/lib.mjs`: collects contract error codes from both `sim.error` (string regex) and `sim.events` (recursive `scvError`/`sceContract` walk through topics, data, nested vecs and maps). Returns `{ codes, texts }` where `texts` are human-readable event summaries for failure messages.
- `AUTH_ERROR_NAMES` map added to `testnet/lib.mjs`: numeric code → variant name from `src/types.rs`. A test in `testnet/test/error-codes.mjs` parses the Rust source and fails if the map ever diverges.
- `judgeRejection(sim, expectedCode, label)` and `debugDumpSim(label, sim)` added to `run.mjs`. `HARNESS_DEBUG_SIM=1` prints raw error strings and event XDR for every rejection check without changing pass/fail logic.
- Every rejection check now requires the expected contract code to appear in the extracted codes. A generic `Error(Auth, InvalidAction)` with no contract code is a FAIL, not a pass.
- P5 (wrong key): `secp256r1_verify` panics at the host level before `__check_auth` returns a typed error. The Rust test `check_auth_wrong_key_rejected` asserts only `is_err()`, not a specific code. P5 now expects code `#5` (`InvalidSignature`) and will FAIL if the host does not emit it, confirming the actual host behaviour on the next run.
- P3 knock-on fixed: a `p3CredId3Registered` flag prevents P9 from attempting to remove an unregistered `credId3` when P3's counter=2 step did not complete.
- Offline tests in `testnet/test/error-codes.mjs` cover all extraction paths and the name-map/Rust-source agreement check.

The full live run (`node run.mjs`) has not yet passed as of this change; it requires testnet access and is deferred to the owner.

**Result:** the full run passed on 2026-11-28. All 11 checks passed. See [`docs/testnet-run.md`](testnet-run.md) for the complete record.

---

## Findings — P5 wrong-key check and P10 recovery-state decoding (fix/p5-crypto-p10-decode)

After the `fix/rejection-error-codes` changes, P1–P4 and P6–P9 passed on testnet with their expected contract error codes. P5 and P10 remained broken for different reasons.

### P5: host crypto trap, not AccountError::InvalidSignature

The diagnostic events for the wrong-key case showed (in order): `fn_call add_signer`, `fn_call __check_auth`, then `error` with type `sceCrypto` and text `failed secp256r1 verification`, then another `sceCrypto` event with `escalating error to VM trap from failed host function call: verify_sig_ecdsa_secp256r1`.

This confirms that the host function `verify_sig_ecdsa_secp256r1` **traps** on a bad signature rather than returning a value that the contract can inspect. The contract's `AccountError::InvalidSignature` variant is therefore never returned on the live network for the wrong-key case. The harness was expecting code `#5`, which never appeared; that expectation is incorrect.

What changed in the harness:

- `findCryptoFailure(sim)` added to `testnet/lib.mjs` and exported. It walks `sim.events` and returns `{ found: boolean, texts: string[] }`. `found` is true only if at least one event has an `scvError` of type `sceCrypto` in its topics AND the event data contains the string `secp256r1`. It never throws.
- P5 now passes only when: (1) the simulation was rejected; (2) `findCryptoFailure(sim).found` is true; and (3) no `Error(Contract, #N)` code is present. If a contract code appears or no crypto failure is found, P5 fails and prints the event summaries.
- The P5 label changed to "Wrong key rejected (host secp256r1 verification failure)". The pass message states explicitly that the host traps with a crypto error and that `AccountError::InvalidSignature` is not returned.
- `AccountError::InvalidSignature` is currently unreachable on the live network: the host traps before the contract can return it. This is documented in the known-limits section.

### P10: spec decoder crash on Option<RecoveryRequest>

`get_pending_recovery_state` returns `Option<RecoveryRequest>`, a struct with five fields (`approvals`, `initiated_at`, `new_credential_id`, `new_public_key`, `proposer`). The harness read it through `spec.funcResToNative(method, retval)`, which threw `ScSpecType scSpecTypeOption was not map` when it encountered the Option wrapper around the struct map. This is an SDK 13.3.0 spec-decoder bug, not a contract bug.

What changed in the harness:

- `decodeScValWith(scVal, scValToNative)` added to `testnet/lib.mjs` and exported. This is the pure conversion step: it calls the provided `scValToNative` function and returns the result. It can be tested offline by passing a mock converter.
- `readContractRaw(...)` added to `run.mjs`: same simulation as `readCall` but returns `decodeScValWith(retval, scValToNative)` instead of `spec.funcResToNative(method, retval)`.
- P10 and P11 now use `readContractRaw` for `get_pending_recovery_state`. The result is a plain JS object; `initiated_at` is a `BigInt` (from `scvU64`), `new_credential_id` and `new_public_key` are `Buffer`s (from `scvBytes`), `proposer` and entries in `approvals` are strings (StrKey-encoded addresses).
- `initiated_at` is compared as `Number(initiatedAtRaw)` — safe because Unix timestamps fit in a 53-bit JS integer until year 285428.
- Failure messages from caught exceptions are now truncated: 300 characters in the summary table and 1,000 characters in the console output, with a trailing "… (truncated, full text in last-run.txt)" marker. `last-run.txt` always gets the full text.

The full live run (`node run.mjs`) has not yet passed as of this change; it requires testnet access and is deferred to the owner.

**Result:** the full run passed on 2026-11-28. All 11 checks passed. See [`docs/testnet-run.md`](testnet-run.md) for the complete record.
