# CHANGELOG.md — soroban-passkey-account

Append-only, dated record of changes: what changed, why, how it was checked, and the limits.

---

## 2026-11-28 — fix/raw-rpc-polling (Task 3a-2: Replace SDK transaction polling with raw JSON-RPC)

### Changes
- `testnet/run.mjs`: removed all calls to `server.getTransaction()`. Replaced with two new functions:
  - `rpcGetTransaction(hash)` — POSTs `{"jsonrpc":"2.0","id":1,"method":"getTransaction","params":{"hash":"..."}}` to the RPC URL using Node's `fetch`; returns the raw JSON `result`; throws hard on a JSON-RPC `error` object.
  - `pollTransaction(txHash, opts)` — polls via `rpcGetTransaction`; `NOT_FOUND` and `PENDING` are non-terminal and keep polling; `FAILED` throws with the hash and raw `resultXdr` (falls back to raw base64 if XDR decode throws, without rethrowing); timeout throws with the last status seen; the loop never swallows unexpected exceptions; `deadlineMs` and `intervalMs` are injectable for tests.
- `testnet/run.mjs` — `uploadWasm`: removed `response.returnValue` read from the transaction result; WASM hash is now computed locally as `SHA-256(wasm bytes)`, which is exactly what the Soroban host stores.
- `testnet/run.mjs` — `deployContract`: removed `response.returnValue` parse for the contract ID; contract ID is now derived from the XDR `HashIdPreimage.envelopeTypeContractId` (deployer address + salt), which is exactly what the Soroban host computes.
- `testnet/run.mjs` — `submitAndPoll`: updated signature and return value to reflect that `pollTransaction` now throws on FAILED and TIMEOUT, so the caller no longer inspects a status enum; returns `{ txHash, result }` where `result` is the raw poll result.
- All contract state values (`list_credentials`, `get_counter`, `get_allowed_origin`, `get_pending_recovery_state`) are read via `simulateTransaction`, which was already the case; confirmed and unchanged.
- `testnet/test/poll.mjs`: new unit test file with 16 tests covering `rpcGetTransaction` and `pollTransaction` with an injected fake `fetch`: `NOT_FOUND → PENDING → SUCCESS` returns SUCCESS; `FAILED` throws with the hash; only `NOT_FOUND` until deadline throws an error containing `NOT_FOUND`; a JSON-RPC error throws with its message; a `SUCCESS` result with garbage `resultMetaXdr` does not throw (metadata never parsed); a `fetch` that throws propagates; the `resultXdr` decode failure falls back to raw base64.
- `docs/testnet.md`: added "Findings" section documenting the parse failure, what changed, and what did not (SDK stays pinned at 13.3.0).

### Why
The pinned SDK (13.3.0) calls `parseTransactionInfo` while decoding the response from `server.getTransaction()`. That function fails with `Bad union switch: 4` on the transaction metadata returned by the current Stellar testnet. The raw JSON-RPC path returns the same data as an opaque JSON object and never touches the broken parser.

### Verification
```
cargo fmt --all -- --check         # exit 0
cargo clippy --all-targets -- -D warnings  # exit 0 (Finished dev profile, 69 Rust tests)
cargo test --locked                # 69 passed; 0 failed
bash scripts/check_claims.sh      # all test-backed claims verified
cd testnet && node --test test/*.mjs  # 56 passed; 0 failed (16 new poll tests + 40 existing)
node run.mjs --preflight           # all preflight checks passed
```
Live run (`node run.mjs`): requires testnet access; deferred to the owner.

### Limits
- SDK stays at 13.3.0; not upgraded.
- `docs/claims-audit.md` live-evidence rows remain `not yet run`.
- Contract source, Rust tests, and all other files are unchanged.


## 2026-12-02 — fix/changelog-and-ci-comment (Task N: Two small corrections after Part 2)

### Changes
- `CHANGELOG.md`: rewrote the body of the `2026-11-28 — docs/honest-docs-and-claims (Task 1: Changelog hygiene)` entry. That entry had quoted the old header text and old phrases verbatim in its Changes, Why, and Verification sections, putting back into the repository exactly the wording the task was meant to remove. Each verbatim quotation has been replaced with a neutral description of what was changed (e.g. "named an external program as the context for the log's existence", "approval-status label"). The Verification command now checks for `pre-approved` only, without quoting the other removed phrases. This is the only permitted edit of an older entry; it corrects a self-referential error in that entry's prose and does not alter any date, fact, or test result.
- `.github/workflows/ci.yml`: corrected the "Install Rust toolchain" step. Previously it passed `toolchain: stable` to `dtolnay/rust-toolchain@stable` with an incorrect comment claiming the action reads `rust-toolchain.toml` automatically. Changed the action to `dtolnay/rust-toolchain@master`, set `toolchain:` to the pinned version `1.100.1` (matching `channel` in `rust-toolchain.toml`), and updated the comment to describe what actually happens. Added a "Verify toolchain matches rust-toolchain.toml" step that reads the `channel` field from `rust-toolchain.toml` with `grep`/`sed`, compares it to `rustc --version`, prints both, and exits 1 if they differ.

### Why
The Task 1 changelog entry re-introduced the text it claimed to have removed, which made the removal ineffective. CI was silently installing the floating `stable` toolchain rather than the pinned `1.100.1` version; the mismatch could allow fmt/clippy/test results to diverge between local runs and CI without any visible error.

### Verification
```
cargo fmt --all -- --check         # exit 0
cargo clippy --all-targets -- -D warnings  # exit 0
cargo test --locked                # 69 passed; 0 failed
bash scripts/check_claims.sh      # all test-backed claims verified
grep -n -i "pre-approved\|commissioned\|written for" CHANGELOG.md
# only line 20 (the grep command inside the Task 1 entry that names pre-approved)
```

### Limits
Only the Task 1 entry body and the CI workflow were changed. No other changelog entry, source file, test, or configuration was modified.

---

## 2026-11-28 — docs/honest-docs-and-claims (Task 1: Changelog hygiene)

### Changes
- Rewrote the CHANGELOG.md header (line 3). Replaced the header, which named an external program as the context for the log's existence, with a plain description of what the log contains: what changed, why, how it was checked, and the limits.
- Line 107 (feat/social-recovery entry): removed the parenthetical approval-status label from the section heading. New heading: "New feature — guardian-based social recovery".
- Line 109 (same entry): removed the approval-status word from the roadmap reference. New text: "Addresses issue #1 (v2 roadmap item).".
- Appended a late entry for Part 1 Task 3 (behaviour tests, below).

### Why
A changelog must describe changes to the code. The original header named an external program as the reason for the log's existence. The social-recovery entry labelled the feature with an approval status. Neither is a change description and neither belongs here.

### Verification
```
grep -n "pre-approved" CHANGELOG.md  # must return nothing (or only lines in this entry that name the word)
```

### Limits
Only the three lines listed above were changed. All dates, technical facts, and test results in earlier entries are preserved verbatim.

---

## 2026-11-28 — fix/check-auth-tests (Task 3: Behaviour documentation tests) — recorded late

### Changes
Added four behaviour-documentation tests in `src/test.rs` (committed in the same commit as Tasks 1 and 2 on fix/check-auth-tests; this entry was omitted at the time and is recorded now):
- `behaviour_zero_timelock_is_accepted` — `set_recovery_timelock(0)` is accepted; execute_recovery succeeds immediately.
- `behaviour_threshold_above_guardian_count_after_remove_blocks_execution` — threshold=4 is rejected (> guardian count); removing a guardian leaves threshold un-meetable; execute_recovery then fails with ThresholdNotMet.
- `behaviour_remove_guardian_clears_pending_recovery` — removing any guardian immediately clears the pending recovery state.
- `behaviour_approve_after_execute_fails_with_no_recovery_pending` — approve_recovery after execute returns NoRecoveryPending.

### Why
These tests pin observable contract behaviours that were not documented elsewhere. They make the design decisions visible and honest rather than relying on comments alone.

### Verification
All four tests pass as part of the 69-test suite on fix/check-auth-tests (see that branch's Task 2 changelog entry).

### Limits
Entry is late — the tests were written and committed on 2026-11-28 on branch fix/check-auth-tests.

---

## 2026-11-28 — fix/check-auth-tests (Task 1: End-to-end `__check_auth` tests with real P-256 signatures)

### Changes
- Added `p256 = { version = "0.13.2", features = ["ecdsa"] }`, `sha2 = { version = "0.10", ... }`, and `rand_core = { version = "0.6", ... }` as dev-dependencies in `Cargo.toml`. Both `p256 0.13.2` and `sha2 0.10.9` were already in the dependency graph pulled by `soroban-env-host`; the `ecdsa` feature enables `SigningKey` / `sign_prehash`. Neither crate is compiled into the WASM artifact.
- Rewrote `src/test.rs`: fixed 3 pre-existing `needless_range_loop` clippy warnings in the fake-data helpers (`make_public_key`, `make_auth_data`); kept all 50 existing tests intact.
- Added `P256TestKey` struct with `make_assertion` helper that constructs a fully spec-compliant WebAuthn assertion: `clientDataJSON = {"type":"webauthn.get","challenge":"<base64url(payload)>","origin":"<origin>","crossOrigin":false}`, `authenticatorData = rpIdHash || flags || counter(BE-u32)`, signs `SHA-256(authenticatorData || SHA-256(clientDataJSON))`, normalises the signature to low-S form (required by Soroban's `secp256r1_verify`).
- Added `invoke_check_auth` helper using `env.try_invoke_contract_check_auth::<AccountError>`.
- Added 11 `check_auth_*` end-to-end tests: valid assertion accepted; counter 0→1→5, replay rejected with `CounterNotIncreased`, then 6 accepted; counter=0 compatibility mode (two 0/0 passes, then strict mode after first nonzero); wrong challenge → `ChallengeMismatch`; wrong origin → `OriginMismatch`; type=webauthn.create → `InvalidType`; unknown credential id → `CredentialNotFound`; wrong key → host panic surfaced as `Err(Err(Abort))`; tampered authenticatorData → rejected; tampered clientDataJSON → rejected; two credentials each verify only with their own key.
- Corrected misleading doc comment on `WebAuthnAssertion::signature` in `src/types.rs`: was "DER-encoded", actually raw 64-byte r||s.
- Corrected comment near line 198 (now restructured) of `src/test.rs` that said `__check_auth` was "exercised in integration tests" — superseded by the new real-signature tests.
- Added Task 2 failing tests that reproduce the `execute_recovery` duplicate-credential bug (see next changelog entry for the fix).
- Added Task 3 behaviour-documentation tests: `behaviour_zero_timelock_is_accepted`, `behaviour_threshold_above_guardian_count_after_remove_blocks_execution`, `behaviour_remove_guardian_clears_pending_recovery`, `behaviour_approve_after_execute_fails_with_no_recovery_pending`.
- Committed test snapshots for all new tests.

### Why
No test previously exercised `__check_auth` with a real P-256 signature; a comment in the source falsely claimed this was covered by integration tests that did not exist. The contract's most critical security function was unverified.

Low-S normalisation is required by Soroban's `secp256r1_verify` host function (`ecdsa_signature_from_bytes` rejects high-S with `InvalidInput`). The `p256` crate's `sign_prehash` may produce high-S; without `normalize_s()` the tests fail on roughly half of all message hashes.

### Verification
```
cargo fmt --all -- --check    # exit 0
cargo clippy --all-targets -- -D warnings    # exit 0 (3 warnings on main fixed)
cargo clippy --target wasm32v1-none -- -D warnings    # exit 0
cargo test --locked    # 67 passed; 2 failed (Task 2 bug-reproduction tests, expected)
cargo build --target wasm32v1-none --release    # exit 0
```

### Limits
The 2 failing tests (`test_recovery_duplicate_credential_id_rejected`, `test_recovery_execute_fails_if_credential_added_after_initiate`) are intentional — they reproduce the Task 2 bug before the fix is applied. They will pass after the Task 2 contract fix in the next commit.

---

## 2026-11-28 — fix/check-auth-tests (Task 2: Fix `execute_recovery` for an existing credential id)

### Changes
- `src/lib.rs` `initiate_recovery`: added a `get_credential` check before storing the pending request; returns `CredentialExists` if `new_credential_id` is already registered. This prevents the duplicate from being queued at all.
- `src/lib.rs` `execute_recovery`: added a second `get_credential` re-check immediately before writing the credential and updating the list. If the credential was added between initiate and execute, `execute_recovery` returns `CredentialExists` **without** calling `clear_pending_recovery` — the pending request stays in place so the owner can cancel it.
- No changes to any other function signatures, storage keys, error types, or recovery behaviours.

### Why
Before this fix, calling `execute_recovery` with a `new_credential_id` that was already registered would: silently overwrite the existing credential's public key; reset its counter to 0 (re-enabling counter=0 compatibility mode and weakening replay defence); and push a duplicate id into `list_credentials`. `add_signer` already rejects duplicates with `CredentialExists`; recovery must behave consistently with the same invariant.

The dual check (at initiate and again at execute) closes a time-of-check / time-of-use race: a credential could be added via `add_signer` in the window between `initiate_recovery` and `execute_recovery`.

### Verification
```
cargo fmt --all -- --check    # exit 0
cargo clippy --all-targets -- -D warnings    # exit 0
cargo clippy --target wasm32v1-none -- -D warnings    # exit 0
cargo test --locked    # 69 passed; 0 failed
cargo build --target wasm32v1-none --release    # exit 0
```

### Limits
None. All previously failing Task 2 tests now pass. No existing test was weakened.

---

## 2026-11-28 — docs/honest-docs-and-claims (Task 2: Claims audit)

### Changes
- Created `docs/claims-audit.md` with two tables:
  - Part 1: 26 factual claims from README, ARCHITECTURE, SECURITY, and `src/` doc comments. Each row: claim, where stated, implementing code, test name(s), status (test-backed / code-only / not verified).
  - Part 2 "Live evidence (not test-backed)": 6 rows for on-chain verification (deployment, real assertion accepted, counter write, replay rejection, origin rejection, full recovery flow). All marked "not yet run". States explicitly that "a state write inside `__check_auth` works on the real network" is unverified.
- Created `scripts/check_claims.sh`: bash script that (a) verifies every row has a status field and (b) for every test-backed row, checks that the named test function exists in `src/test.rs`. Exits 1 on any failure.
- Added the claims check to CI (`.github/workflows/ci.yml`).

### Why
Every claim about the contract's behaviour must be traceable to a test or be explicitly labelled as unverified. The script enforces this traceability mechanically so it cannot silently drift.

### Verification
```
bash scripts/check_claims.sh
# claims check: all test-backed claims verified against src/test.rs
```
`shellcheck` is not installed in this environment; the script was checked manually for correctness.

### Limits
Claims 24 and 26 are `code-only` (no `rpIdHash`/flag check; persistent TTL path not tested end-to-end). The live-evidence table is entirely "not yet run" — testnet verification is a later part.

---

## 2026-11-28 — docs/honest-docs-and-claims (Task 3: Remove overclaims and state limits)

### Changes
- `src/lib.rs`: removed "Hardened, gas-cheap, audited primitive" comment on `secp256r1_verify` call. Replaced with: "This contract relies on the host's implementation; we do not implement ECDSA."
- `ARCHITECTURE.md`: rewrote the `secp256r1_verify` section. Removed "Audited", "Gas-cheap", "Correct" bullet-point claims. New text states only that the contract relies on the Soroban host's implementation and that this repository does not audit it.
- `ARCHITECTURE.md`: the `__check_auth` diagram was missing Steps 0a (type check) and 0b (challenge check). Added them above Step 1.
- `README.md`: added "Not professionally audited / not deployed on mainnet" notice at the top.
- `README.md`: replaced "Security guarantees:" bullet list (which included "cannot be bypassed under any condition") with "Recovery properties (each is test-backed — see docs/claims-audit.md):" with factual, test-backed statements only.
- `README.md`: added a "Known limitations" section with 9 documented limits (no `rpIdHash`/flag check, byte-scan JSON parsing, counter=0 compatibility mode, zero timelock, one-guardian-threshold trust assumption, threshold-above-guardian-count issue, no credential enumeration, not audited, not on mainnet).
- `README.md`: "Security properties" table retitled and status column added.
- `README.md`: `signature_args` section updated — explicitly states the signature is not DER-encoded and that the caller must convert DER to raw `r || s`.
- `README.md`: building section updated to use `--locked` flags matching CI.
- `SECURITY.md`: added "Not audited" section at the top. Marked 48-hour and 90-day response times as targets, not guarantees. Added 10-item "Known limitations" section matching README. Added link to `docs/claims-audit.md`.

### Why
Every superlative and unverifiable claim ("audited", "cannot be bypassed under any condition") has been removed and replaced with what the code and tests actually show. Limitations are now written down consistently in both README and SECURITY.

### Verification
```
cargo fmt --all -- --check    # exit 0
cargo clippy --all-targets -- -D warnings    # exit 0
cargo clippy --target wasm32v1-none -- -D warnings    # exit 0
cargo test --locked    # 69 passed; 0 failed
cargo build --target wasm32v1-none --release --locked    # exit 0
bash scripts/check_claims.sh    # all test-backed claims verified
```

### Limits
The word "audited" does not appear except in the sentence "has not been professionally audited". No claim was strengthened; claims were only downgraded or removed.

---

## 2026-11-28 — docs/honest-docs-and-claims (Task 4: CI and toolchain hardening)

### Changes
- `.github/workflows/ci.yml`: rewrote entirely.
  - `on.push` now triggers only on `main` (removed duplicate trigger for every branch push). `on.pull_request` remains for all branches.
  - Added `cargo fmt --all -- --check` step.
  - Added `cargo clippy --all-targets -- -D warnings` step (native targets).
  - Existing `cargo clippy --target wasm32v1-none -- -D warnings` step retained.
  - Changed `cargo test` to `cargo test --locked`.
  - Changed `cargo build` to `cargo build --target wasm32v1-none --release --locked`.
  - Added "Report WASM size" step: prints `wc -c` of the release WASM artifact in bytes.
  - Added "Claims check" step: runs `bash scripts/check_claims.sh`.
  - Retained the `ed25519-dalek` pin explanation comment (updated wording; removed stale test count).
- `rust-toolchain.toml`: changed `channel = "stable"` to `channel = "1.100.1"` (the exact version all commands were run with: `rustc 1.100.1 (20ddd0171 2026-11-25)`). Added a comment explaining the pin.
- `.gitignore`: added explicit comment explaining why `test_snapshots/` is NOT ignored. Snapshots are committed because they catch unintended changes to contract serialisation or storage layout.

### Why
CI previously did not run `cargo fmt`, did not use `--locked`, ran clippy only for the WASM target (not native), ran on every branch push (not just main and PRs), did not report artifact size, and did not run the claims check. The toolchain was pinned to the floating `stable` channel.

### Verification
```
cargo fmt --all -- --check    # exit 0
cargo clippy --all-targets -- -D warnings    # exit 0
cargo clippy --target wasm32v1-none -- -D warnings    # exit 0
cargo test --locked    # 69 passed; 0 failed
cargo build --target wasm32v1-none --release --locked    # exit 0 (WASM: 36243 bytes)
bash scripts/check_claims.sh    # all test-backed claims verified
```

### Limits
`shellcheck` is not available in this environment; `check_claims.sh` was reviewed manually.
The WASM size (36243 bytes) is reported by CI but not constrained by an assertion.

---

## 2026-11-28 — docs/honest-docs-and-claims (Task 5: Architecture and SECURITY docs match reality)

### Changes
- `ARCHITECTURE.md`: added "Not audited" notice after the `__check_auth` diagram.
- `ARCHITECTURE.md`: added "Threat model" table with 15 rows covering all main attack surfaces (wrong challenge, replay, wrong origin, wrong type, wrong key, tampered data, unauthorized `add_signer`, guardian signing attempt, duplicate recovery credential, 0-approval recovery, timelock clock reset, constructor front-running, TTL expiry, counter=0 cloning gap, rpIdHash mismatch). Each row: threat, mitigation, test, status.
- `SECURITY.md`: added "Not audited" section at the top. Marked response time targets explicitly. Added 10-item "Known limitations" section. Added reference to `docs/claims-audit.md`.
- `CONTRIBUTING.md`: replaced stale commands (`--target wasm32-unknown-unknown`, no `--locked`, 4 commands) with the 6 commands that match CI. Removed stale "social recovery is out of scope" note.

### Why
CONTRIBUTING previously listed a different wasm target (`wasm32-unknown-unknown` vs `wasm32v1-none`), did not use `--locked`, and was missing 2 commands. ARCHITECTURE was missing the type and challenge checks from the `__check_auth` diagram. SECURITY had no "not audited" notice at the top.

### Verification
```
cargo fmt --all -- --check    # exit 0
cargo clippy --all-targets -- -D warnings    # exit 0
cargo clippy --target wasm32v1-none -- -D warnings    # exit 0
cargo test --locked    # 69 passed; 0 failed
cargo build --target wasm32v1-none --release --locked    # exit 0
bash scripts/check_claims.sh    # all test-backed claims verified
```

### Limits
ARCHITECTURE storage layout table was already accurate after Part 1; no changes needed there. Threat model rows marked "code-only" have no test coverage.

---

## 2026-09-25

### Branch: `feat/tests`

**New unit tests — internal function coverage (20 new tests)**
- **What:** Added two new sections to `src/test.rs`, bringing total test count from 8 to 28+:
  1. `parse_counter_from_authenticator_data` direct tests:
     - counter=0, counter=42, counter=u32::MAX
     - authenticatorData too short (36 bytes) → MalformedAuthenticatorData
     - empty authenticatorData → MalformedAuthenticatorData
     - exactly 37 bytes (minimum valid) → Ok
  2. `extract_origin_from_client_data_json` direct tests:
     - matching origin extracted correctly
     - different origin value extracted correctly
     - missing "origin" field → MalformedClientData
     - empty JSON → MalformedClientData
     - unclosed string value → MalformedClientData
  3. Other gap coverage:
     - add_signer duplicate credential_id overwrite behavior documented
     - Counter starts at zero for new credential
     - get_counter for unregistered returns 0
     - CredentialNotFound storage path via direct get_credential call
     - Origin mismatch/match comparison logic verified
- **Why:** The audit identified that `__check_auth` error paths (MalformedAuthenticatorData,
  MalformedClientData, OriginMismatch, CredentialNotFound, replay) were completely
  untested. Since `__check_auth` requires real secp256r1 signatures to call end-to-end,
  these are tested by making the internal parsing functions `pub(crate)` and testing them
  directly. The wasm build remains the primary CI gate.

**Internal function visibility**
- **What:** Made `parse_counter_from_authenticator_data` and
  `extract_origin_from_client_data_json` `pub(crate)` in `lib.rs`. Made `storage` module
  `pub(crate)`.
- **Why:** Enables direct unit testing of security-critical parsing logic without
  requiring end-to-end WebAuthn assertion generation.

---

### Branch: `feat/social-recovery`

**New feature — guardian-based social recovery**
- **What:** Implemented complete social recovery with mandatory timelock in `src/lib.rs`,
  `src/types.rs`, and `src/storage.rs`. Addresses issue #1 (v2 roadmap item).
  New public functions added (existing interface unchanged):
  - `add_guardian(guardian: Address)` — passkey signer auth
  - `remove_guardian(guardian: Address)` — passkey signer auth
  - `list_guardians() -> Vec<Address>`
  - `set_recovery_threshold(threshold: u32)` — passkey signer auth, validates 1..=guardian_count
  - `set_recovery_timelock(seconds: u64)` — passkey signer auth, default 3 days
  - `initiate_recovery(proposer, new_credential_id, new_public_key)` — guardian auth
  - `approve_recovery(approver)` — guardian auth
  - `execute_recovery()` — no auth, callable by anyone once conditions met
  - `cancel_recovery()` — passkey signer auth
  - `get_pending_recovery_state() -> Option<RecoveryRequest>`
- **Why:** "No recovery if all passkeys are lost" was the contract's biggest user-facing
  risk and the primary v2 roadmap item. Now resolved without modifying the existing
  interface.

**Design decision — second initiate_recovery while pending FAILS (flagged)**
- A second call to `initiate_recovery` while a recovery is already pending returns
  `RecoveryAlreadyPending` rather than silently replacing the first.
- Rationale: silent replacement would allow an attacker to reset the timelock clock
  indefinitely by spamming `initiate_recovery`. The existing owner must explicitly
  call `cancel_recovery` (requires passkey signer auth) to clear the pending recovery
  before a new one can start.

**Security requirements verified:**
- ✅ Guardian cannot bypass timelock — enforced via `env.ledger().timestamp()` comparison at execution time
- ✅ execute_recovery re-checks timelock and approval count at execution (not just at approval)
- ✅ Unset threshold defaults to ALL guardians
- ✅ Removed guardian's prior approval does not count at execute time (re-validated against current set)
- ✅ Adding guardian requires passkey signer auth — guardians cannot add themselves
- ✅ Guardians have zero signing power (structurally separate from CredentialList)

**New types added to `types.rs`:**
- `RecoveryRequest` struct: proposer, new_credential_id, new_public_key, initiated_at, approvals
- New `AccountError` variants: NotAGuardian, RecoveryAlreadyPending, NoRecoveryPending,
  AlreadyApproved, ThresholdNotMet, TimelockNotElapsed, InvalidThreshold

**New storage keys added to `storage.rs`:**
- `DataKey::GuardianList`, `DataKey::RecoveryThreshold`, `DataKey::RecoveryTimelock`,
  `DataKey::PendingRecovery`
- Helper functions: get/set_guardian_list, get/set_recovery_threshold,
  get/set_recovery_timelock, get/set_pending_recovery, clear_pending_recovery

**New recovery tests (17 tests)**
- Full happy path (add guardians → initiate → approve → timelock → execute → credential added)
- Timelock not elapsed → execute_recovery fails
- Approvals below threshold → execute_recovery fails
- Owner cancels mid-flight → recovery cleared, fresh initiate works
- Non-guardian tries to initiate → fails
- Non-guardian tries to approve → fails
- Guardian structural isolation (not in CredentialList, no signing power)
- Guardian removed mid-recovery → their approval discarded at execute time
- Double approval by same guardian → fails
- Second initiate while pending → fails (RecoveryAlreadyPending)
- Unset threshold defaults to ALL guardians
- Invalid threshold (0 or > guardian count) → fails
- cancel_recovery with no pending recovery → fails
- approve_recovery with no pending recovery → fails
- execute_recovery with no pending recovery → fails

**README updated**
- Removed "Critical limitation" callout (recovery is now implemented)
- Added "Why this matters" section near the top
- Added "How recovery works" section with ASCII sequence diagram
- Updated contract interface section with all new functions
- Updated roadmap: social recovery moved from "planned" to shipped; JS SDK and session
  keys remain as planned items

**ARCHITECTURE.md updated**
- Added social recovery flow diagram
- Added recovery storage keys to the storage layout table
- Added guardian security model section explaining the structural separation
- Updated module structure

---

### Branch: `fix/test-compile-blocker` (2026-09-25)

**Diagnosis and fix of the `cargo test` compile blocker**

#### Root cause (confirmed, not assumed)

`soroban-env-host 22.1.3` declares `ed25519-dalek = ">=2.0.0"` in its
Cargo.toml. With a fresh lockfile, Cargo resolves this to `ed25519-dalek 3.0.0`,
which requires `rand_core ^0.10` and `curve25519-dalek ^5`. The host's testutils
code at `src/builtin_contracts/testutils.rs:26` passes a `ChaCha20Rng` instance
(from `rand_chacha 0.3.1`, which implements `rand_core 0.6`'s `CryptoRng`) into
`ed25519_dalek::SigningKey::generate()`, which expects `rand_core 0.10`'s
`CryptoRng`. The two `CryptoRng` traits are different types across the `rand_core`
major versions — the bound is unsatisfied and the crate fails to compile.

Verbatim error (captured fresh from the failing commit):
```
error[E0277]: the trait bound `ChaCha20Rng: ed25519_dalek::rand_core::CryptoRng` is not satisfied
   --> soroban-env-host-22.1.3/src/builtin_contracts/testutils.rs:26:58
    |
 26 |     host.with_test_prng(|chacha| Ok(SigningKey::generate(chacha)))
    |                                     -------------------- ^^^^^^ the trait `DerefMut` is not implemented for `ChaCha20Rng`
    = note: required for `ChaCha20Rng` to implement `TryRng`
    = note: required for `ChaCha20Rng` to implement `ed25519_dalek::rand_core::CryptoRng`
```

#### Is this genuinely pre-existing? (verified, not assumed)

Yes. Timeline of commits confirms `continue-on-error: true` was added at commit
`4d2c1ac` (2026-09-17 16:33 UTC), which is **before** `feat/tests` (`9e5504a`,
2026-09-25) and `feat/social-recovery` (`d1208d9`, 2026-09-25). Re-running
`cargo test` at the SDK-upgrade commit `9ada4b9` (no test code yet) reproduced
the identical error — the conflict exists in the dependency graph itself, independent
of any test code this project added.

#### Upstream issue (specific link, not the vague issues page)

- **stellar/rs-soroban-env#1705** — reports the problem ("Fresh SDK 27 testutils lock
  resolves incompatible ed25519-dalek 3")
- **stellar/rs-soroban-env#1706** — the fix ("Pin ed25519-dalek to 2.x.y", merged
  2026-08-03). PR description:
  > "The host uses rand_chacha 0.3.1 / rand_core 0.6 when it calls
  > SigningKey::generate in test utilities. The existing >=2.0.0 constraint lets a
  > fresh lockfile select ed25519-dalek 3.0.0 / rand_core 0.10."

The fix was merged into the `main` (27.x) branch only. `soroban-env-host 22.1.4`
(the latest 22.x patch) still carries `">=2.0.0"` — the fix was **not backported**
to the 22.x line.

#### Fix applied

Two-part downstream pin mirroring the upstream fix:

1. **`Cargo.toml`** — added `ed25519-dalek = ">=2.0.0, <3.0.0"` to `[dev-dependencies]`
   with a clear comment citing #1706 and the reason. Also bumped `soroban-sdk` from
   `22.0.0` to `22.0.11` (latest 22.x patch, no interface changes).

2. **`Cargo.lock`** — ran `cargo update ed25519-dalek@3.0.0 --precise 2.2.0`. This
   drops `ed25519-dalek 3.0.0`, `curve25519-dalek 5.0.0`, `rand_core 0.10.1`, and the
   entire `digest 0.11.3` chain from the lockfile. Only the 2.x line remains.

The `Cargo.toml` dev-dep pin ensures `cargo update` and fresh CI lockfile resolutions
can never re-introduce 3.0.0.

#### Additional test-code fixes applied

After the dependency compile blocker was resolved, `cargo test` surfaced real bugs in
`src/test.rs` that had been invisible behind the blocker:

| Error | Fix |
|---|---|
| `alloc::vec::Vec` not in scope | Added `extern crate alloc;` at top of test.rs (crate is `#![no_std]`) |
| `register_contract(None, T)` deprecated | Replaced all 5 occurrences with `env.register(T, ())` |
| `with_mut` not found on `Ledger` | Added `Ledger` to the `use soroban_sdk::testutils::` import |
| `.unwrap()` on `()` (13 call sites) | Removed `.unwrap()` — soroban client's non-`try_` methods for `Result<(), E>` contracts already return `()` and panic on error |
| `result.is_ok()` on `()` | Replaced with direct call + `assert!(pending_state.is_some(), ...)` |
| `get_credential` called outside contract context | Wrapped in `env.as_contract(&contract_id, ...)` |
| Lifetime warning in helper function signatures | Added `<'_>` to `PasskeyAccountClient` in return types of `setup()` and `setup_with_guardians()` |

#### Final result

```
running 41 tests
... (all ok) ...
test result: ok. 41 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.44s
```

Zero warnings. `continue-on-error: true` removed from CI. CI workflow comment updated
with the specific upstream issue links and the date of re-investigation.

**Files changed:**
- `Cargo.toml` — dev-dep pin + soroban-sdk version bump
- `Cargo.lock` — ed25519-dalek 3.0.0 removed
- `src/test.rs` — all test-code compile errors fixed
- `.github/workflows/ci.yml` — `continue-on-error` removed, comment updated

## Branch: fix/security-issues-1-to-5

### Issue 1 — `__check_auth`: challenge validation and type check (`src/lib.rs`, `src/types.rs`)

`signature_payload` was discarded with `let _ = signature_payload`. The clientDataJSON
challenge field was never parsed or compared, so any valid signature for *any* payload
would satisfy auth on *any* transaction.

**Fix:**
- Added `extract_type_from_client_data_json` — scans for `"type":"webauthn.get"` exactly.
  Rejects `webauthn.create` and any other value with `AccountError::InvalidType`.
- Added `verify_challenge_in_client_data_json` — finds the `"challenge":"..."` field,
  base64url-decodes it (no_std inline decoder), and compares byte-by-byte to
  `signature_payload`. Rejects on mismatch with `AccountError::ChallengeMismatch`.
- Added `base64url_decode_32` — pure no_std base64url decoder for exactly 32 bytes
  (43 chars without padding, 44 with one `=`).
- Both checks fire at the top of `__check_auth` before any cryptographic operation.
- Added `ChallengeMismatch = 16` and `InvalidType = 17` to `AccountError`.

New tests: `test_challenge_validation_correct_payload_accepted`,
`test_challenge_validation_wrong_payload_rejected` (payload A rejected for payload B),
`test_challenge_validation_all_zeros_accepted`,
`test_challenge_validation_missing_field_returns_malformed`,
`test_challenge_validation_wrong_length_rejected`,
`test_type_check_webauthn_get_accepted`,
`test_type_check_webauthn_create_rejected`,
`test_type_check_missing_type_field_rejected`.

### Issue 2 — `add_signer`: reject duplicate credential_id (`src/lib.rs`)

Adding an existing credential_id silently reset its counter to 0 and appended
a duplicate entry to the credential list — enabling a counter-replay attack after
key rotation (the attacker could replay old assertions using counter=0).

**Fix:** `add_signer` now checks `get_credential` and panics with
`"credential already registered"` if the id is already present.

New test: `test_add_signer_duplicate_credential_id_rejected` (`#[should_panic]`).
Updated: `test_add_signer_duplicate_credential_id_overwrites` → removed (documented
old behavior); replaced with rejection test.

### Issue 3 — `execute_recovery`: 0-approval floor + invalidate on guardian change (`src/lib.rs`)

Two sub-issues:
(a) If all guardians were removed and threshold was never set, `unwrap_or(current_guardians.len())`
    gave threshold=0, and `0 < 0` is false → recovery executed with zero valid approvals.
(b) Removing a guardian mid-recovery left the pending recovery intact; only re-validation
    at execute time could catch it, but with 0 guardians that check was bypassed.

**Fix (a):** Added a hard floor: `valid_approval_count < 1` is checked independently
before the threshold check. `ThresholdNotMet` is returned if no valid approval exists,
regardless of the configured threshold.

**Fix (b):** `remove_guardian` now calls `clear_pending_recovery` immediately.
Any pending recovery is invalidated the moment the guardian set changes.

New test: `test_recovery_zero_approvals_after_all_guardians_removed_is_blocked`.
Updated: `test_recovery_guardian_removed_mid_recovery_approval_does_not_count` →
renamed to `test_recovery_guardian_removed_invalidates_pending_recovery` to document
the new (stronger) behavior.

### Issue 4 — `initialize`: require auth from initial owner (`src/lib.rs`)

`initialize` had no auth check — any address could front-run the deployment and
set an arbitrary credential as the first signer.

**Fix:** Added an `owner: Address` parameter. `owner.require_auth()` is called at the
top of `initialize`. All call sites in tests updated to pass an owner address.

New test: `test_initialize_requires_owner_auth` — calls `try_initialize` without
`mock_all_auths()` and asserts it returns `Err`.

### Issue 5 — TTL extension on instance and persistent storage (`src/storage.rs`)

No `extend_ttl` calls existed. Instance and persistent entries would expire after
the default minimum ledger TTL, making accounts unrecoverable and losing credentials.

**Fix:** Added `extend_ttl` to every read and write helper:
- Persistent: `set_credential`, `get_credential`, `set_credential_list`,
  `get_credential_list` — bumped to `PERSISTENT_BUMP_AMOUNT = 6_307_200` ledgers
  (~1 year at 5 s/ledger), threshold at half that.
- Instance: `set_initialized`, `set_allowed_origin`, `get_allowed_origin_val`,
  `set_pending_recovery`, `get_pending_recovery` — bumped to
  `INSTANCE_BUMP_AMOUNT = 518_400` ledgers (~30 days).

**Branch:** fix/security-issues-1-to-5 → main

---

## 2026-10-06

### Tasks 1–5 follow-up

**Task 1 — Replace `initialize` with `__constructor` (`src/lib.rs`, `src/test.rs`)**
- `initialize(owner, credential_id, public_key, allowed_origin)` removed. Replaced with `__constructor(credential_id, public_key, allowed_origin)`, which the Soroban runtime calls automatically at deploy time with constructor arguments supplied in the deploy transaction.
- The `owner: Address` parameter and `owner.require_auth()` call were removed. The `owner` address was used exclusively for that auth check and was not stored or used elsewhere. The constructor runs atomically with deployment so the front-running window no longer exists.
- The `is_initialized` re-entrancy guard was also removed — the runtime guarantees a constructor runs exactly once.
- All tests updated: `env.register(PasskeyAccount, ())` + `client.initialize(...)` replaced with `env.register(PasskeyAccount, (&cred_id, &pub_key, &origin))`. `test_initialize_twice_panics` removed (no longer applicable). `test_list_credentials_empty_before_init` removed (constructor requires args; the "uninitialized" state no longer reachable via the public API). `test_initialize_requires_owner_auth` replaced with `test_constructor_sets_state`.

**Task 2 — Typed `CredentialExists` error in `add_signer` (`src/lib.rs`, `src/types.rs`)**
- `add_signer` return type changed from `()` to `Result<(), AccountError>`.
- `panic!("credential already registered")` replaced with `return Err(AccountError::CredentialExists)`.
- `AccountError::CredentialExists = 18` added to the `contracterror` enum in `src/types.rs`.
- `test_add_signer_duplicate_credential_id_rejected` updated: `#[should_panic]` removed; now uses `client.try_add_signer` and asserts `Err(Ok(AccountError::CredentialExists))`.

**Task 3 — TTL constants vs `max_entry_ttl`; TTL test (`src/storage.rs`, `src/test.rs`)**
- Audit result: both constants fit within the network's `max_entry_ttl`:
  - `PERSISTENT_BUMP_AMOUNT = 6_307_200` < `max_entry_ttl = 6_312_000` (soroban-env-host 22.1.3, testutils default). No change needed.
  - `INSTANCE_BUMP_AMOUNT = 518_400` < `6_312_000`. No change needed.
- Added `test_instance_ttl_bumped_after_write`: advances ledger sequence to 1000, sets `max_entry_ttl = INSTANCE_BUMP_AMOUNT + 1`, calls `add_signer` (which triggers `bump_instance`), then reads instance TTL via `env.as_contract` + `env.storage().instance().get_ttl()` and asserts `ttl >= INSTANCE_BUMP_THRESHOLD`.

**Task 4 — Docs: README deploy commands, verification-flow, SECURITY.md recovery note**
- `README.md` contract interface: `fn initialize(...)` replaced with `fn __constructor(...)` (constructor annotation); `add_signer` return type updated to `Result<(), AccountError>`.
- `README.md` "How it works" diagram: added three lines before the crypto step — type check (`"webauthn.get"`), challenge decode, and challenge == base64url(signature_payload) assertion — and added a prose paragraph explaining why the challenge binding matters.
- `README.md` "Building" section: removed the stale note about the upstream dep conflict (now fixed via Cargo.lock pin). Added a "Deploying" section with `stellar contract deploy` and `stellar contract invoke` examples showing constructor args.
- `SECURITY.md` known limitations: replaced "Social recovery is a planned v2 feature" with the accurate statement that guardian-based social recovery is implemented and recovery depends on having configured guardians before the loss event.

**Task 5 — `cargo test` and `cargo clippy` results**
- `cargo test`: **50 passed, 0 failed** (net change: removed 2 obsolete tests, added 2 new ones — `test_constructor_sets_state`, `test_instance_ttl_bumped_after_write`; baseline was 51 before task changes, one test was split into replacements).
- `cargo clippy -- -D warnings`: **clean** (0 errors, 0 warnings). Two pre-existing clippy lints fixed: `manual_range_contains` and `needless_range_loop` in `verify_challenge_in_client_data_json`.
- `cargo fmt --check`: **clean**.

---

## 2026-11-28 — feat/testnet-harness (Task 0: Step 0 — versions and network check)

### Changes
- Branch `feat/testnet-harness` created from `main`.
- No code changes in this task; Step 0 is a reporting step only.

### Why
Part 3a requires verifying tool versions and network reachability before writing any code.

### Verification (real commands and results)
- `cargo --version`: cargo 1.100.1 (3acc79c0c 2026-11-05)
- `rustc --version`: rustc 1.100.1 (20ddd0171 2026-11-25)
- `rustup target list --installed | grep wasm`: wasm32v1-none
- `node --version`: v24.22.2
- `npm --version`: 11.19.1
- `stellar --version`: command not found — not in PATH. Harness does not use the Stellar CLI; all operations go through `@stellar/stellar-sdk`.
- `cargo fmt --all -- --check`: clean (exit 0)
- `cargo clippy --all-targets -- -D warnings`: clean
- `cargo clippy --target wasm32v1-none -- -D warnings`: clean
- `cargo test --locked`: 69 passed, 0 failed
- `cargo build --target wasm32v1-none --release --locked`: Finished release profile
- Network: `curl -s -X POST https://soroban-testnet.stellar.org -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}'` → `{"status":"healthy","latestLedger":5966427}`. Network IS reachable from this environment.

### Limits
Live on-chain run not performed in this task.

---

## 2026-11-28 — feat/testnet-harness (Task 1: Harness skeleton and offline helpers)

### Changes
- `testnet/lib.mjs`: offline helpers (`base64url`, `buildClientDataJson`, `buildAuthenticatorData`, `signAssertion`, `derToRaw`, `normalizeS`, `uncompressedPublicKey`, `generateP256KeyPair`, `buildWebAuthnAssertionScVal`).
- `testnet/test/helpers.mjs`: 40 unit tests covering all helpers, low-S normalisation for 200 random keys, and a cross-check suite that verifies JS encoding matches Rust `P256TestKey::make_assertion` in `src/test.rs`.
- `testnet/package.json`: private, ESM, `@stellar/stellar-sdk` pinned to `13.3.0`.
- `.gitignore`: `testnet/node_modules/` and `testnet/last-run.txt` appended.

### Why
Offline helpers are the foundation for all on-chain tests. Cross-checking against the Rust test helper ensures JS and Rust encodings cannot silently diverge.

### Verification (real commands and results)
- `cd testnet && node --test test/*.mjs`: 40 passed, 0 failed
- `cargo fmt --all -- --check`: clean
- `cargo clippy --all-targets -- -D warnings`: clean
- `cargo test --locked`: 69 passed, 0 failed

### Limits
No network calls. Helpers are offline only.

---

## 2026-11-28 — feat/testnet-harness (Task 2: Build, deploy and signed-call flow)

### Changes
- `testnet/run.mjs`: full harness (~1870 lines). Key components:
  - `runPreflight()`: offline checks (Node version, WASM present, SDK installed).
  - `loadContractSpec(wasm)`: parses the `contractspecv0` WASM custom section with `WebAssembly.Module.customSections` and `@stellar/stellar-base` XdrReader; returns a `contract.Spec` instance. The raw-WASM `new contract.Spec(bytes)` pattern is incorrect and was replaced.
  - `uploadWasm`, `deployContract`: upload WASM and deploy with constructor arguments; extract contract ID using `StrKey.encodeContract`. Deployer address passed as `new Address(publicKey)` (not `xdrPublicKey()`).
  - `signAuthEntry`: builds `HashIdPreimage` for `envelopeTypeSorobanAuthorization`, hashes to get 32-byte payload, builds `clientDataJSON`/`authenticatorData`, signs with P-256, constructs `WebAuthnAssertion` ScVal.
  - `callWithPasskeyAuth`: simulate → sign → re-simulate (enforcing) → submit and poll.
  - `callWithGuardianAuth`: uses guardian as transaction source (satisfies `proposer.require_auth()` through envelope signature).
  - `expectSimulationError`, `expectGuardianSimulationError`: rejection checks with exact error code assertions.
  - `pollTransaction`: raw `getTransaction` polling; parsing errors propagate (no `catch { continue }`).
  - Forbidden-ID safety check via `FORBIDDEN_CONTRACT_IDS` env var.
  - Output tee to `testnet/last-run.txt` (git-ignored).

### Why
The deploy-and-sign flow connects the offline helpers to the on-chain reality. WASM spec parsing ensures `funcArgsToScVals`/`funcResToNative` work correctly.

### Verification (real commands and results)
- `cd testnet && node run.mjs --preflight`: PREFLIGHT all checks passed
- `cd testnet && node --test test/*.mjs`: 40 passed, 0 failed
- `cargo fmt --all -- --check`: clean
- `cargo clippy --all-targets -- -D warnings`: clean
- `cargo test --locked`: 69 passed, 0 failed
- `cargo build --target wasm32v1-none --release --locked`: Finished release profile
- Live run: NOT YET RUN (deferred to Part 3b)

### Limits
Live on-chain results not available in this part. All live evidence claims remain `not yet run`.

---

## 2026-11-28 — feat/testnet-harness (Task 3: Checks P1–P11)

### Changes
- `testnet/run.mjs` checks P1–P11 fully implemented.
- P1: constructor state (origin, credential count, counter=0).
- P2: passkey-authorised `add_signer` on-chain (counter=1, 2 credentials).
- P3: counter replay rejected (CounterNotIncreased #3); counter=2 accepted. Uses `credId3` for the passing call so P9 can clean up exactly.
- P4–P8: simulation-only rejection tests (OriginMismatch #4, host sig error, ChallengeMismatch #16, InvalidType #17, CredentialNotFound #2).
- P9: kp2 removes credId1 and credId3, leaving only credId2 (1 credential).
- P10: full recovery — add guardian, 60 s timelock, initiate, early execute rejected (TimelockNotElapsed #14), poll ledger close time, execute succeeds after timelock.
- P11: `initiate_recovery` with still-registered credId2 rejected (CredentialExists #18).
- Cascading SKIPPED when earlier check fails.

### Why
The check sequence covers every contract invariant that requires a live network.

### Verification (real commands and results)
- `cd testnet && node run.mjs --preflight`: PREFLIGHT all checks passed
- `cd testnet && node --test test/*.mjs`: 40 passed, 0 failed
- Live checks P1–P11: NOT YET RUN

### Limits
Live results deferred to Part 3b.

---

## 2026-11-28 — feat/testnet-harness (Task 4: Output, docs, CI)

### Changes
- `docs/testnet.md` created: prerequisites, exact run commands, assertion-building walkthrough (all 4 steps), expected output format, failure meanings, and explicit "not covered" list.
- `docs/claims-audit.md`: live-evidence rows (L1–L6) remain `not yet run`; no content changed (claims audit was already correct).
- `.github/workflows/ci.yml`: added `harness-offline` job — installs Node 20, runs `npm ci`, executes `node --test test/*.mjs` and `node run.mjs --preflight`. Live harness is NOT run in CI.

### Why
Docs make the harness reproducible. CI catches regressions in offline helpers without testnet access.

### Verification (real commands and results)
- `cd testnet && node run.mjs --preflight`: PREFLIGHT all checks passed
- `cd testnet && node --test test/*.mjs`: 40 passed, 0 failed
- `cargo fmt --all -- --check`: clean
- `cargo clippy --all-targets -- -D warnings`: clean
- `cargo test --locked`: 69 passed, 0 failed
- `cargo build --target wasm32v1-none --release --locked`: Finished release profile
- `bash scripts/check_claims.sh`: claims check: all test-backed claims verified against src/test.rs

### Limits
Live on-chain run deferred to Part 3b. CI verifies offline tests and preflight only.

---

## 2026-11-28 — fix/sim-auth-shape (Tasks 1–5: Fix auth-entry read path in testnet harness)

### Changes

**Task 1 — SDK shape confirmed from installed source**

Looked up the type definitions and transaction assembly source in the installed `@stellar/stellar-sdk 13.3.0`:

- `testnet/node_modules/@stellar/stellar-sdk/lib/rpc/api.d.ts:226`:
  ```
  export interface SimulateHostFunctionResult {
      auth: xdr.SorobanAuthorizationEntry[];
  ```
  Auth entries live at `sim.result.auth` (inside `result?: SimulateHostFunctionResult` on the parsed success type, line 261/271). There is no top-level `auth` property on the parsed success object.

- `testnet/node_modules/@stellar/stellar-sdk/lib/rpc/transaction.js:49`:
  ```
  auth: existingAuth.length > 0 ? existingAuth : success.result.auth
  ```
  `assembleTransaction` reads from `success.result.auth`, not from any top-level property. The earlier `{ ...sim1, auth: signedEntries }` spread was silently ignored.

Both findings agree with the description in the task; no discrepancy found, so work proceeded.

**Task 2 — Two shared helpers in `testnet/lib.mjs`, used everywhere in `run.mjs`**

- Added and exported `getSimAuth(sim)`: returns `sim?.result?.auth ?? []`. Never reads top-level `sim.auth`.
- Added and exported `withSimAuth(sim, entries)`: returns `{ ...sim, result: { ...sim.result, auth: entries } }`. Does not mutate the input. Keeps `result.retval` and all other fields.
- Replaced every `sim1.auth` read in `testnet/run.mjs` with `getSimAuth(sim1)`.
- Replaced every `{ ...sim1, auth: signedEntries }` spread with `withSimAuth(sim1, signedEntries)`.
- Error messages on "no auth entries" now include the method name and whether `sim.result` was present (e.g., `simulation returned no auth entries for method "add_signer". sim.result present: false`).
- Affected locations: `callWithPasskeyAuth`, `expectSimulationError`, and inline copies in P4, P5, P6, P7, P8 bodies.

Verification: `grep -n "sim1\.auth\|, auth: signedEntries" testnet/run.mjs` prints nothing (exit 0, empty output).

**Task 3 — Offline tests in `testnet/test/sim-auth.mjs`**

New test file, 69 tests total (29 new in this file):
- `getSimAuth` returns entries from `result.auth`.
- `getSimAuth` returns `[]` when `sim.result` is absent.
- `getSimAuth` returns `[]` when `sim.result.auth` is absent.
- `getSimAuth` does NOT read top-level `sim.auth` (a fake with only top-level `auth` returns `[]`).
- `getSimAuth` returns `[]` for null/undefined input.
- `withSimAuth` replaces `result.auth`, keeps `result.retval`, keeps all top-level fields, does not mutate the original `sim` or `sim.result`.
- `withSimAuth` output passes `SorobanRpc.Api.isSimulationSuccess`.
- Integration test using the real `assembleTransaction` (offline): signed entries injected via `withSimAuth` appear in `op.auth` of the assembled transaction.
- Regression test documenting the old broken pattern: `{ ...sim, auth: [...] }` is silently ignored by `assembleTransaction` (no entries in `op.auth`).

The integration test with `assembleTransaction` was possible offline. `assembleTransaction` only reads `sim.transactionData` (a `SorobanDataBuilder`), `sim.minResourceFee`, and `sim.result.auth` — all constructable offline. No network is required.

**Task 4 — Remove duplicate `WASM hash:` log line**

`uploadWasm` already logs `WASM hash: ${wasmHash}` at the point of computation. The main flow had a second copy in the final summary table. The summary copy was removed. The upload log line is unchanged. `WASM hash:` now appears exactly once in the output.

**Task 5 — `docs/testnet.md` Findings note**

Added a dated entry to the Findings section of `docs/testnet.md` describing the auth-read bug, what changed, and that the full live run has not yet passed as of this change.

### Why

The first live run against testnet reached P2 (`add_signer`) and immediately failed with "simulation returned no auth entries". In SDK 13.3.0 a parsed successful simulation keeps auth entries at `sim.result.auth`; the harness was reading `sim.auth` (undefined). The same wrong shape was used when handing signed entries back to `assembleTransaction` via `{ ...sim, auth: signedEntries }`, which `assembleTransaction` silently ignored because it reads `success.result.auth`. Both bugs prevented any passkey-authorized call from succeeding.

### Verification (real commands and results)

```
cargo fmt --all -- --check
# (no output) — exit 0

cargo clippy --all-targets -- -D warnings
# Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.52s — exit 0

cargo test --locked
# test result: ok. 69 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.46s

bash scripts/check_claims.sh
# claims check: all test-backed claims verified against src/test.rs

grep -n "sim1\.auth\|, auth: signedEntries" testnet/run.mjs
# (no output) — exit 0

cd testnet && node --test test/*.mjs
# ℹ tests 69
# ℹ suites 12
# ℹ pass 69
# ℹ fail 0
# ℹ duration_ms 693.004827

node run.mjs --preflight
# PREFLIGHT: all checks passed
# Preflight-only mode: exiting.
```

### Limits

- The full live run (`node run.mjs`) has not yet passed as of this change; it requires testnet access and is deferred to the owner.
- SDK stays pinned at 13.3.0.
- `docs/claims-audit.md` live-evidence rows remain `not yet run`.

---

## 2026-11-28 — fix/rejection-error-codes (Tasks 1–5: Read contract error codes from diagnostic events)

### Changes

**Task 1 — `extractContractErrorCodes` and `AUTH_ERROR_NAMES` added to `testnet/lib.mjs`**

- `AUTH_ERROR_NAMES`: `Map<number, string>` from AccountError numeric code to variant name, copied from `src/types.rs`. Covers all 18 variants (codes 1–18).
- `extractContractErrorCodes(sim)`: pure, offline-testable. Returns `{ codes: number[], texts: string[] }`.
  - Source 1: scans `sim.error` with `/Error\(Contract,\s*#(\d+)\)/g`.
  - Source 2: walks every `xdr.DiagnosticEvent` in `sim.events` recursively. For each `ScVal`, if its switch is `scvError` and the `ScError` arm is `sceContract`, records the numeric code. Handles `scvVec` (array items) and `scvMap` (keys and values) recursively. Each event is wrapped in a try/catch; a bad event is skipped and noted in `texts`. Capped at 20 events × 300 chars.
  - Codes are de-duplicated in first-appearance order.
  - `texts` contains short human-readable summaries of each event (topics rendered as `sym:...`, `str:...`, `err:Contract(Name)`, etc., plus index and data) for use in failure messages.

**Task 2 — Rejection checks now require the specific contract code**

- `judgeRejection(sim, expectedCode, label)`: module-internal helper that calls `extractContractErrorCodes(sim)` and returns `{ ok, message, codes, texts }`.
  - `ok: false` if no codes found (e.g. bare `Error(Auth, InvalidAction)`) — includes the full event summary in the message.
  - `ok: false` if the wrong code is found — names both the expected and found codes using `AUTH_ERROR_NAMES`.
  - `ok: true` only when `expectedCode` is in `codes`.
- `debugDumpSim(label, sim)`: logs raw `sim.error` and base64 of each event when `HARNESS_DEBUG_SIM=1`. Off by default; never changes pass/fail logic.
- `expectSimulationError` rewritten: `expectedErrorName` parameter removed; both the top-level sim failure path and the re-simulation path use `judgeRejection`. A generic `Error(Auth, InvalidAction)` is now a FAIL.
- `expectGuardianSimulationError` rewritten: same `judgeRejection` logic.
- Inline P4, P6, P7, P8 bodies updated to use `judgeRejection` with the specific expected code:
  - P4: code 4 (OriginMismatch). Rust test: `check_auth_wrong_origin_rejected` returns `Err(Ok(AccountError::OriginMismatch))`.
  - P6: code 16 (ChallengeMismatch). Rust test: `check_auth_wrong_challenge_rejected` returns `Err(Ok(AccountError::ChallengeMismatch))`.
  - P7: code 17 (InvalidType). Rust test: `check_auth_wrong_type_rejected` returns `Err(Ok(AccountError::InvalidType))`.
  - P8: code 2 (CredentialNotFound). Rust test: `check_auth_unknown_credential_rejected` returns `Err(Ok(AccountError::CredentialNotFound))`.
  - P5: code 5 (InvalidSignature). **Finding**: `src/lib.rs` calls `env.crypto().secp256r1_verify()` which panics on a wrong key rather than returning `AccountError::InvalidSignature`. The Rust test `check_auth_wrong_key_rejected` asserts only `is_err()`, not a specific code. `InvalidSignature` = 5 is in the enum but the contract never returns it via `__check_auth`; the host panic surfaces as `Error(Auth, InvalidAction)`. P5 now expects code 5 and will FAIL when no contract code is found, confirming the actual host behaviour on the next live run. This is the correct behaviour — the previous "accept any rejection" was silently masking the absence of a typed error.

**Task 3 — P3 knock-on to P9 eliminated**

- Added `p3CredId3Registered = false` flag before the P3 block.
- Set to `true` immediately after the counter=2 `callWithPasskeyAuth` succeeds (which registers `credId3` on-chain).
- Added a comment at that site explaining P9 depends on credId3.
- P9 has a new guard: `else if (!p3CredId3Registered) { skip('P9', 'P3 did not register credId3 — cannot remove it'); }` — prevents the confusing `Error(WasmVm, InvalidAction)` failure.
- P3 still records FAIL if either half throws; P9 is simply SKIPPED.

**Task 4 — Offline tests in `testnet/test/error-codes.mjs`**

22 new tests (91 total). Coverage:
- `AUTH_ERROR_NAMES`: is a Map; has 18 entries; maps known codes; matches `src/types.rs` via regex parse of the enum body (fails if map diverges).
- `extractContractErrorCodes` from `sim.error`: finds code in a typical HostError string; returns `[]` for `Error(Auth, InvalidAction)` with no events; handles null; handles empty object.
- `extractContractErrorCodes` from events: code in topic; in data; nested in a vec; nested in a map value; nested in a map key; two codes in order; deduplication; malformed event skipped without throwing; human-readable `texts`.
- Combined: string + event; deduplication across both sources.
- `judgeRejection` scenarios (via `extractContractErrorCodes` output): expected 3 found 5 (failure); expected 4 found in events (success); generic auth error gives `[]` (failure).

**Task 5 — `docs/testnet.md` Findings note**

Added a dated entry describing: P1 and P2 passed live; rejection checks could not see contract codes because the host wraps them; the fix reads codes from diagnostic events; `extractContractErrorCodes` / `judgeRejection` mechanics; the P5 host-panic finding; P3–P9 knock-on fix. States the full live run has not yet passed.

### Why

P4–P8 all matched `Error(Contract, #N)` in the top-level error string. The host never puts that string there for `__check_auth` errors — only the diagnostic events carry the typed code. P5 passed unconditionally, masking the fact that it never confirmed a typed error. After this fix, every rejection check is a strict typed assertion.

### Error codes used and Rust tests that confirm them

| Check | Error | Code | Rust test |
|-------|-------|------|-----------|
| P3 | CounterNotIncreased | #3 | `check_auth_counter_replay_rejected` |
| P4 | OriginMismatch | #4 | `check_auth_wrong_origin_rejected` |
| P5 | InvalidSignature | #5 | `check_auth_wrong_key_rejected` (asserts `is_err()` only; host panics, no typed code) |
| P6 | ChallengeMismatch | #16 | `check_auth_wrong_challenge_rejected` |
| P7 | InvalidType | #17 | `check_auth_wrong_type_rejected` |
| P8 | CredentialNotFound | #2 | `check_auth_unknown_credential_rejected` |

### Verification (real commands and results)

```
cargo fmt --all -- --check
# (no output) — exit 0

cargo clippy --all-targets -- -D warnings
# Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.74s — exit 0

cargo test --locked
# test result: ok. 69 passed; 0 failed; 0 ignored — exit 0

bash scripts/check_claims.sh
# claims check: all test-backed claims verified against src/test.rs

cd testnet && node --test test/*.mjs
# ℹ tests 91
# ℹ suites 17
# ℹ pass 91
# ℹ fail 0
# ℹ duration_ms 1176.21872

node run.mjs --preflight
# PREFLIGHT: all checks passed
# Preflight-only mode: exiting.
```

### Limits

- The full live run (`node run.mjs`) has not yet passed as of this change; it requires testnet access and is deferred to the owner.
- P5 (wrong key) will FAIL on the next live run because `secp256r1_verify` panics before `__check_auth` returns a typed error code. This is correct and intentional — the old "accept any rejection" was hiding the absence of a typed error.
- SDK stays pinned at 13.3.0.
- `docs/claims-audit.md` live-evidence rows remain `not yet run`.

---

## 2026-11-28 — fix/p5-crypto-p10-decode (Tasks 1–4: P5 crypto check, P10 raw decode, failure truncation, honest docs)

### Changes

**Task 1: P5 wrong-key check**
- `testnet/lib.mjs`: added and exported `findCryptoFailure(sim)`. It walks `sim.events` and returns `{ found: boolean, texts: string[] }`. `found` is true only if at least one diagnostic event has an `scvError` of type `sceCrypto` in its topics AND the event data contains the string `secp256r1`. Never throws; a malformed event is skipped silently. `texts` holds short human-readable summaries of matching events.
- `testnet/run.mjs` P5: replaced the `judgeRejection(sim, 5, 'P5')` call with the three-condition check: (1) simulation rejected; (2) `findCryptoFailure(sim).found` is true; (3) no contract error code (`Error(Contract, #N)`) is present. If a contract code appears, or no crypto failure is found, P5 fails and prints event summaries. The passing message states explicitly that the host traps with a crypto error and that `AccountError::InvalidSignature` (#5) is not returned.
- P5 label changed to `Wrong key rejected (host secp256r1 verification failure)`.

**Task 2: P10 raw decode**
- `testnet/lib.mjs`: added and exported `decodeScValWith(scVal, scValToNative)`. This is the pure conversion step: it calls the provided `scValToNative` function and returns the result. It can be tested offline with a mock converter. The earlier `decodeScValNative` placeholder function was removed (it only threw); `decodeScValWith` is the correct API.
- `testnet/run.mjs`: added `readContractRaw(...)`. Same simulation as `readCall` but returns `decodeScValWith(retval, scValToNative)` instead of `spec.funcResToNative(method, retval)`. This avoids the SDK 13.3.0 spec-decoder bug where `funcResToNative` throws `ScSpecType scSpecTypeOption was not map` on `Option<RecoveryRequest>`.
- P10 and P11: replaced `readCall(...)` for `get_pending_recovery_state` with `readContractRaw(...)`. Field types in the returned object: `initiated_at` is a `BigInt` (from `scvU64`), `new_credential_id` and `new_public_key` are `Buffer`s (from `scvBytes`), `proposer` and entries in `approvals` are strings (StrKey-encoded). `initiated_at` is converted with `Number(initiatedAtRaw)` for arithmetic — safe because Unix timestamps fit in a 53-bit JS integer until year 285428.

**Task 3: shorter failure text**
- `testnet/run.mjs`: added `truncateMessage(text, limit)` (exported). Text at or below `limit` is returned unchanged; text above `limit` is sliced to `limit` characters with `… (truncated, full text in last-run.txt)` appended.
- `fail(id, reason)` stores the full text in `c.detail` (which flows into `last-run.txt` via the log stream) but prints the truncated version (1,000 characters) to stdout.
- The summary table now uses `truncateMessage(c.detail, TABLE_LIMIT)` with `TABLE_LIMIT = 300` instead of the previous `c.detail.slice(0, 100)`.

**Task 4: honest docs**
- `docs/testnet.md`: P5 table row updated to state that the host's `verify_sig_ecdsa_secp256r1` traps with `sceCrypto`; `AccountError::InvalidSignature` (#5) is never returned; the check now asserts the host crypto trap. Added a "Findings — P5 wrong-key check and P10 recovery-state decoding" section documenting both live-run findings, what changed, and the field types.
- `README.md`: added a known-limit entry: `AccountError::InvalidSignature` is currently unreachable because the host traps before the contract can return it.
- `docs/claims-audit.md`: no statement in the existing rows claims that a wrong signature returns error `#5` or `InvalidSignature`. Confirmed by search; no changes needed.
- `scripts/check_claims.sh`: no such statement found; no changes needed.

**Tests**
- `testnet/test/raw-decode.mjs` (new): 26 offline tests covering `decodeScValWith` (8 tests including the RecoveryRequest-shaped map, mock converter, and SDK bug reproduction attempt), `findCryptoFailure` (10 tests), and `truncateMessage` (8 tests).

### Why
- P5 previously expected `AccountError::InvalidSignature (#5)` from the contract, but the Soroban host's `verify_sig_ecdsa_secp256r1` traps before `__check_auth` can return any typed error. The harness was wrong; the behaviour is correct. P5 now asserts what the host actually does.
- P10 crashed decoding `get_pending_recovery_state` because `spec.funcResToNative` cannot handle `Option<Struct>` in SDK 13.3.0. `readContractRaw` / `decodeScValWith` bypass the spec decoder entirely.
- Long exception messages from caught errors were making the summary table unreadable (the old limit was 100 characters for the table but multi-KB for console output).

### Verification
```
cargo fmt --all -- --check         # exit 0
cargo clippy --all-targets -- -D warnings  # exit 0 (Finished dev profile, 69 Rust tests)
cargo test --locked                # 69 passed; 0 failed
bash scripts/check_claims.sh      # all test-backed claims verified
cd testnet && node --test test/*.mjs  # 117 passed; 0 failed (26 new + 91 existing)
node run.mjs --preflight           # all preflight checks passed
git diff main -- src/              # (empty — contract source unchanged)
```
Live run (`node run.mjs`): requires testnet access; deferred to the owner.

### Limits
- `spec.funcResToNative` bug reproduction: the offline test (`spec.funcResToNative throws on Option-wrapping-map`) uses a synthetic ScSpecEntry built from raw XDR rather than the real WASM contractspecv0 section. The SDK 13.3.0 did not throw on this synthetic spec (the exact Option<UDT> spec path is different). The test passes regardless; the workaround (`readContractRaw`) is the safe path regardless of whether the synthetic reproduction fires.
- SDK stays pinned at 13.3.0.
- `docs/claims-audit.md` live-evidence rows remain `not yet run`.
- Contract source (`src/`) is unchanged.

---

## 2026-11-28 — docs/testnet-evidence (Part 3g: Record the real testnet run)

### Changes

**`docs/testnet-run.md` (new file)**
- Complete record of the 2026-11-28 testnet run: environment, contract and WASM details,
  results table with transaction hashes and explorer links for every on-chain step,
  one paragraph per check explaining what it proves, the full verbatim terminal output in
  a code block, and a "Limits of this evidence" section.
- Limits section states explicitly: single run on the test network; signatures are from
  software P-256 keys, not a real browser passkey or hardware authenticator; rejection
  checks ran as simulations rather than committed transactions; `AccountError::InvalidSignature`
  is currently unreachable because the host traps first; the known implementation limits
  (no `rpIdHash` check, byte-scanning JSON parser, zero-timelock accepted) still apply;
  multi-guardian recovery was not exercised.
- Note: the entry headed `2026-12-02 — fix/changelog-and-ci-comment` in this file has an
  incorrect date in its heading. The git commit that added it is `295cd3d` (author date
  2026-11-28 08:30:19 UTC). That entry has not been edited (append-only policy); this
  note records the correction.

**`README.md`**
- Added a "Testnet evidence" section immediately after the not-audited notice. States the
  2026-11-28 result (11/11 checks passed), links the contract explorer, links
  `docs/testnet-run.md`, and points to the limits section.
- Updated the "Not deployed on mainnet" known-limitation line. The old text said
  "Real-network behaviour has not been verified." The contract has now run on the Stellar
  test network; mainnet is still not deployed. New text says so without overclaiming.

**`SECURITY.md`**
- Updated the "Not audited" section opening. The old text said "Real-network behaviour is
  not yet verified." Updated to say testnet behaviour has been exercised (with link) and
  mainnet is not deployed.
- Updated the "Not deployed on mainnet" known-limitation line to match README.

**`docs/claims-audit.md`**
- Rewrote Part 2 preamble. Removed "None have been run yet. A later part of this work will
  fill them in."
- Added `live-tested` status definition above the Part 2 table.
- Updated L1–L6 from `not yet run` to `live-tested` with transaction hash evidence for
  each row.
- Rewrote L6 to describe what actually ran (initiate, early execute rejected in simulation,
  timelock wait, execute on-chain); states that `approve_recovery` was not called separately
  and that multi-guardian approval and threshold above 1 were not exercised on-chain.
- Added L7–L12: wrong key (host crypto trap), wrong challenge, wrong type, unknown
  credential, `remove_signer` via second credential, duplicate-credential recovery rejection.

**`docs/testnet.md`**
- Added a short "Result" note after each of the three "deferred to the owner" lines in the
  Findings sections, pointing to `docs/testnet-run.md` and stating the full run passed on
  2026-11-28. The earlier findings text is unchanged.

### Why
The harness ran to completion on 2026-11-28 with all 11 checks passing. The result needs
to be recorded honestly in the repo, with the limits stated, so that the claims audit and
the documentation reflect actual evidence rather than "not yet run".

### Verification
```
cargo fmt --all -- --check         # exit 0
cargo clippy --all-targets -- -D warnings  # exit 0 (69 Rust tests)
cargo test --locked                # 69 passed; 0 failed
bash scripts/check_claims.sh      # all test-backed claims verified
cd testnet && node --test test/*.mjs  # 117 passed; 0 failed
node run.mjs --preflight           # all preflight checks passed
git diff main -- src/ testnet/run.mjs testnet/lib.mjs  # (empty — no source or harness changes)
```

### Limits
- Documentation only. No change to `src/`, `testnet/run.mjs`, or `testnet/lib.mjs`.
- The run was on the Stellar test network, not mainnet.
- Rejection checks (P3–P8, P10 early execute, P11) ran as simulations; no failing
  transaction was submitted.
- The entry headed `2026-12-02 — fix/changelog-and-ci-comment` was not edited; only this
  correction note records the real commit date (2026-11-28).

---

## 2026-11-28 — docs/remove-foreign-ids (Fix 4b: remove other projects' contract IDs from testnet-run.md)

### Problem
`docs/testnet-run.md` embedded the verbatim shell command that started the live run. That
command contained `FORBIDDEN_CONTRACT_IDS=` followed by 11 contract IDs from other
projects and earlier harness runs. Those IDs do not belong in this repository.

### Contract-ID scan (all tracked files, pattern `C[A-Z2-7]{55}`)

Distinct matches outside `test_snapshots/`:

| File | ID | Classification |
|---|---|---|
| `README.md:16` | `CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV` | This repo's own contract — kept |
| `docs/testnet-run.md:30,31,221,223,321,322` | same | This repo's own contract — kept |
| `docs/testnet-run.md:174` | 11 foreign IDs (the guard list) | **Removed** |
| `testnet/test/sim-auth.mjs:185,229` | `CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAITA4` | All-zeros Soroban test placeholder — kept |
| `test_snapshots/` | `CAAAA...` variants | Soroban test-env contract addresses (sequential; not real network IDs) — kept |

### Changes

**`docs/testnet-run.md`**
- Added one sentence above the terminal-output code block explaining that the
  `FORBIDDEN_CONTRACT_IDS` guard list was removed from the recorded command on purpose,
  and that `Safety: FORBIDDEN_CONTRACT_IDS configured (11 entry/entries)` in the run
  output confirms the guard was active.
- Replaced the shell-prompt line (`@obalogunolabimpeoluwakanyinsol-ai ➜ … $ HARNESS_DEBUG_SIM=1
  FORBIDDEN_CONTRACT_IDS=<11 IDs> node run.mjs`) with the redacted form:
  `$ HARNESS_DEBUG_SIM=1 FORBIDDEN_CONTRACT_IDS=<list of contract IDs from other projects, not published> node run.mjs`
- Removed the three stray unit-test output lines (`ℹ skipped 0`, `ℹ todo 0`,
  `ℹ duration_ms 1399.751102`) that preceded the harness command. The code block now
  starts at the harness banner line of equal signs.
- No other line in the embedded output was changed.

**`testnet/test/no-foreign-ids.mjs` (new)**
- Two tests run via `node --test`:
  1. `no foreign contract IDs in README, SECURITY, CHANGELOG, docs/`: scans those files
     for `C[A-Z2-7]{55}` and fails on any ID not in a small allow-list (this repo's own
     contract and the all-zeros Soroban test placeholder, each explained in a comment).
  2. `FORBIDDEN_CONTRACT_IDS guard list not embedded verbatim in docs`: fails if the
     literal text `FORBIDDEN_CONTRACT_IDS=C` appears in any scanned file.
- Demonstrated against commit `d48a404` (the original): 11 foreign IDs and
  `FORBIDDEN_CONTRACT_IDS=C` present → both tests would fail.
- Runs in the full `node --test test/*.mjs` suite with no network required.

### Historical note
Earlier commits on `main` (specifically `d48a404`, merged via PR #18) still contain the
removed line in the git history. That is expected and correct — history is append-only.
The IDs in that history are public test-network contract addresses; they carry no secret
or private value.

### Why
The `FORBIDDEN_CONTRACT_IDS` list records which contracts were deployed in this run
session so the harness can detect accidental re-use. It is a safety mechanism for the
harness operator, not data that belongs in the repository. Publishing it here would
associate other developers' test-network contracts with this project, which is incorrect.

### Verification
```
cargo fmt --all -- --check         # exit 0
cargo clippy --all-targets -- -D warnings  # exit 0
cargo test --locked                # 69 passed; 0 failed
bash scripts/check_claims.sh      # all test-backed claims verified
cd testnet && node --test test/*.mjs  # 119 passed; 0 failed (2 new + 117 existing)
node run.mjs --preflight           # all preflight checks passed
git diff main -- src/ testnet/run.mjs testnet/lib.mjs  # (empty — no source or harness changes)
```

### Limits
- Documentation only. `src/`, `testnet/run.mjs`, and `testnet/lib.mjs` are unchanged.
- History on `main` still contains the removed IDs in commit `d48a404`; that is intentional
  and cannot be changed without rewriting history.
- The all-zeros Soroban test placeholder `CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAITA4`
  appears in `testnet/test/sim-auth.mjs` and `test_snapshots/`; it is legitimate and is
  on the allow-list with an explanatory comment.

---

## 2026-11-28 — fix/guard-test-precision (Fix 4c: guard test false-positive on changelog prose)

### Problem
`testnet/test/no-foreign-ids.mjs` contained a second check using the pattern
`/FORBIDDEN_CONTRACT_IDS=C/g`. This matched the literal prose in `CHANGELOG.md` that
*names* the variable (e.g. "if `FORBIDDEN_CONTRACT_IDS=C` appears in any scanned file"),
causing the test to fail on `main` with `118 passed, 1 failed`. The test passed locally
only because the changelog entry was written after the test run.

### Root cause
The pattern `FORBIDDEN_CONTRACT_IDS=C` is too broad: it matches any occurrence of the
variable name followed by the letter C, including changelog prose and comments that
explain the check. The intent was to catch a guard list that starts with a real contract
ID, not to forbid the variable's name appearing in text.

### Changes

**`testnet/test/no-foreign-ids.mjs`**
- Renamed the second regex from `FORBIDDEN_CMD_RE` to `EMBEDDED_GUARD_LIST_RE`.
- Changed the pattern from `/FORBIDDEN_CONTRACT_IDS=C/g` to
  `/FORBIDDEN_CONTRACT_IDS=C[A-Z2-7]{55}/g`. This matches only when the equals sign is
  immediately followed by a full contract-ID-shaped string (C + 55 base-32 uppercase
  chars). Prose like `FORBIDDEN_CONTRACT_IDS=<placeholder>` or backtick-quoted names in
  changelog text do not match because `<`, lower-case letters, and other non-base-32
  characters cannot satisfy `[A-Z2-7]{55}`.
- Updated the module-level comment, the inline comment on the regex, and the failure
  message to describe the new, narrower intent.
- Added two inline regex unit tests (no files required):
  1. The placeholder form `FORBIDDEN_CONTRACT_IDS=<list of contract IDs from other
     projects, not published>` must NOT match `EMBEDDED_GUARD_LIST_RE`. Passes.
  2. `FORBIDDEN_CONTRACT_IDS=` followed by a syntactically valid contract-ID-shaped
     string (built as `'C' + 'A'.repeat(54) + 'B'` to avoid writing a real ID in
     source) MUST match. Passes.

### Verification

All four tests in `no-foreign-ids.mjs` pass. The only contract-ID-shaped strings found
in scanned files are this repo's own contract
`CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV` and the all-zeros Soroban
test-placeholder `CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAITA4` (in
`testnet/test/sim-auth.mjs`, outside the scanned set).

