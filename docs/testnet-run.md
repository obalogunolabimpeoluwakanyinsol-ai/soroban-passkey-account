# Testnet run — 2026-11-28

This page records one complete run of the testnet harness against the Stellar test network.
Every check passed. The [Limits of this evidence](#limits-of-this-evidence) section at the
bottom says what that does and does not mean.

---

## What was run

The harness in `testnet/` deploys a fresh instance of the `soroban-passkey-account` contract
to the Stellar test network, funds throwaway accounts via Friendbot, and exercises 11 checks
(P1–P11). It then prints a summary table and exits zero if all checks passed.

**Run environment:**
| Item | Value |
|---|---|
| Date | 2026-11-28, started 13:21:25 UTC |
| Node.js | 24.22.2 |
| `@stellar/stellar-sdk` | 13.3.0 |
| Network | `Test SDF Network ; September 2015` |
| Accounts | Throwaway keypairs funded through Friendbot |
| Environment | GitHub Codespace |
| Elapsed | 119.6 s |
| Commit | `3338644d9ee2b9c951ba710ef44320f4d39e9969` (tip of `main` after the P5/P10 fix merge) |

**Contract deployed in this run:**
| Item | Value |
|---|---|
| Contract ID | `CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV` |
| Contract explorer | <https://stellar.expert/explorer/testnet/contract/CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV> |
| WASM SHA-256 | `31e580a896242c72e625b006d6cb8d9afc6a5f274ee74be5bfeb367505c40c18` |
| WASM size | 36,243 bytes (release build) |

---

## How to reproduce

The commands below are taken verbatim from [`docs/testnet.md`](testnet.md). No private
values are needed: the harness generates fresh throwaway accounts on every run and funds
them through Friendbot.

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

The optional `FORBIDDEN_CONTRACT_IDS` variable (comma-separated contract IDs) prevents
the harness from accidentally re-testing a fixed contract from an earlier run. It was
set in the recorded run to guard against repeating contracts from the same session's
failed attempts; its value has no effect on a fresh run with a new account.

Full console output is also written to `testnet/last-run.txt` (git-ignored).

---

## Results table

| Check | On-chain or simulation | Result | Transaction hash |
|---|---|---|---|
| **WASM upload** | on-chain | SUCCESS | [`e232d035…`](https://stellar.expert/explorer/testnet/tx/e232d0355c05b67a877d24850bd6e57b33ca3c38ce986ba6b64c0bcb180a979f) |
| **Deploy** | on-chain | SUCCESS | [`050cbdb3…`](https://stellar.expert/explorer/testnet/tx/050cbdb3288cef55823d7b340edc1096d87fa60d38152c7c0c9b082dbdd051fd) |
| P1 Constructor state | read (simulation) | PASS | — |
| P2 Passkey assertion accepted | on-chain | PASS | [`ff0e5ed6…`](https://stellar.expert/explorer/testnet/tx/ff0e5ed68e0d7f08f15fe1c6f9f5d6c81b7c8be08272288bd01cd7ef036d725c) |
| P3 Replay rejected; counter=2 accepted | simulation + on-chain | PASS | replay: none; accepted: [`0e4728be…`](https://stellar.expert/explorer/testnet/tx/0e4728be4caf710629b0cbf4fe09ae66cf4416f029dc54992237acc298e45a20) |
| P4 Wrong origin rejected | simulation | PASS | — |
| P5 Wrong key rejected (host crypto trap) | simulation | PASS | — |
| P6 Wrong challenge rejected | simulation | PASS | — |
| P7 Wrong type rejected | simulation | PASS | — |
| P8 Unknown credential rejected | simulation | PASS | — |
| P9 Second credential removes two signers | on-chain | PASS | [`40b83a57…`](https://stellar.expert/explorer/testnet/tx/40b83a572d9b75b3f171ae0800ea375524ee4f2292b23f5980833f2b3f15d99a), [`41af9ed9…`](https://stellar.expert/explorer/testnet/tx/41af9ed9dc4a98f3cb2c58f853e8da2aec6e3e636bc34b7aeec1310ea0318a79) |
| P10 Recovery (add guardian → set timelock → initiate → early execute rejected → wait → execute) | simulation + on-chain | PASS | add\_guardian: [`f2869818…`](https://stellar.expert/explorer/testnet/tx/f2869818ef217b80a3add3817779ce39148f9f7a7905ccc0824cf076c1d95d4f); set\_timelock: [`50bb61cf…`](https://stellar.expert/explorer/testnet/tx/50bb61cf0f6125788b5e49382dd9a9c789ef2649d9d6d0b81b19c012090166e9); initiate: [`6ad65f99…`](https://stellar.expert/explorer/testnet/tx/6ad65f99e2d0a1a4e7d2cc386b515ee51a304bfb1b4234e3c2e13f811358f102); execute: [`59c49efc…`](https://stellar.expert/explorer/testnet/tx/59c49efc6e0cb4fcad822962b610c3aa952188764b29edba2e665bbeb7dc4491) |
| P11 Recovery with existing credential rejected | simulation | PASS | — |

**Overall: 11 checks, 11 passed, 0 failed, 0 skipped.**

The run's own output line: `RESULT: ALL CHECKS PASSED`

---

## What each check proved

**P1 — Constructor state.** After deployment the contract stored the allowed origin
`https://passkey-testnet.example.com`, one credential, and a counter of 0. This confirms
the constructor ran correctly on-chain and the initial state is readable.

**P2 — Passkey-authorised `add_signer` on-chain.** A secp256r1 assertion built by the
harness, laid out as a WebAuthn authenticator would (authenticatorData, clientDataJSON,
raw 64-byte r‖s signature), was accepted by `__check_auth` in a live transaction. After
the call the credential list grew to 2 and the stored counter became 1. This is the core
evidence that `__check_auth` works on-chain, including the counter write inside
`__check_auth` persisting to storage.

**P3 — Counter replay rejected; next counter accepted.** Replaying the counter value 1
(already used in P2) was rejected in simulation with `CounterNotIncreased` (#3). Counter
value 2 was then accepted on-chain. This confirms the per-credential counter replay
defence works against the live network.

**P4 — Wrong origin rejected.** An assertion carrying a different origin string in
`clientDataJSON` was rejected in simulation with `OriginMismatch` (#4). No transaction
was submitted.

**P5 — Wrong key rejected (host crypto trap).** An assertion signed with a different
P-256 key was rejected in simulation. The Soroban host's `verify_sig_ecdsa_secp256r1`
traps with a `sceCrypto` error (`failed secp256r1 verification`) before `__check_auth`
returns a typed contract error. As a result, `AccountError::InvalidSignature` (#5) is
*not* returned — the host aborts first. P5 asserts this real, observed behaviour: a
`sceCrypto` trap is present in the diagnostic events and no contract error code appears.

**P6 — Wrong challenge rejected.** An assertion where the challenge in `clientDataJSON`
did not match the signature payload was rejected in simulation with `ChallengeMismatch`
(#16). No transaction was submitted.

**P7 — Wrong WebAuthn type rejected.** An assertion with `"type":"webauthn.create"`
(instead of `"webauthn.get"`) was rejected in simulation with `InvalidType` (#17). No
transaction was submitted.

**P8 — Unknown credential rejected.** An assertion presenting a credential ID that the
contract does not hold was rejected in simulation with `CredentialNotFound` (#2). No
transaction was submitted.

**P9 — Second credential authorises signer removal.** Using the second credential added in
P2, two `remove_signer` calls succeeded on-chain, removing two credentials and leaving only
one. This confirms that any registered credential can authorise management operations, and
that `remove_signer` works correctly on-chain.

**P10 — Full recovery flow on real ledger time.** A guardian was added and the recovery
timelock was set to 60 seconds. Recovery was initiated (the initiator's approval counted
automatically, satisfying threshold 1). An immediate `execute_recovery` was rejected in
simulation with `TimelockNotElapsed` (#14). The harness then polled actual ledger close
timestamps until the timelock end was reached (12 polls, ~60 seconds), after which
`execute_recovery` succeeded on-chain and the recovery credential was added. This confirms
the timelock is enforced against real ledger time, not wall-clock time.

**P11 — Recovery cannot duplicate an existing credential.** Calling `initiate_recovery`
with a credential ID already registered in the contract was rejected in simulation with
`CredentialExists` (#18). No transaction was submitted.

---

## Earlier runs the same day

Before this run, two earlier harness attempts on 2026-11-28 stopped on harness bugs: the
first stopped because the pinned SDK's transaction-metadata parser failed on the testnet's
response format; the second stopped because auth entries were being read from the wrong
property in the simulation result. Each bug was diagnosed, fixed, tested offline, and
recorded in `CHANGELOG.md` before the next attempt.

---

## Terminal output (verbatim)

The full terminal output of the successful run follows. Long base64 debug lines have been
removed for readability; they were present in the original output and are preserved in
`testnet/last-run.txt` (git-ignored).

```
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 1399.751102
@obalogunolabimpeoluwakanyinsol-ai ➜ /workspaces/soroban-passkey-account/testnet (main) $ HARNESS_DEBUG_SIM=1 FORBIDDEN_CONTRACT_IDS=CAEWW3XEBPQB2QIOWFZS6A2FRJR4Y6E75BWJYUEQQITO7Q4BT5KPODNB,CDKAXWO4DF5V3PLW4NGMUTSG4PH66G6VULMX2F4JIHX2IFRLFPI7WMAD,CCSOYARHTTTE6I5WT27EHGQEHZZMNI6KNT6SCTWDYIK6TDJ3HA3RLYDW,CBIV5DVEAKHGS3KQMBJB6J4KPQIVOHKNFE2IDS7UADHWNBST466MKBWQ,CBKCMVFQZE7X6QA4VKAWE3IKBYUJBEBTTSGZY7BWQG3WFW52JC5UMZLQ,CAMFS53OQWTJREP5FTJHI2C7QFP24CU57R3MGTIYTLVMVNIIIC66D3VH,CASPY7BHTYBE77EELEPZRFMJJV3WN4B7SA4HWRL6YDOCDP72JCYH5VBX,CB3HSYHEVLFCFQJDJMBS52CH5S67FOBRTZTQT3O7JDHUF6CHQ72FNBM4,CDXYBKAOO26K2IUENI3QSRCJ2WMLEUMAAJFOLDTBHJPC2PV7ZWHVZTFT,CAGLTRPWKNFC6ZNE7KGYGIHDXI4CG4O456YU4ITNIX4SQTKZTCBRYLIJ,CD7Q7CBTZX2VJ2EZ3VOYEF5YUFSXWQQQGMWXC4JAKUPDL6DEW55KGWCG node run.mjs
=================================================================
soroban-passkey-account testnet harness
Started: 2026-11-28T13:21:25.906Z
=================================================================
=== PREFLIGHT ===
  OK: Node.js 24.22.2
  OK: WASM found at /workspaces/soroban-passkey-account/target/wasm32v1-none/release/soroban_passkey_account.wasm (36243 bytes)
  OK: @stellar/stellar-sdk 13.3.0
  OK: lib.mjs helpers imported
PREFLIGHT: all checks passed

Safety: FORBIDDEN_CONTRACT_IDS configured (11 entry/entries)

=== ACCOUNTS ===
  Payer:     GB67QUNHLITK3M24V4A72PQKO66X5XTRI6CR2MXKSN5DI5ALVQSHN2OC
  Guardian1: GALHNLHUGTISAGIMMDS6FRWSGYMPZZUAR37KTSG4MSIOAS3AMUB3J4GS
  Guardian2: GATNG6M62M66GQBSXLUMZHTHGO3QC6ZKGI4WQHQNL6YB3CO64LUX2WZY
  CredId1 (hex): 1e5febc233cb787601d8…
  CredId2 (hex): 5b0a0dfa24e007f64b46…
  CredId3 (hex): 346d6221fccf784ac0ca…
  CredIdRecovery (hex): be1ada5fcf3847b69005…
  PubKey1 (hex): 04f5d4afff30ab07a54f…

=== FUNDING ===
  Funding payer, guardian1, guardian2 via Friendbot (parallel)…
  Funded: GB67QUNHLITK3M24V4A72PQKO66X5XTRI6CR2MXKSN5DI5ALVQSHN2OC
  Funded: GATNG6M62M66GQBSXLUMZHTHGO3QC6ZKGI4WQHQNL6YB3CO64LUX2WZY
  Funded: GALHNLHUGTISAGIMMDS6FRWSGYMPZZUAR37KTSG4MSIOAS3AMUB3J4GS

=== WASM UPLOAD ===
  Uploading WASM (36243 bytes)…
  Submitting WASM upload…
  Submitted WASM upload → hash: e232d0355c05b67a877d24850bd6e57b33ca3c38ce986ba6b64c0bcb180a979f
  Explorer: https://stellar.expert/explorer/testnet/tx/e232d0355c05b67a877d24850bd6e57b33ca3c38ce986ba6b64c0bcb180a979f
  WASM upload: SUCCESS (hash: e232d0355c05b67a877d24850bd6e57b33ca3c38ce986ba6b64c0bcb180a979f)
  WASM upload confirmed (hash: e232d0355c05b67a877d24850bd6e57b33ca3c38ce986ba6b64c0bcb180a979f)
  WASM hash: 31e580a896242c72e625b006d6cb8d9afc6a5f274ee74be5bfeb367505c40c18
  WASM explorer: https://stellar.expert/explorer/testnet/contract?filter=wasm&hash=31e580a896242c72e625b006d6cb8d9afc6a5f274ee74be5bfeb367505c40c18

=== DEPLOY ===
  Deploying contract (salt: 0c97bc0a69b8b490632bf7e80fecba305203621edbbf3cdb3da1bd64cc93ae56)…
  Submitting contract deploy…
  Submitted contract deploy → hash: 050cbdb3288cef55823d7b340edc1096d87fa60d38152c7c0c9b082dbdd051fd
  Explorer: https://stellar.expert/explorer/testnet/tx/050cbdb3288cef55823d7b340edc1096d87fa60d38152c7c0c9b082dbdd051fd
  contract deploy: SUCCESS (hash: 050cbdb3288cef55823d7b340edc1096d87fa60d38152c7c0c9b082dbdd051fd)

  Contract ID:  CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV
  Deploy tx:    050cbdb3288cef55823d7b340edc1096d87fa60d38152c7c0c9b082dbdd051fd
  Explorer:     https://stellar.expert/explorer/testnet/contract/CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV
  Deploy tx:    https://stellar.expert/explorer/testnet/tx/050cbdb3288cef55823d7b340edc1096d87fa60d38152c7c0c9b082dbdd051fd

=== CHECKS ===

--- P1: Constructor state ---
  P1: PASS — origin="https://passkey-testnet.example.com", credentials=1, counter=0

--- P2: Passkey-authorised add_signer on-chain ---
  Submitting P2 add_signer…
  Submitted P2 add_signer → hash: ff0e5ed68e0d7f08f15fe1c6f9f5d6c81b7c8be08272288bd01cd7ef036d725c
  Explorer: https://stellar.expert/explorer/testnet/tx/ff0e5ed68e0d7f08f15fe1c6f9f5d6c81b7c8be08272288bd01cd7ef036d725c
  P2 add_signer: SUCCESS (hash: ff0e5ed68e0d7f08f15fe1c6f9f5d6c81b7c8be08272288bd01cd7ef036d725c)
  P2: PASS — SUCCESS tx: ff0e5ed68e0d7f08f15fe1c6f9f5d6c81b7c8be08272288bd01cd7ef036d725c — https://stellar.expert/explorer/testnet/tx/ff0e5ed68e0d7f08f15fe1c6f9f5d6c81b7c8be08272288bd01cd7ef036d725c — credentials=2, counter=1

--- P3: Counter replay (counter=1 again) rejected; counter=2 accepted ---
    [HARNESS_DEBUG_SIM] P3 replay counter=1: raw sim.error: HostError: Error(Auth, InvalidAction)
    P3 replay counter=1: rejected in simulation (no transaction) — expected CounterNotIncreased (#3); found #3 (CounterNotIncreased)
  Submitting P3 counter=2…
  Submitted P3 counter=2 → hash: 0e4728be4caf710629b0cbf4fe09ae66cf4416f029dc54992237acc298e45a20
  Explorer: https://stellar.expert/explorer/testnet/tx/0e4728be4caf710629b0cbf4fe09ae66cf4416f029dc54992237acc298e45a20
  P3 counter=2: SUCCESS (hash: 0e4728be4caf710629b0cbf4fe09ae66cf4416f029dc54992237acc298e45a20)
  P3: PASS — replay rejected (#3 CounterNotIncreased); counter=2 accepted (0e4728be4caf710629b0cbf4fe09ae66cf4416f029dc54992237acc298e45a20)

--- P4: Wrong origin rejected ---
    [HARNESS_DEBUG_SIM] P4: raw sim.error: HostError: Error(Auth, InvalidAction)
  P4: PASS — OriginMismatch (#4) — rejected in simulation (no transaction)

--- P5: Wrong key rejected (host secp256r1 verification failure) ---
    [HARNESS_DEBUG_SIM] P5: raw sim.error: HostError: Error(Auth, InvalidAction)
  P5: PASS — Wrong key rejected — host traps with sceCrypto secp256r1 failure. The host's verify_sig_ecdsa_secp256r1 traps before __check_auth returns a typed error; AccountError::InvalidSignature (#5) is NOT returned. Crypto events: event[2]: topics=[sym:error, err:sceCrypto] data=str:failed secp256r1 verification | event[3]: topics=[sym:error, err:sceCrypto] data=str:escalating error to VM trap from failed host function call: verify_sig_ecdsa_secp256r1

--- P6: Wrong challenge rejected ---
    [HARNESS_DEBUG_SIM] P6: raw sim.error: HostError: Error(Auth, InvalidAction)
  P6: PASS — ChallengeMismatch (#16) — rejected in simulation (no transaction)

--- P7: Wrong type (webauthn.create) rejected ---
    [HARNESS_DEBUG_SIM] P7: raw sim.error: HostError: Error(Auth, InvalidAction)
  P7: PASS — InvalidType (#17) — rejected in simulation (no transaction)

--- P8: Unknown credential id rejected ---
    [HARNESS_DEBUG_SIM] P8: raw sim.error: HostError: Error(Auth, InvalidAction)
  P8: PASS — CredentialNotFound (#2) — rejected in simulation (no transaction)

--- P9: Second credential authorises remove_signer ---
  Submitting P9 remove_signer(credId1) via kp2…
  Submitted P9 remove_signer(credId1) via kp2 → hash: 40b83a572d9b75b3f171ae0800ea375524ee4f2292b23f5980833f2b3f15d99a
  Explorer: https://stellar.expert/explorer/testnet/tx/40b83a572d9b75b3f171ae0800ea375524ee4f2292b23f5980833f2b3f15d99a
  P9 remove_signer(credId1) via kp2: SUCCESS (hash: 40b83a572d9b75b3f171ae0800ea375524ee4f2292b23f5980833f2b3f15d99a)
  Submitting P9 remove_signer(credId3) via kp2…
  Submitted P9 remove_signer(credId3) via kp2 → hash: 41af9ed9dc4a98f3cb2c58f853e8da2aec6e3e636bc34b7aeec1310ea0318a79
  Explorer: https://stellar.expert/explorer/testnet/tx/41af9ed9dc4a98f3cb2c58f853e8da2aec6e3e636bc34b7aeec1310ea0318a79
  P9 remove_signer(credId3) via kp2: SUCCESS (hash: 41af9ed9dc4a98f3cb2c58f853e8da2aec6e3e636bc34b7aeec1310ea0318a79)
  P9: PASS — SUCCESS txs: 40b83a572d9b75b3f171ae0800ea375524ee4f2292b23f5980833f2b3f15d99a, 41af9ed9dc4a98f3cb2c58f853e8da2aec6e3e636bc34b7aeec1310ea0318a79 — credentials=1

--- P10: Recovery on real ledger time ---
  Submitting P10 add_guardian…
  Submitted P10 add_guardian → hash: f2869818ef217b80a3add3817779ce39148f9f7a7905ccc0824cf076c1d95d4f
  Explorer: https://stellar.expert/explorer/testnet/tx/f2869818ef217b80a3add3817779ce39148f9f7a7905ccc0824cf076c1d95d4f
  P10 add_guardian: SUCCESS (hash: f2869818ef217b80a3add3817779ce39148f9f7a7905ccc0824cf076c1d95d4f)
  Submitting P10 set_recovery_timelock…
  Submitted P10 set_recovery_timelock → hash: 50bb61cf0f6125788b5e49382dd9a9c789ef2649d9d6d0b81b19c012090166e9
  Explorer: https://stellar.expert/explorer/testnet/tx/50bb61cf0f6125788b5e49382dd9a9c789ef2649d9d6d0b81b19c012090166e9
  P10 set_recovery_timelock: SUCCESS (hash: 50bb61cf0f6125788b5e49382dd9a9c789ef2649d9d6d0b81b19c012090166e9)
  Submitting P10 initiate_recovery…
  Submitted P10 initiate_recovery → hash: 6ad65f99e2d0a1a4e7d2cc386b515ee51a304bfb1b4234e3c2e13f811358f102
  Explorer: https://stellar.expert/explorer/testnet/tx/6ad65f99e2d0a1a4e7d2cc386b515ee51a304bfb1b4234e3c2e13f811358f102
  P10 initiate_recovery: SUCCESS (hash: 6ad65f99e2d0a1a4e7d2cc386b515ee51a304bfb1b4234e3c2e13f811358f102)
    [HARNESS_DEBUG_SIM] P10 execute_recovery (too early): raw sim.error: HostError: Error(Contract, #14)
    P10 execute_recovery (too early): rejected in simulation (no transaction) — expected TimelockNotElapsed (#14); found #14 (TimelockNotElapsed)
    P10: execute_recovery immediately rejected with TimelockNotElapsed (#14) ✓
    P10: waiting for 60-second timelock to elapse (polling ledger time)…
    P10: ledger close time = 1795872139, timelock end = 1795872199
    P10: ledger close time = 1795872144, timelock end = 1795872199
    P10: ledger close time = 1795872149, timelock end = 1795872199
    P10: ledger close time = 1795872154, timelock end = 1795872199
    P10: ledger close time = 1795872159, timelock end = 1795872199
    P10: ledger close time = 1795872164, timelock end = 1795872199
    P10: ledger close time = 1795872174, timelock end = 1795872199
    P10: ledger close time = 1795872179, timelock end = 1795872199
    P10: ledger close time = 1795872184, timelock end = 1795872199
    P10: ledger close time = 1795872189, timelock end = 1795872199
    P10: ledger close time = 1795872194, timelock end = 1795872199
    P10: ledger close time = 1795872199, timelock end = 1795872199
  Submitting P10 execute_recovery (after timelock)…
  Submitted P10 execute_recovery (after timelock) → hash: 59c49efc6e0cb4fcad822962b610c3aa952188764b29edba2e665bbeb7dc4491
  Explorer: https://stellar.expert/explorer/testnet/tx/59c49efc6e0cb4fcad822962b610c3aa952188764b29edba2e665bbeb7dc4491
  P10 execute_recovery (after timelock): SUCCESS (hash: 59c49efc6e0cb4fcad822962b610c3aa952188764b29edba2e665bbeb7dc4491)
  P10: PASS — SUCCESS tx: 59c49efc6e0cb4fcad822962b610c3aa952188764b29edba2e665bbeb7dc4491 — https://stellar.expert/explorer/testnet/tx/59c49efc6e0cb4fcad822962b610c3aa952188764b29edba2e665bbeb7dc4491 — recovery credential added

--- P11: Recovery cannot replace existing credential ---
    [HARNESS_DEBUG_SIM] P11 initiate_recovery with existing credId2: raw sim.error: HostError: Error(Contract, #18)
    P11 initiate_recovery with existing credId2: rejected in simulation (no transaction) — expected CredentialExists (#18); found #18 (CredentialExists)
  P11: PASS — CredentialExists (#18) — rejected in simulation (no transaction)

=================================================================
SUMMARY
=================================================================
  Contract ID:  CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV
  Explorer:     https://stellar.expert/explorer/testnet/contract/CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV
  Elapsed:      119.6s

  ID   Status    Detail
  ---  --------  ------
  P1   PASS      origin="https://passkey-testnet.example.com", credentials=1, counter=0
  P2   PASS      SUCCESS tx: ff0e5ed68e0d7f08f15fe1c6f9f5d6c81b7c8be08272288bd01cd7ef036d725c — https://stellar.expert/explorer/testnet/tx/ff0e5ed68e0d7f08f15fe1c6f9f5d6c81b7c8be08272288bd01cd7ef036d725c — credentials=2, counter=1
  P3   PASS      replay rejected (#3 CounterNotIncreased); counter=2 accepted (0e4728be4caf710629b0cbf4fe09ae66cf4416f029dc54992237acc298e45a20)
  P4   PASS      OriginMismatch (#4) — rejected in simulation (no transaction)
  P5   PASS      Wrong key rejected — host traps with sceCrypto secp256r1 failure. The host's verify_sig_ecdsa_secp256r1 traps before __check_auth returns a typed error; AccountError::InvalidSignature (#5) is NOT returned. Crypto events: event[2]: topics=[sym:error, err:sceCrypto] data=str:failed secp256r1 verificat… (truncated, full text in last-run.txt)
  P6   PASS      ChallengeMismatch (#16) — rejected in simulation (no transaction)
  P7   PASS      InvalidType (#17) — rejected in simulation (no transaction)
  P8   PASS      CredentialNotFound (#2) — rejected in simulation (no transaction)
  P9   PASS      SUCCESS txs: 40b83a572d9b75b3f171ae0800ea375524ee4f2292b23f5980833f2b3f15d99a, 41af9ed9dc4a98f3cb2c58f853e8da2aec6e3e636bc34b7aeec1310ea0318a79 — credentials=1
  P10   PASS      SUCCESS tx: 59c49efc6e0cb4fcad822962b610c3aa952188764b29edba2e665bbeb7dc4491 — https://stellar.expert/explorer/testnet/tx/59c49efc6e0cb4fcad822962b610c3aa952188764b29edba2e665bbeb7dc4491 — recovery credential added
  P11   PASS      CredentialExists (#18) — rejected in simulation (no transaction)

RESULT: ALL CHECKS PASSED
```

---

## Limits of this evidence

1. **One run, one day, test network only.** This is a single harness run on 2026-11-28
   against the Stellar test network. It shows the contract works with this harness under
   these conditions, not that it is production-ready. The contract has not been
   independently audited.

2. **Software P-256 keys, not real passkeys.** The signatures come from P-256 keypairs
   generated in Node.js by the harness. The harness constructs `authenticatorData`,
   `clientDataJSON`, and the raw 64-byte signature in the same layout a WebAuthn
   authenticator would use, but no real browser passkey or hardware authenticator
   (Touch ID, Windows Hello, FIDO2 key) was involved.

3. **Rejection checks ran as simulations, not committed transactions.** P3 (replay),
   P4–P8 (wrong origin, wrong key, wrong challenge, wrong type, unknown credential),
   P10 (early execute), and P11 (duplicate credential) were all rejected in simulation
   against the live network. This shows the contract returns the expected error code in
   each case, but no failing transaction was submitted to the chain.

4. **`AccountError::InvalidSignature` is currently unreachable.** When the wrong key is
   used (P5), the Soroban host's `verify_sig_ecdsa_secp256r1` traps with a `sceCrypto`
   error before `__check_auth` can return a typed contract error. This means
   `AccountError::InvalidSignature` (#5) is never returned on the live network; the host
   aborts first. P5 asserts this real, observed behaviour rather than the error code.

5. **Known implementation limits apply.** The contract still does not check `rpIdHash`
   or the user-presence/user-verification flags in `authenticatorData`. It parses
   `clientDataJSON` by byte scanning rather than a full JSON parser. The owner can set a
   recovery timelock of zero (this run used 60 seconds so the wait was short). These are
   listed in the [Known limitations](../README.md#known-limitations) section of the
   README and in [SECURITY.md](../SECURITY.md).

6. **Multi-guardian recovery was not tested.** P10 used a single guardian with threshold
   1. The harness did not exercise `approve_recovery` as a separate call, a threshold
   above 1, or recovery with more than one guardian approving.
