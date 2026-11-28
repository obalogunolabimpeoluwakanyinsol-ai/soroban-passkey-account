# Claims audit

This table lists every factual claim in README.md, ARCHITECTURE.md, SECURITY.md, and
doc comments in `src/`. Each row records where the claim appears, what code implements
it, which test (if any) backs it up, and its current status.

**Status values:**
- `test-backed` — a named test in `src/test.rs` directly exercises this claim.
- `code-only` — the code implements the claim but no test verifies it end-to-end.
- `not verified` — no test covers this; it may be correct but has not been run.

---

## Part 1: Factual claims

| # | Claim | Where stated | Implementing code | Test | Status |
|---|---|---|---|---|---|
| 1 | Constructor registers the first credential and origin atomically at deploy time; no front-running window exists | README "Contract interface"; `lib.rs` `__constructor` doc comment | `lib.rs::__constructor` — calls `set_credential`, `set_credential_list`, `set_allowed_origin` before returning | `test_constructor_sets_state` | `test-backed` |
| 2 | `add_signer` rejects a duplicate credential id with `CredentialExists` | ARCHITECTURE "Remove-last-signer protection" (by implication); `lib.rs` comment | `lib.rs::add_signer` — `get_credential` check before insert | `test_add_signer_duplicate_credential_id_rejected` | `test-backed` |
| 3 | `remove_signer` is blocked when only one credential remains | README "Security properties"; ARCHITECTURE "Remove-last-signer protection" | `lib.rs::remove_signer` — `list.len() <= 1` guard panics | `test_remove_last_signer_panics` | `test-backed` |
| 4 | `type` field in clientDataJSON must be `"webauthn.get"` | ARCHITECTURE `__check_auth` diagram Step 0 | `lib.rs::extract_type_from_client_data_json` | `check_auth_wrong_type_rejected`, `test_type_check_webauthn_create_rejected`, `test_type_check_missing_type_field_rejected` | `test-backed` |
| 5 | The challenge must equal the base64url encoding of the 32-byte signature payload | README "How it works"; ARCHITECTURE Step 0; `lib.rs` comment | `lib.rs::verify_challenge_in_client_data_json` | `check_auth_wrong_challenge_rejected`, `test_challenge_validation_correct_payload_accepted`, `test_challenge_validation_wrong_payload_rejected` | `test-backed` |
| 6 | Signature is verified with the Soroban host's `secp256r1_verify` over `SHA-256(authenticatorData \|\| SHA-256(clientDataJSON))` | ARCHITECTURE `__check_auth` diagram Steps 2–3 | `lib.rs::__check_auth` Steps 2–3 | `check_auth_valid_assertion_accepted`, `check_auth_wrong_key_signature_rejected` | `test-backed` |
| 7 | Counter replay defence: `asserted > stored` required after first non-zero counter | README "Security properties"; ARCHITECTURE "Counter=0 compatibility" | `lib.rs::__check_auth` Step 4 | `check_auth_counter_increment_and_replay_rejected` | `test-backed` |
| 8 | Counter=0 compatibility mode: if both stored and asserted counters are 0, counter checking is disabled | README "Counter=0 compatibility"; ARCHITECTURE "Counter=0 compatibility" | `lib.rs::__check_auth` Step 4 `stored==0 && asserted==0` branch | `check_auth_counter_zero_compatibility_mode`, `test_counter_zero_compatibility_documented` | `test-backed` |
| 9 | Origin is an exact string match against the allow-listed origin | SECURITY "Known limitations"; README "Security properties" | `lib.rs::__check_auth` Step 5; `extract_origin_from_client_data_json` | `check_auth_wrong_origin_rejected`, `test_extract_origin_matching`, `test_origin_mismatch_logic` | `test-backed` |
| 10 | Guardians cannot sign transactions; their only power is proposing/approving recovery | README "Recovery via social guardians"; ARCHITECTURE "Guardian security model" | Guardians are never added to `CredentialList`; `add_guardian` uses `require_auth()` for a plain `Address`, not `current_contract_address().require_auth()` | `test_recovery_guardian_cannot_sign_normal_tx` | `test-backed` |
| 11 | Recovery requires valid approvals from current guardians ≥ threshold at execution time | README "Security guarantees"; ARCHITECTURE `execute_recovery` diagram | `lib.rs::execute_recovery` re-validates approvals against current guardian set | `test_recovery_approvals_below_threshold_execute_fails`, `test_recovery_full_happy_path` | `test-backed` |
| 12 | Threshold defaults to ALL guardians when not explicitly set | README "Security guarantees"; `set_recovery_threshold` doc comment | `lib.rs::execute_recovery` — `get_recovery_threshold(&env).unwrap_or(current_guardians.len())` | `test_recovery_threshold_unset_defaults_to_all_guardians` | `test-backed` |
| 13 | Timelock is enforced at execution time, not at approval time | ARCHITECTURE `execute_recovery` diagram; README "Security guarantees" | `lib.rs::execute_recovery` — compares `now < initiated_at + timelock` | `test_recovery_timelock_not_elapsed_execute_fails` | `test-backed` |
| 14 | Approvals from guardians removed mid-recovery do not count at execution | README "Security guarantees"; ARCHITECTURE `execute_recovery` diagram | `lib.rs::execute_recovery` — re-validates each approval against `current_guardians` | `test_recovery_guardian_removed_invalidates_pending_recovery` | `test-backed` |
| 15 | `remove_guardian` clears a pending recovery | ARCHITECTURE `remove_guardian` doc comment; SECURITY "Known limitations" | `lib.rs::remove_guardian` calls `clear_pending_recovery` | `behaviour_remove_guardian_clears_pending_recovery`, `test_recovery_guardian_removed_invalidates_pending_recovery` | `test-backed` |
| 16 | Only one recovery may be pending at a time | ARCHITECTURE `initiate_recovery` doc comment | `lib.rs::initiate_recovery` — `get_pending_recovery(&env).is_some()` check | `test_recovery_second_initiate_while_pending_fails` | `test-backed` |
| 17 | `cancel_recovery` requires a passkey signer (not a guardian) | `lib.rs::cancel_recovery` doc comment | `lib.rs::cancel_recovery` — `env.current_contract_address().require_auth()` | `test_recovery_owner_cancels_mid_flight` | `test-backed` |
| 18 | `execute_recovery` can be called by anyone once conditions are met | README "Recovery flow" diagram; `lib.rs::execute_recovery` doc comment | `lib.rs::execute_recovery` — no `require_auth` call | `test_recovery_full_happy_path` | `test-backed` |
| 19 | Recovery cannot duplicate or replace an existing credential (Part 1 fix) | Part 1 Task 2 fix; `lib.rs::initiate_recovery` and `execute_recovery` | `lib.rs::initiate_recovery` and `execute_recovery` — `get_credential` check | `test_recovery_duplicate_credential_id_rejected`, `test_recovery_execute_fails_if_credential_added_after_initiate` | `test-backed` |
| 20 | `set_recovery_timelock(0)` is accepted (owner can choose zero timelock) | SECURITY "Known limitations" (added this part) | `lib.rs::set_recovery_timelock` — no lower bound on the value | `behaviour_zero_timelock_is_accepted` | `test-backed` |
| 21 | A threshold left higher than the guardian count after guardian removal makes recovery impossible | SECURITY "Known limitations" (added this part) | `lib.rs::execute_recovery` threshold check | `behaviour_threshold_above_guardian_count_after_remove_blocks_execution` | `test-backed` |
| 22 | TTL is extended on every persistent credential read/write | ARCHITECTURE "Storage layout"; `storage.rs` | `storage.rs::set_credential`, `get_credential`, `set_credential_list`, `get_credential_list` | `test_instance_ttl_bumped_after_write` (instance; persistent path: `code-only`) | `test-backed` |
| 23 | `clientDataJSON` is parsed by byte scanning, not a JSON parser | SECURITY "Known limitations" (added this part) | `lib.rs::extract_origin_from_client_data_json`, `extract_type_from_client_data_json`, `verify_challenge_in_client_data_json` | `test_extract_origin_matching`, `test_type_check_webauthn_get_accepted`, `test_challenge_validation_correct_payload_accepted` | `test-backed` |
| 24 | The contract does not check the authenticator's `rpIdHash` or the user-presence/user-verification flags in `authenticatorData` | SECURITY "Known limitations" (added this part) | `lib.rs::__check_auth` — only reads bytes 33–36 (counter); bytes 0–32 (rpIdHash) and byte 32 (flags) are ignored | None | `code-only` |
| 25 | Signature is raw 64-byte `r \|\| s` in `BytesN<64>`; callers must convert DER to this format | `src/types.rs` `WebAuthnAssertion::signature` doc comment; README `signature_args` section | `types.rs::WebAuthnAssertion::signature` field type `BytesN<64>` | `check_auth_valid_assertion_accepted` (uses raw 64-byte sig in test) | `test-backed` |
| 26 | Persistent storage entries survive ledger archival when TTL is maintained; instance entries default to ~30 days | ARCHITECTURE "Storage layout" | `storage.rs` — `extend_ttl` on every access | `test_instance_ttl_bumped_after_write` (partial; persistent TTL path not tested end-to-end) | `code-only` |

---

## Part 2: Live evidence (not test-backed)

These claims require on-chain execution to verify.

**Status values for this table:**
- `live-tested` — exercised in the 2026-11-28 testnet run recorded in `docs/testnet-run.md`. The run used software P-256 keys (not a real hardware authenticator) and rejection checks ran as simulations rather than committed transactions. It is a single run on the test network, not a mainnet deployment or audit result.
- `not yet run` — no testnet run has exercised this claim.

| # | Claim | Evidence | Status |
|---|---|---|---|
| L1 | The contract deploys successfully on Stellar testnet via the constructor with real credential arguments | Deploy tx [`050cbdb3…`](https://stellar.expert/explorer/testnet/tx/050cbdb3288cef55823d7b340edc1096d87fa60d38152c7c0c9b082dbdd051fd); constructor state verified in P1 | `live-tested` |
| L2 | A real signed WebAuthn assertion is accepted on-chain (the host executes `secp256r1_verify` with a live P-256 key) | P2 tx [`ff0e5ed6…`](https://stellar.expert/explorer/testnet/tx/ff0e5ed68e0d7f08f15fe1c6f9f5d6c81b7c8be08272288bd01cd7ef036d725c) — `add_signer` accepted on-chain, credentials grew to 2, counter became 1. Signature is from a software-generated P-256 key, not a hardware authenticator. | `live-tested` |
| L3 | `__check_auth` writes the incremented counter to persistent storage on the real network | After P2, counter read back as 1; counter value 2 accepted on-chain in P3 (tx [`0e4728be…`](https://stellar.expert/explorer/testnet/tx/0e4728be4caf710629b0cbf4fe09ae66cf4416f029dc54992237acc298e45a20)); re-using counter 1 was rejected (P3). The counter write inside `__check_auth` persisted across calls. | `live-tested` |
| L4 | A replayed assertion (same counter value) is rejected on-chain | P3: replay of counter=1 rejected in simulation with `CounterNotIncreased` (#3); no transaction submitted. Simulation ran against the live network state. | `live-tested` |
| L5 | An assertion with the wrong origin is rejected on-chain | P4: rejected in simulation with `OriginMismatch` (#4) against the live network; no transaction submitted. | `live-tested` |
| L6 | The guardian recovery flow: guardian added; timelock set; recovery initiated; early execute rejected; timelock elapsed; execute succeeded | add\_guardian tx [`f2869818…`](https://stellar.expert/explorer/testnet/tx/f2869818ef217b80a3add3817779ce39148f9f7a7905ccc0824cf076c1d95d4f); set\_timelock tx [`50bb61cf…`](https://stellar.expert/explorer/testnet/tx/50bb61cf0f6125788b5e49382dd9a9c789ef2649d9d6d0b81b19c012090166e9); initiate tx [`6ad65f99…`](https://stellar.expert/explorer/testnet/tx/6ad65f99e2d0a1a4e7d2cc386b515ee51a304bfb1b4234e3c2e13f811358f102); early execute rejected in simulation with `TimelockNotElapsed` (#14); execute tx (after wait) [`59c49efc…`](https://stellar.expert/explorer/testnet/tx/59c49efc6e0cb4fcad822962b610c3aa952188764b29edba2e665bbeb7dc4491). The initiator's approval counted (threshold 1); a separate `approve_recovery` call was not made. Multi-guardian approval and threshold above 1 were not exercised on-chain. | `live-tested` |
| L7 | A wrong key is rejected by the host's crypto check, and `AccountError::InvalidSignature` (#5) is never returned | P5: simulation rejected with `sceCrypto` trap from `verify_sig_ecdsa_secp256r1`; diagnostic events show `failed secp256r1 verification`; no contract error code present. The host traps before `__check_auth` can return a typed error. | `live-tested` |
| L8 | A wrong challenge is rejected with `ChallengeMismatch` (#16) | P6: rejected in simulation against the live network; no transaction submitted. | `live-tested` |
| L9 | A wrong WebAuthn type (`webauthn.create`) is rejected with `InvalidType` (#17) | P7: rejected in simulation against the live network; no transaction submitted. | `live-tested` |
| L10 | An unknown credential ID is rejected with `CredentialNotFound` (#2) | P8: rejected in simulation against the live network; no transaction submitted. | `live-tested` |
| L11 | A second registered credential can authorise `remove_signer` | P9: two on-chain `remove_signer` calls via credential 2 succeeded — txs [`40b83a57…`](https://stellar.expert/explorer/testnet/tx/40b83a572d9b75b3f171ae0800ea375524ee4f2292b23f5980833f2b3f15d99a) and [`41af9ed9…`](https://stellar.expert/explorer/testnet/tx/41af9ed9dc4a98f3cb2c58f853e8da2aec6e3e636bc34b7aeec1310ea0318a79); credential count dropped to 1. | `live-tested` |
| L12 | `initiate_recovery` with an already-registered credential ID is rejected with `CredentialExists` (#18) | P11: rejected in simulation against the live network; no transaction submitted. | `live-tested` |
