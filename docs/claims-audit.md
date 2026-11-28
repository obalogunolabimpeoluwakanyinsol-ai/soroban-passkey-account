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

These claims require on-chain execution to verify. None have been run yet. A later part
of this work will fill them in.

| # | Claim | Status |
|---|---|---|
| L1 | The contract deploys successfully on Stellar testnet via the constructor with real credential arguments | not yet run |
| L2 | A real signed WebAuthn assertion is accepted on-chain (the host executes `secp256r1_verify` with a live P-256 key) | not yet run |
| L3 | `__check_auth` writes the incremented counter to persistent storage on the real network (a state write inside `__check_auth` works on the real network — this is unverified) | not yet run |
| L4 | A replayed assertion (same counter value) is rejected on-chain | not yet run |
| L5 | An assertion with the wrong origin is rejected on-chain | not yet run |
| L6 | The full guardian recovery flow executes correctly on testnet (initiate → approve → timelock → execute) | not yet run |
