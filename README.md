# soroban-passkey-account

A Soroban custom account contract that lets users authenticate with a **WebAuthn passkey** (Face ID, fingerprint, or hardware security key) instead of holding a seed phrase.

Built for the Stellar network using Soroban's native secp256r1 (P-256) host function for signature verification.

**This contract has not been professionally audited and has not been deployed on mainnet.**

---

## Testnet evidence

On 2026-11-28 the harness ran to completion against the Stellar test network: 11 of 11
checks passed (`RESULT: ALL CHECKS PASSED`).

- Contract deployed: [`CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV`](https://stellar.expert/explorer/testnet/contract/CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV)
- Full run record, transaction hashes, and terminal output: [`docs/testnet-run.md`](docs/testnet-run.md)

The run used software P-256 keys (not a real browser passkey or hardware authenticator),
rejection checks ran as simulations rather than committed transactions, and the contract
has not been audited. See the [Limits of this evidence](docs/testnet-run.md#limits-of-this-evidence)
section for the full list.

---

## Why this matters

Seed phrases are the single biggest UX and security failure point in crypto wallets — they're confusing to create, easy to lose, and dangerous to store. This contract replaces them with Face ID, fingerprint, or a hardware key: authentication people already know how to use, backed by hardware that never exposes the private key.

That's not just a developer convenience. Poor onboarding UX (seed phrases) is a major reason mainstream users avoid crypto applications. A working passkey account model is a building block other Soroban teams can adopt directly, so its benefit compounds across the ecosystem. And with guardian-based social recovery (now implemented), the model is viable for real products: if a user loses a device, recovery is possible without reintroducing a seed phrase.

---

## What is a passkey?

A passkey is a cryptographic credential stored in your device's secure hardware (Secure Enclave on Apple, TPM on Windows, hardware security key). When you authenticate, your device signs a challenge using a private key that **never leaves the device** — not even to you. There is no seed phrase to write down, no password to forget, and no phishing risk for the signing key itself.

WebAuthn is the W3C standard that defines how passkeys work in browsers and native apps. This contract implements the on-chain side of WebAuthn authentication for Soroban.

---

## Recovery via social guardians

If a user loses every registered passkey, the account can be recovered using a guardian network — trusted contacts (or services) you designate in advance. Guardians cannot sign transactions; their only power is proposing and approving recovery. See [How recovery works](#how-recovery-works) below.

The trust model shifts from "no recovery at all" to "recovery is possible, but guardians are a trust assumption." Choosing bad guardians (or too few) is now the user's risk. This is an explicit tradeoff: it's better than permanent loss, but it requires thoughtful setup.

---

## How it works

```
Browser / App                    Soroban Contract
─────────────────────────────────────────────────────
1. User taps Face ID / fingerprint
2. Device signs:
   authenticatorData || SHA-256(clientDataJSON)
   with the P-256 private key stored in secure hardware
3. App encodes the assertion into signature_args
4. App submits a Soroban transaction calling
   any authorized function
5.                    ──────────────────────────▶
                       __check_auth is called
                       - Check type == "webauthn.get"
                       - Decode challenge from clientDataJSON
                       - Assert challenge == base64url(signature_payload)
                       - Look up credential by ID
                       - SHA-256(authenticatorData || SHA-256(clientDataJSON))
                       - secp256r1_verify(pubkey, hash, sig)  ← host function
                       - Check counter > stored counter (replay defense)
                       - Extract "origin" from clientDataJSON
                       - Validate origin against allow-list
                       ◀──────────────────────────
6. Transaction executes (or is rejected)
```

The challenge check (steps 2–3 above) binds the WebAuthn assertion to a specific Soroban transaction: the challenge must be the base64url encoding of the 32-byte `signature_payload` passed to `__check_auth`. Without this check, a valid signature for any payload would satisfy authentication for any transaction.

---

## How recovery works

```
Setup (done in advance while passkeys are available):
  Owner calls add_guardian(addr) for each trusted contact
  Owner calls set_recovery_threshold(n)  ← how many must approve
  Owner calls set_recovery_timelock(s)   ← default: 3 days

Recovery flow (when passkeys are lost):
  Guardian 1                  Guardian 2                  Contract
  ─────────────────────────────────────────────────────────────────
  initiate_recovery(g1, new_cred, new_pubkey)
  ───────────────────────────────────────────▶
                              Pending recovery recorded
                              Timelock clock starts
                              g1's initiation = 1st approval

  approve_recovery(g2)
  ─────────────────────────────────────────────────────▶
                                                         2 approvals ≥ threshold
  ← wait timelock duration →

  execute_recovery() [callable by anyone]
  ──────────────────────────────────────────────────────▶
                                                         Re-check: approvals ≥ threshold
                                                         Re-check: timelock elapsed
                                                         New credential added as signer
                                                         Pending recovery cleared

  Owner can cancel_recovery() at any time if they still have a passkey
  ──────────────────────────────────────────────────────▶
                                                         Recovery cleared immediately
```

**Recovery properties (each is test-backed — see `docs/claims-audit.md`):**
- `execute_recovery` re-checks both timelock and approval count at execution time
- Approvals from guardians removed mid-recovery are discarded at execution time
- If threshold is never set, execute_recovery defaults to requiring ALL guardians
- Guardians have zero signing power — they cannot initiate normal transactions
- Recovery cannot add a credential id that is already registered

---

## Contract interface

```rust
// Deploy-time setup — called automatically by the Soroban runtime at deploy time
// (constructor args supplied in the deploy transaction; no separate initialize step)
fn __constructor(credential_id: Bytes, public_key: BytesN<65>, allowed_origin: Bytes)

// Signer management (auth from existing passkey signer required)
fn add_signer(credential_id: Bytes, public_key: BytesN<65>) -> Result<(), AccountError>
fn remove_signer(credential_id: Bytes)   // blocked if last signer

// Guardian management (auth from existing passkey signer required)
fn add_guardian(guardian: Address)
fn remove_guardian(guardian: Address)
fn list_guardians() -> Vec<Address>
fn set_recovery_threshold(threshold: u32)  // ≥ 1 and ≤ guardian count
fn set_recovery_timelock(seconds: u64)     // default: 259200 (3 days)

// Recovery flow (guardian auth required for initiate/approve; anyone for execute)
fn initiate_recovery(proposer: Address, new_credential_id: Bytes, new_public_key: BytesN<65>) -> Result<(), AccountError>
fn approve_recovery(approver: Address) -> Result<(), AccountError>
fn execute_recovery() -> Result<(), AccountError>
fn cancel_recovery() -> Result<(), AccountError>   // passkey signer auth required

// Getters
fn list_credentials() -> Vec<Bytes>
fn get_counter(credential_id: Bytes) -> u32
fn get_allowed_origin() -> Bytes
fn get_pending_recovery_state() -> Option<RecoveryRequest>
```

`__check_auth` is called automatically by the Soroban runtime — your app does not call it directly.

### signature_args format

`__check_auth` expects a `WebAuthnAssertion` struct:

```rust
pub struct WebAuthnAssertion {
    pub credential_id: Bytes,         // which passkey to verify against
    pub authenticator_data: Bytes,    // raw authenticatorData from the WebAuthn response
    pub client_data_json: Bytes,      // raw clientDataJSON from the WebAuthn response
    pub signature: BytesN<64>,        // raw P-256 signature: 32-byte big-endian r || 32-byte big-endian s
}
```

The `signature` field is **not** DER-encoded. WebAuthn authenticators return DER-encoded ECDSA
signatures; the caller is responsible for converting DER to this raw `r || s` format before
encoding into `signature_args`. A companion JS SDK for handling this conversion is a planned
future project (see issues).

---

## Counter=0 compatibility

Some platform authenticators (Apple Touch ID on some devices, Windows Hello, certain hardware keys) always report a signature counter of 0. A strict "counter must always increase" rule would permanently lock out these devices.

**This contract's rule:** if a credential's stored counter is 0 AND the asserted counter in the authenticatorData is also 0, counter checking is disabled for that credential. This matches the WebAuthn spec's own guidance (§6.1). Once a credential has ever reported a non-zero counter, strict incrementing is enforced.

**Limitation:** once a credential enters counter=0 compatibility mode (by never reporting a non-zero counter), there is no counter-based replay defence for that credential. The challenge binding (signature payload tied to a specific transaction) still provides transaction-level uniqueness, but counter cloning detection is unavailable.

---

## Security properties

The following properties are implemented in the contract code. Each marked `test-backed`
has a corresponding test in `src/test.rs`; see `docs/claims-audit.md` for the full table.

| Property | Implementation | Status |
|---|---|---|
| Signature verification | Relies on the Soroban host's `secp256r1_verify` function | test-backed |
| Replay defence | Signature counter checked per credential, stored atomically | test-backed |
| Origin phishing prevention | `origin` field in clientDataJSON validated as exact string match | test-backed |
| Multi-device backup | Multiple credentials per account, independent counters | test-backed |
| Last-signer protection | `remove_signer` blocked when only one credential remains | test-backed |
| Recovery | Guardian network with mandatory timelock and threshold | test-backed |
| Guardian isolation | Guardians cannot sign transactions; zero signing power | test-backed |

---

## Known limitations

The following limitations are present in the current implementation. They are design choices
or known gaps, not necessarily bugs. See also `SECURITY.md`.

- **No `rpIdHash` or flag validation.** The contract does not check the `rpIdHash` (bytes 0–31
  of `authenticatorData`) or the user-presence / user-verification flags (byte 32). Origin is
  checked as an exact string match instead, which provides phishing resistance but does not
  enforce WebAuthn's binding to a specific relying party ID.

- **`clientDataJSON` parsed by byte scanning.** Fields are located by scanning for literal
  byte sequences (`"origin":"`, `"challenge":"`, `"type":"`), not by a full JSON parser. The
  first matching occurrence is used. Unusual field ordering or JSON that embeds these sequences
  in other values could produce incorrect results, though no such case is known.

- **Counter=0 compatibility mode disables counter replay defence.** Credentials that never
  report a non-zero counter have no counter-based replay detection. Transaction uniqueness
  still relies on the challenge binding (signature payload).

- **Zero timelock is accepted.** `set_recovery_timelock(0)` is valid. With a zero timelock,
  `initiate_recovery` and `execute_recovery` can run in the same ledger, removing the delay
  that gives an owner time to cancel a malicious recovery attempt.

- **One guardian with threshold 1 can complete recovery.** A guardian set with `threshold=1`
  means any single guardian can execute recovery after the timelock. This is an explicit
  trust assumption the owner accepts when setting the threshold.

- **Threshold can be left higher than guardian count.** Removing a guardian after
  `set_recovery_threshold` does not automatically lower the threshold. If the threshold
  exceeds the remaining guardian count, recovery becomes impossible until the owner
  explicitly lowers the threshold.

- **No on-chain credential enumeration beyond `list_credentials`.** There is no way to
  discover credentials from outside the contract other than by calling `list_credentials`.

- **`AccountError::InvalidSignature` is currently unreachable.** The Soroban host's
  `verify_sig_ecdsa_secp256r1` traps with a host-level crypto error when given a bad
  signature; it does not return a value the contract can inspect. As a result,
  `AccountError::InvalidSignature` (#5) is never returned — the host aborts before
  `__check_auth` can return a typed error.

- **Not professionally audited.** This contract has not been reviewed by an independent
  security firm.

- **Not deployed on mainnet.** The contract has been run on the Stellar test network
  (see [docs/testnet-run.md](docs/testnet-run.md)) but not on mainnet.

---

## Building

```bash
# Install Rust and the wasm32 target (or rely on rust-toolchain.toml)
rustup target add wasm32v1-none

# Build the contract
cargo build --target wasm32v1-none --release --locked

# Run tests
cargo test --locked

# Check formatting and lints
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --target wasm32v1-none -- -D warnings
```

## Deploying

The contract uses a Soroban constructor, so the first credential is registered atomically with deployment — no separate `initialize` call is needed.

```bash
# Deploy to testnet, passing constructor args inline
stellar contract deploy \
  --wasm target/wasm32v1-none/release/soroban_passkey_account.wasm \
  --source <YOUR_SECRET_KEY> \
  --network testnet \
  -- \
  --credential_id <HEX_CREDENTIAL_ID> \
  --public_key <HEX_65_BYTE_PUBKEY> \
  --allowed_origin <ORIGIN_BYTES_AS_HEX>

# Example: deploy and immediately verify the origin was stored
CONTRACT_ID=$(stellar contract deploy ... )
stellar contract invoke \
  --id "$CONTRACT_ID" \
  --source <YOUR_SECRET_KEY> \
  --network testnet \
  -- get_allowed_origin
```

`credential_id` and `public_key` come from a WebAuthn registration ceremony (`navigator.credentials.create`). `allowed_origin` is the exact origin string (e.g. `https://app.example.com`) encoded as hex bytes.

---

## Roadmap

**Shipped:**
- WebAuthn passkey authentication (secp256r1 via Soroban host function)
- Multi-device passkey support (multiple credentials per account)
- Counter-based replay defense with counter=0 compatibility mode
- Origin validation against allow-list
- Guardian-based social recovery with timelock

**Planned:**
- Companion JavaScript SDK for browser WebAuthn ceremony encoding (see issue #3)
- Session keys / per-transaction spending limits for high-frequency UX (see issue #2)

---

## License

MIT — see [LICENSE](LICENSE).
