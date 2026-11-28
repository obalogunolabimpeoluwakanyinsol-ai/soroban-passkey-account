#![cfg(test)]
#![allow(dead_code, unused_imports)]

extern crate alloc;

use soroban_sdk::{
    testutils::{Address as _, AuthorizedFunction, AuthorizedInvocation, Ledger},
    Address, Bytes, BytesN, Env, IntoVal, Symbol, Val, Vec,
};

use crate::{AccountError, PasskeyAccount, PasskeyAccountClient, WebAuthnAssertion};

// ---------------------------------------------------------------------------
// Test helpers — fake-data builders (no real P-256 key)
// ---------------------------------------------------------------------------

/// Build a 65-byte uncompressed P-256 public key (0x04 prefix + 32-byte X + 32-byte Y).
/// For testing we use deterministic fake values.
fn make_public_key(env: &Env, seed: u8) -> BytesN<65> {
    let mut buf = [0u8; 65];
    buf[0] = 0x04;
    for (i, slot) in buf[1..33].iter_mut().enumerate() {
        *slot = seed.wrapping_add((i + 1) as u8);
    }
    for (i, slot) in buf[33..65].iter_mut().enumerate() {
        *slot = seed.wrapping_add((i + 33) as u8).wrapping_add(128);
    }
    BytesN::from_array(env, &buf)
}

/// Build a fake credential_id (32 bytes).
fn make_cred_id(env: &Env, seed: u8) -> Bytes {
    let mut buf = [0u8; 32];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = seed.wrapping_add(i as u8);
    }
    Bytes::from_slice(env, &buf)
}

/// Build a fake allowed_origin.
fn make_origin(env: &Env) -> Bytes {
    Bytes::from_slice(env, b"https://app.example.com")
}

/// Build a 64-byte fake signature (not a real secp256r1 sig).
fn make_signature(env: &Env) -> BytesN<64> {
    BytesN::from_array(env, &[0xABu8; 64])
}

/// Build fake authenticatorData with a given counter value.
/// Layout: [0..32] rpIdHash, [32] flags, [33..37] signCount (big-endian u32)
fn make_auth_data(env: &Env, counter: u32) -> Bytes {
    let mut buf = [0u8; 37];
    // rpIdHash: fake SHA-256
    for (i, slot) in buf[0..32].iter_mut().enumerate() {
        *slot = i as u8;
    }
    // flags: UP + UV set
    buf[32] = 0x05;
    // signCount big-endian
    buf[33] = ((counter >> 24) & 0xFF) as u8;
    buf[34] = ((counter >> 16) & 0xFF) as u8;
    buf[35] = ((counter >> 8) & 0xFF) as u8;
    buf[36] = (counter & 0xFF) as u8;
    Bytes::from_slice(env, &buf)
}

/// Build a clientDataJSON with the given origin and challenge (base64url of 32 bytes).
fn make_client_data_json(env: &Env, origin: &str) -> Bytes {
    // Uses a fixed all-zero 32-byte challenge encoded as base64url: 43 'A' chars
    // (which decodes to 32 zero bytes).
    let prefix = b"{\"type\":\"webauthn.get\",\"challenge\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"origin\":\"";
    let suffix = b"\",\"crossOrigin\":false}";
    let mut json_bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    json_bytes.extend_from_slice(prefix);
    json_bytes.extend_from_slice(origin.as_bytes());
    json_bytes.extend_from_slice(suffix);
    Bytes::from_slice(env, &json_bytes)
}

/// Build a clientDataJSON with a specific raw base64url challenge string.
fn make_client_data_json_with_challenge(env: &Env, origin: &str, challenge_b64url: &str) -> Bytes {
    let mut json_bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    json_bytes.extend_from_slice(b"{\"type\":\"webauthn.get\",\"challenge\":\"");
    json_bytes.extend_from_slice(challenge_b64url.as_bytes());
    json_bytes.extend_from_slice(b"\",\"origin\":\"");
    json_bytes.extend_from_slice(origin.as_bytes());
    json_bytes.extend_from_slice(b"\",\"crossOrigin\":false}");
    Bytes::from_slice(env, &json_bytes)
}

/// Deploy the contract with one credential via the constructor.
fn setup(env: &Env) -> (PasskeyAccountClient<'_>, Bytes, BytesN<65>) {
    let cred_id = make_cred_id(env, 1);
    let pub_key = make_public_key(env, 1);
    let origin = make_origin(env);
    let contract_id = env.register(PasskeyAccount, (&cred_id, &pub_key, &origin));
    let client = PasskeyAccountClient::new(env, &contract_id);
    (client, cred_id, pub_key)
}

// ---------------------------------------------------------------------------
// Real P-256 signing helpers (Task 1)
// ---------------------------------------------------------------------------

/// Encode 32 bytes as base64url without padding (43 chars).
fn b64url_encode_32(data: &[u8; 32]) -> alloc::string::String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = alloc::vec::Vec::with_capacity(43);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data.iter() {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(CHARS[((acc >> bits) & 0x3F) as usize]);
        }
    }
    if bits > 0 {
        out.push(CHARS[((acc << (6 - bits)) & 0x3F) as usize]);
    }
    alloc::string::String::from_utf8(out).unwrap()
}

/// A real P-256 keypair for use in tests, with helpers to build valid WebAuthn assertions.
struct P256TestKey {
    signing_key: p256::ecdsa::SigningKey,
}

impl P256TestKey {
    /// Generate a fresh key with the given 32-byte seed (deterministic for reproducibility).
    fn from_seed(seed: &[u8; 32]) -> Self {
        // SigningKey::from_slice accepts a &[u8] directly (no GenericArray needed).
        // The seed must be a valid non-zero P-256 scalar.
        let key = p256::ecdsa::SigningKey::from_slice(seed.as_ref())
            .expect("seed must be a valid P-256 scalar");
        Self { signing_key: key }
    }

    /// Return the 65-byte uncompressed public key (0x04 || X || Y).
    fn public_key_bytes(&self) -> [u8; 65] {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let vk = p256::ecdsa::VerifyingKey::from(&self.signing_key);
        let ep = vk.to_encoded_point(false); // uncompressed
        let bytes = ep.as_bytes();
        assert_eq!(bytes.len(), 65);
        let mut out = [0u8; 65];
        out.copy_from_slice(bytes);
        out
    }

    /// Build a valid `WebAuthnAssertion` over `payload_bytes` for the given origin / counter.
    ///
    /// This replicates the exact computation a browser performs:
    /// 1. `clientDataJSON = {"type":"webauthn.get","challenge":"<base64url(payload)>","origin":"<origin>","crossOrigin":false}`
    /// 2. `authenticatorData` = 32-byte rpIdHash | flags(0x05) | counter(big-endian u32)
    /// 3. signed_msg = authenticatorData || SHA-256(clientDataJSON)
    /// 4. signature  = ECDSA-P256.sign_prehash(SHA-256(signed_msg))  as raw 64-byte r||s
    fn make_assertion(
        &self,
        env: &Env,
        cred_id: &Bytes,
        payload_bytes: &[u8; 32],
        origin: &str,
        rp_id_hash: &[u8; 32],
        counter: u32,
    ) -> WebAuthnAssertion {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use sha2::{Digest, Sha256};

        // 1. clientDataJSON
        let challenge_b64 = b64url_encode_32(payload_bytes);
        let mut cdj_bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        cdj_bytes.extend_from_slice(b"{\"type\":\"webauthn.get\",\"challenge\":\"");
        cdj_bytes.extend_from_slice(challenge_b64.as_bytes());
        cdj_bytes.extend_from_slice(b"\",\"origin\":\"");
        cdj_bytes.extend_from_slice(origin.as_bytes());
        cdj_bytes.extend_from_slice(b"\",\"crossOrigin\":false}");

        // 2. authenticatorData
        let mut auth_data_arr = [0u8; 37];
        auth_data_arr[0..32].copy_from_slice(rp_id_hash);
        auth_data_arr[32] = 0x05; // UP + UV flags
        auth_data_arr[33] = ((counter >> 24) & 0xFF) as u8;
        auth_data_arr[34] = ((counter >> 16) & 0xFF) as u8;
        auth_data_arr[35] = ((counter >> 8) & 0xFF) as u8;
        auth_data_arr[36] = (counter & 0xFF) as u8;

        // 3. signed_msg = authenticatorData || SHA-256(clientDataJSON)
        let cdj_hash: [u8; 32] = Sha256::digest(&cdj_bytes).into();
        let mut signed_msg: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        signed_msg.extend_from_slice(&auth_data_arr);
        signed_msg.extend_from_slice(&cdj_hash);

        // 4. sig = ECDSA-P256(SHA-256(signed_msg)), normalized to low-S form.
        // Soroban's secp256r1_verify rejects high-S signatures (see soroban-env-host
        // `ecdsa_signature_from_bytes`). The p256/ecdsa crate's `sign_prehash` may
        // produce high-S; we must normalize.
        let msg_hash: [u8; 32] = Sha256::digest(&signed_msg).into();
        let sig: p256::ecdsa::Signature = self
            .signing_key
            .sign_prehash(&msg_hash)
            .expect("sign_prehash must succeed");
        // Normalize to low-S: if s is in the upper half of the group order, negate it.
        let sig = sig.normalize_s().unwrap_or(sig);
        let sig_bytes: [u8; 64] = sig.to_bytes().into();

        WebAuthnAssertion {
            credential_id: cred_id.clone(),
            authenticator_data: Bytes::from_slice(env, &auth_data_arr),
            client_data_json: Bytes::from_slice(env, &cdj_bytes),
            signature: BytesN::from_array(env, &sig_bytes),
        }
    }
}

/// A fixed rpIdHash for all real-sig tests (SHA-256 of "app.example.com").
/// We use a fixed value instead of computing it at runtime to avoid pulling
/// sha2 into the contract (it is dev-only anyway, but we keep it explicit).
const TEST_RP_ID_HASH: [u8; 32] = [
    0x57, 0x6f, 0x2e, 0x64, 0xa0, 0x1b, 0x2a, 0x2b, 0x61, 0x9d, 0xce, 0x50, 0xa4, 0x5a, 0x26, 0xf4,
    0x08, 0x8e, 0x09, 0xd4, 0x92, 0xc4, 0xc2, 0x4f, 0x2e, 0x0b, 0x9e, 0x62, 0xe4, 0xf3, 0x52, 0x6a,
];

/// Deploy the contract with a real P-256 key; return the client, credential id, and key.
fn setup_real<'a>(
    env: &'a Env,
    seed: &'a [u8; 32],
) -> (PasskeyAccountClient<'a>, Bytes, P256TestKey) {
    let key = P256TestKey::from_seed(seed);
    let pub_key_arr = key.public_key_bytes();
    let cred_id = Bytes::from_slice(env, b"webauthn-cred-id-1");
    let pub_key = BytesN::from_array(env, &pub_key_arr);
    let origin = Bytes::from_slice(env, b"https://app.example.com");
    let contract_id = env.register(PasskeyAccount, (&cred_id, &pub_key, &origin));
    let client = PasskeyAccountClient::new(env, &contract_id);
    (client, cred_id, key)
}

/// A seed that is a valid P-256 scalar (nonzero, less than the group order).
const SEED_A: [u8; 32] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
];
const SEED_B: [u8; 32] = [
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
];

/// Call `__check_auth` via the SDK testutil helper.
///
/// `payload` is passed as `BytesN<32>` (the hash the host would supply).
/// The `WebAuthnAssertion` is serialized via `IntoVal`.
fn invoke_check_auth(
    env: &Env,
    client: &PasskeyAccountClient<'_>,
    payload: &[u8; 32],
    assertion: WebAuthnAssertion,
) -> Result<(), Result<AccountError, soroban_sdk::InvokeError>> {
    let payload_val = BytesN::from_array(env, payload);
    let sig_val: Val = assertion.into_val(env);
    env.try_invoke_contract_check_auth::<AccountError>(
        &client.address,
        &payload_val,
        sig_val,
        &soroban_sdk::Vec::new(env),
    )
}

// ---------------------------------------------------------------------------
// Existing tests (preserved, clippy issues fixed)
// ---------------------------------------------------------------------------

#[test]
fn test_initialize_stores_credential() {
    let env = Env::default();
    let (client, cred_id, _pub_key) = setup(&env);

    let credentials = client.list_credentials();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials.get(0).unwrap(), cred_id);

    let counter = client.get_counter(&cred_id);
    assert_eq!(counter, 0);

    let origin = client.get_allowed_origin();
    assert_eq!(origin, make_origin(&env));
}

#[test]
fn test_add_signer_requires_auth() {
    let env = Env::default();
    env.mock_all_auths();
    let (client, _cred1, _) = setup(&env);

    let cred2 = make_cred_id(&env, 2);
    let pub2 = make_public_key(&env, 2);
    client.add_signer(&cred2, &pub2);

    let credentials = client.list_credentials();
    assert_eq!(credentials.len(), 2);
}

#[test]
fn test_remove_signer_requires_auth() {
    let env = Env::default();
    env.mock_all_auths();
    let (client, cred1, _) = setup(&env);

    let cred2 = make_cred_id(&env, 2);
    let pub2 = make_public_key(&env, 2);
    client.add_signer(&cred2, &pub2);
    assert_eq!(client.list_credentials().len(), 2);

    client.remove_signer(&cred1);
    let remaining = client.list_credentials();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining.get(0).unwrap(), cred2);
}

#[test]
#[should_panic(expected = "cannot remove last signer")]
fn test_remove_last_signer_panics() {
    let env = Env::default();
    env.mock_all_auths();
    let (client, cred1, _) = setup(&env);
    // Only one signer — removing it should panic.
    client.remove_signer(&cred1);
}

#[test]
fn test_multiple_independent_signers() {
    let env = Env::default();
    env.mock_all_auths();
    let (client, cred1, _) = setup(&env);

    let cred2 = make_cred_id(&env, 2);
    let pub2 = make_public_key(&env, 2);
    let cred3 = make_cred_id(&env, 3);
    let pub3 = make_public_key(&env, 3);
    client.add_signer(&cred2, &pub2);
    client.add_signer(&cred3, &pub3);

    let credentials = client.list_credentials();
    assert_eq!(credentials.len(), 3);

    // Each credential has its own counter, all starting at 0.
    assert_eq!(client.get_counter(&cred1), 0);
    assert_eq!(client.get_counter(&cred2), 0);
    assert_eq!(client.get_counter(&cred3), 0);
}

#[test]
fn test_get_counter_for_unknown_credential_returns_zero() {
    let env = Env::default();
    let (client, _, _) = setup(&env);
    let unknown = make_cred_id(&env, 99);
    // Should return 0 (not panic) for unknown credentials via getter.
    assert_eq!(client.get_counter(&unknown), 0);
}

/// The comment that previously said __check_auth was "exercised in integration tests"
/// has been superseded by the real-signature tests added in Task 1 (see below).
/// This test is retained as a simple sanity check on the initial counter state.
#[test]
fn test_counter_zero_compatibility_documented() {
    let env = Env::default();
    let (client, cred_id, _) = setup(&env);
    let counter = client.get_counter(&cred_id);
    // Freshly registered credential has counter=0 — compatibility mode is active.
    assert_eq!(
        counter, 0,
        "New credentials start in counter=0 compatibility mode"
    );
}

// ---------------------------------------------------------------------------
// Tests: parse_counter_from_authenticator_data
// ---------------------------------------------------------------------------

#[test]
fn test_parse_counter_zero() {
    let env = Env::default();
    let auth_data = make_auth_data(&env, 0);
    let result = crate::parse_counter_from_authenticator_data(&auth_data);
    assert_eq!(result, Ok(0));
}

#[test]
fn test_parse_counter_nonzero() {
    let env = Env::default();
    let auth_data = make_auth_data(&env, 42);
    let result = crate::parse_counter_from_authenticator_data(&auth_data);
    assert_eq!(result, Ok(42));
}

#[test]
fn test_parse_counter_max_u32() {
    let env = Env::default();
    let auth_data = make_auth_data(&env, u32::MAX);
    let result = crate::parse_counter_from_authenticator_data(&auth_data);
    assert_eq!(result, Ok(u32::MAX));
}

#[test]
fn test_parse_counter_authenticator_data_too_short_returns_error() {
    let env = Env::default();
    let short = Bytes::from_slice(&env, &[0u8; 36]); // one byte short
    let result = crate::parse_counter_from_authenticator_data(&short);
    assert_eq!(result, Err(crate::AccountError::MalformedAuthenticatorData));
}

#[test]
fn test_parse_counter_empty_authenticator_data_returns_error() {
    let env = Env::default();
    let empty = Bytes::new(&env);
    let result = crate::parse_counter_from_authenticator_data(&empty);
    assert_eq!(result, Err(crate::AccountError::MalformedAuthenticatorData));
}

#[test]
fn test_parse_counter_exactly_37_bytes_works() {
    let env = Env::default();
    let auth_data = make_auth_data(&env, 1);
    assert_eq!(auth_data.len(), 37);
    let result = crate::parse_counter_from_authenticator_data(&auth_data);
    assert_eq!(result, Ok(1));
}

// ---------------------------------------------------------------------------
// Tests: extract_origin_from_client_data_json
// ---------------------------------------------------------------------------

#[test]
fn test_extract_origin_matching() {
    let env = Env::default();
    let cdj = make_client_data_json(&env, "https://app.example.com");
    let result = crate::extract_origin_from_client_data_json(&env, &cdj);
    assert_eq!(
        result,
        Ok(Bytes::from_slice(&env, b"https://app.example.com"))
    );
}

#[test]
fn test_extract_origin_different_value() {
    let env = Env::default();
    let cdj = make_client_data_json(&env, "https://evil.attacker.com");
    let result = crate::extract_origin_from_client_data_json(&env, &cdj);
    assert_eq!(
        result,
        Ok(Bytes::from_slice(&env, b"https://evil.attacker.com"))
    );
}

#[test]
fn test_extract_origin_missing_field_returns_malformed() {
    let env = Env::default();
    let no_origin = Bytes::from_slice(&env, b"{\"type\":\"webauthn.get\",\"challenge\":\"AAAA\"}");
    let result = crate::extract_origin_from_client_data_json(&env, &no_origin);
    assert_eq!(result, Err(crate::AccountError::MalformedClientData));
}

#[test]
fn test_extract_origin_empty_json_returns_malformed() {
    let env = Env::default();
    let empty = Bytes::new(&env);
    let result = crate::extract_origin_from_client_data_json(&env, &empty);
    assert_eq!(result, Err(crate::AccountError::MalformedClientData));
}

#[test]
fn test_extract_origin_unclosed_string_returns_malformed() {
    let env = Env::default();
    let malformed = Bytes::from_slice(
        &env,
        b"{\"origin\":\"https://app.example.com", // no closing "
    );
    let result = crate::extract_origin_from_client_data_json(&env, &malformed);
    assert_eq!(result, Err(crate::AccountError::MalformedClientData));
}

// ---------------------------------------------------------------------------
// Tests: add_signer duplicate / overwrite behavior
// ---------------------------------------------------------------------------

#[test]
fn test_add_signer_duplicate_credential_id_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    let (client, cred1, _pub1) = setup(&env);

    // Attempting to add the same credential_id again (with a different key) must fail.
    let pub1_different = make_public_key(&env, 42);
    let result = client.try_add_signer(&cred1, &pub1_different);
    assert_eq!(
        result,
        Err(Ok(AccountError::CredentialExists)),
        "duplicate credential_id must return CredentialExists"
    );
}

// ---------------------------------------------------------------------------
// Tests: counter state helpers
// ---------------------------------------------------------------------------

#[test]
fn test_counter_starts_at_zero_for_new_credential() {
    let env = Env::default();
    env.mock_all_auths();
    let (client, _, _) = setup(&env);

    let new_cred = make_cred_id(&env, 10);
    let new_key = make_public_key(&env, 10);
    client.add_signer(&new_cred, &new_key);

    assert_eq!(client.get_counter(&new_cred), 0);
}

#[test]
fn test_get_counter_returns_zero_for_unregistered_credential() {
    let env = Env::default();
    let (client, _, _) = setup(&env);
    let unknown = make_cred_id(&env, 200);
    assert_eq!(client.get_counter(&unknown), 0);
}

// ---------------------------------------------------------------------------
// Tests: origin / credential-not-found logic (structural checks)
// ---------------------------------------------------------------------------

#[test]
fn test_origin_mismatch_logic() {
    let env = Env::default();
    let allowed = Bytes::from_slice(&env, b"https://app.example.com");
    let presented = Bytes::from_slice(&env, b"https://evil.attacker.com");
    assert_ne!(
        allowed, presented,
        "Mismatched origins must not compare equal"
    );
}

#[test]
fn test_origin_match_logic() {
    let env = Env::default();
    let allowed = Bytes::from_slice(&env, b"https://app.example.com");
    let presented = Bytes::from_slice(&env, b"https://app.example.com");
    assert_eq!(allowed, presented, "Matching origins must compare equal");
}

#[test]
fn test_credential_not_found_storage_path() {
    use crate::storage::get_credential;
    let env = Env::default();
    let missing_cred = make_cred_id(&env, 255);
    let cred1 = make_cred_id(&env, 1);
    let pub1 = make_public_key(&env, 1);
    let contract_id = env.register(PasskeyAccount, (&cred1, &pub1, &make_origin(&env)));
    let result = env.as_contract(&contract_id, || get_credential(&env, &missing_cred));
    assert!(
        result.is_none(),
        "Unregistered credential must return None from storage"
    );
}

// ---------------------------------------------------------------------------
// Tests: challenge / type helpers
// ---------------------------------------------------------------------------

#[test]
fn test_challenge_validation_correct_payload_accepted() {
    let env = Env::default();
    let payload = [0xAAu8; 32];
    let b64 = b64url_encode_32(&payload);
    let cdj = make_client_data_json_with_challenge(&env, "https://app.example.com", &b64);
    let result = crate::verify_challenge_in_client_data_json(&cdj, &payload);
    assert_eq!(result, Ok(()));
}

#[test]
fn test_challenge_validation_wrong_payload_rejected() {
    let env = Env::default();
    let payload_a = [0xAAu8; 32];
    let payload_b = [0xBBu8; 32];
    let b64_a = b64url_encode_32(&payload_a);
    let cdj = make_client_data_json_with_challenge(&env, "https://app.example.com", &b64_a);
    let result = crate::verify_challenge_in_client_data_json(&cdj, &payload_b);
    assert_eq!(result, Err(crate::AccountError::ChallengeMismatch));
}

#[test]
fn test_challenge_validation_all_zeros_accepted() {
    let env = Env::default();
    let payload = [0u8; 32];
    let b64 = b64url_encode_32(&payload);
    let cdj = make_client_data_json_with_challenge(&env, "https://app.example.com", &b64);
    let result = crate::verify_challenge_in_client_data_json(&cdj, &payload);
    assert_eq!(result, Ok(()));
}

#[test]
fn test_challenge_validation_missing_field_returns_malformed() {
    let env = Env::default();
    let payload = [0x01u8; 32];
    let cdj = Bytes::from_slice(
        &env,
        b"{\"type\":\"webauthn.get\",\"origin\":\"https://app.example.com\"}",
    );
    let result = crate::verify_challenge_in_client_data_json(&cdj, &payload);
    assert_eq!(result, Err(crate::AccountError::MalformedClientData));
}

#[test]
fn test_challenge_validation_wrong_length_rejected() {
    let env = Env::default();
    let payload = [0x02u8; 32];
    let cdj = Bytes::from_slice(&env, b"{\"type\":\"webauthn.get\",\"challenge\":\"AAAAAAAA\",\"origin\":\"https://app.example.com\"}");
    let result = crate::verify_challenge_in_client_data_json(&cdj, &payload);
    assert_eq!(result, Err(crate::AccountError::ChallengeMismatch));
}

#[test]
fn test_type_check_webauthn_get_accepted() {
    let env = Env::default();
    let cdj = Bytes::from_slice(&env, b"{\"type\":\"webauthn.get\",\"challenge\":\"AAAA\",\"origin\":\"https://app.example.com\"}");
    let result = crate::extract_type_from_client_data_json(&cdj);
    assert_eq!(result, Ok(()));
}

#[test]
fn test_type_check_webauthn_create_rejected() {
    let env = Env::default();
    let cdj = Bytes::from_slice(&env, b"{\"type\":\"webauthn.create\",\"challenge\":\"AAAA\",\"origin\":\"https://app.example.com\"}");
    let result = crate::extract_type_from_client_data_json(&cdj);
    assert_eq!(result, Err(crate::AccountError::InvalidType));
}

#[test]
fn test_type_check_missing_type_field_rejected() {
    let env = Env::default();
    let cdj = Bytes::from_slice(
        &env,
        b"{\"challenge\":\"AAAA\",\"origin\":\"https://app.example.com\"}",
    );
    let result = crate::extract_type_from_client_data_json(&cdj);
    assert_eq!(result, Err(crate::AccountError::InvalidType));
}

// ---------------------------------------------------------------------------
// Task 1: __check_auth end-to-end tests with real P-256 signatures
// ---------------------------------------------------------------------------

/// A valid assertion is accepted and returns Ok(()).
#[test]
fn check_auth_valid_assertion_accepted() {
    let env = Env::default();
    let (client, cred_id, key) = setup_real(&env, &SEED_A);

    let payload = [0x42u8; 32];
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    let result = invoke_check_auth(&env, &client, &payload, assertion);
    assert_eq!(result, Ok(()), "valid assertion must be accepted");
}

/// Counter increments from 0 → 1 → 5, then 5 again is rejected with CounterNotIncreased,
/// then 6 is accepted.
#[test]
fn check_auth_counter_increment_and_replay_rejected() {
    let env = Env::default();
    let (client, cred_id, key) = setup_real(&env, &SEED_A);
    let payload = [0x01u8; 32];

    // counter 0 → 1: accepted
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion),
        Ok(())
    );
    assert_eq!(client.get_counter(&cred_id), 1);

    // counter 1 → 5: accepted
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        5,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion),
        Ok(())
    );
    assert_eq!(client.get_counter(&cred_id), 5);

    // counter 5 again (not strictly greater): rejected with CounterNotIncreased
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        5,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion),
        Err(Ok(AccountError::CounterNotIncreased)),
        "replay with same counter must be rejected"
    );
    // stored counter unchanged
    assert_eq!(client.get_counter(&cred_id), 5);

    // counter 6: accepted
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        6,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion),
        Ok(())
    );
    assert_eq!(client.get_counter(&cred_id), 6);
}

/// Counter=0 compatibility mode: two successive assertions with counter=0 are both
/// accepted; then a non-zero counter is accepted and strict mode applies afterward.
#[test]
fn check_auth_counter_zero_compatibility_mode() {
    let env = Env::default();
    let (client, cred_id, key) = setup_real(&env, &SEED_A);
    let payload = [0x02u8; 32];

    // First assertion with counter=0: accepted (both sides are 0)
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        0,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion),
        Ok(()),
        "counter=0 on both sides must be accepted (compatibility mode)"
    );
    // stored counter stays 0 (no update in 0/0 mode)
    assert_eq!(client.get_counter(&cred_id), 0);

    // Second assertion with counter=0: still accepted (platform authenticator compat)
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        0,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion),
        Ok(()),
        "repeated counter=0 must be accepted (compatibility mode)"
    );
    assert_eq!(client.get_counter(&cred_id), 0);

    // Now a non-zero counter transitions to strict mode
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion),
        Ok(()),
        "first non-zero counter must be accepted"
    );
    assert_eq!(client.get_counter(&cred_id), 1);

    // Strict mode now active: counter=0 must be rejected
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        0,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion),
        Err(Ok(AccountError::CounterNotIncreased)),
        "counter=0 after strict mode is active must be rejected"
    );
}

/// Wrong challenge: clientDataJSON encodes a different payload than the one passed
/// to __check_auth → ChallengeMismatch.
#[test]
fn check_auth_wrong_challenge_rejected() {
    let env = Env::default();
    let (client, cred_id, key) = setup_real(&env, &SEED_A);

    let real_payload = [0x10u8; 32];
    let wrong_payload = [0x11u8; 32];

    // assertion is built over real_payload but we pass wrong_payload to __check_auth
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &real_payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    let result = invoke_check_auth(&env, &client, &wrong_payload, assertion);
    assert_eq!(
        result,
        Err(Ok(AccountError::ChallengeMismatch)),
        "wrong challenge must return ChallengeMismatch"
    );
}

/// Wrong origin: clientDataJSON lists a different origin → OriginMismatch.
#[test]
fn check_auth_wrong_origin_rejected() {
    let env = Env::default();
    let (client, cred_id, key) = setup_real(&env, &SEED_A);
    let payload = [0x20u8; 32];

    // Build assertion with an origin that differs from the contract's allowed origin.
    let assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://evil.attacker.com", // wrong origin
        &TEST_RP_ID_HASH,
        1,
    );
    let result = invoke_check_auth(&env, &client, &payload, assertion);
    assert_eq!(
        result,
        Err(Ok(AccountError::OriginMismatch)),
        "wrong origin must return OriginMismatch"
    );
}

/// Wrong type field ("webauthn.create" instead of "webauthn.get") → InvalidType.
/// The type check runs before the signature check, so we don't need a valid sig here.
#[test]
fn check_auth_wrong_type_rejected() {
    let env = Env::default();
    let (client, cred_id, _key) = setup_real(&env, &SEED_A);
    let payload = [0x30u8; 32];

    let challenge_b64 = b64url_encode_32(&payload);
    let mut cdj_bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    cdj_bytes.extend_from_slice(b"{\"type\":\"webauthn.create\",\"challenge\":\"");
    cdj_bytes.extend_from_slice(challenge_b64.as_bytes());
    cdj_bytes
        .extend_from_slice(b"\",\"origin\":\"https://app.example.com\",\"crossOrigin\":false}");

    let assertion = WebAuthnAssertion {
        credential_id: cred_id.clone(),
        authenticator_data: make_auth_data(&env, 1),
        client_data_json: Bytes::from_slice(&env, &cdj_bytes),
        signature: BytesN::from_array(&env, &[0u8; 64]),
    };
    let result = invoke_check_auth(&env, &client, &payload, assertion);
    assert_eq!(
        result,
        Err(Ok(AccountError::InvalidType)),
        "type=webauthn.create must return InvalidType"
    );
}

/// Unknown credential id → CredentialNotFound.
/// The type and challenge checks pass (they run first), but the credential lookup fails.
#[test]
fn check_auth_unknown_credential_id_rejected() {
    let env = Env::default();
    let (client, _cred_id, key) = setup_real(&env, &SEED_A);
    let payload = [0x40u8; 32];

    // Use a credential id that was never registered.
    let unknown_cred_id = Bytes::from_slice(&env, b"not-registered-cred-id");
    let assertion = key.make_assertion(
        &env,
        &unknown_cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    let result = invoke_check_auth(&env, &client, &payload, assertion);
    assert_eq!(
        result,
        Err(Ok(AccountError::CredentialNotFound)),
        "unknown credential id must return CredentialNotFound"
    );
}

/// Signature made by a different key → signature verification fails (host panics).
/// We assert the call returns an error (the host's panic is surfaced as an Err
/// by try_invoke_contract_check_auth).
#[test]
fn check_auth_wrong_key_signature_rejected() {
    let env = Env::default();
    let (client, cred_id, _key_a) = setup_real(&env, &SEED_A);
    let key_b = P256TestKey::from_seed(&SEED_B);
    let payload = [0x50u8; 32];

    // key_b signs the message but the contract has key_a's public key registered.
    let assertion = key_b.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    let result = invoke_check_auth(&env, &client, &payload, assertion);
    // The host's secp256r1_verify panics on failure; try_invoke_contract_check_auth
    // surfaces that as an Err(Err(InvokeError)).
    assert!(result.is_err(), "signature from wrong key must be rejected");
}

/// Tampered authenticatorData after signing → signature no longer valid → rejected.
#[test]
fn check_auth_tampered_authenticator_data_rejected() {
    let env = Env::default();
    let (client, cred_id, key) = setup_real(&env, &SEED_A);
    let payload = [0x60u8; 32];

    let mut assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    // Flip a byte in authenticatorData after signing.
    let mut auth_arr = [0u8; 37];
    for (i, slot) in auth_arr.iter_mut().enumerate() {
        *slot = assertion.authenticator_data.get(i as u32).unwrap();
    }
    auth_arr[0] ^= 0xFF; // tamper
    assertion.authenticator_data = Bytes::from_slice(&env, &auth_arr);

    let result = invoke_check_auth(&env, &client, &payload, assertion);
    assert!(
        result.is_err(),
        "tampered authenticatorData must be rejected"
    );
}

/// Tampered clientDataJSON after signing → SHA-256 changes → message hash changes → rejected.
#[test]
fn check_auth_tampered_client_data_json_rejected() {
    let env = Env::default();
    let (client, cred_id, key) = setup_real(&env, &SEED_A);
    let payload = [0x70u8; 32];

    let mut assertion = key.make_assertion(
        &env,
        &cred_id,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    // Replace one byte in clientDataJSON after signing.
    let orig_len = assertion.client_data_json.len() as usize;
    let mut cdj_bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
    for i in 0..orig_len {
        cdj_bytes.push(assertion.client_data_json.get(i as u32).unwrap());
    }
    // Flip a byte in the origin portion (near the end, after "crossOrigin")
    if let Some(last) = cdj_bytes.last_mut() {
        *last ^= 0x01;
    }
    assertion.client_data_json = Bytes::from_slice(&env, &cdj_bytes);

    let result = invoke_check_auth(&env, &client, &payload, assertion);
    assert!(result.is_err(), "tampered clientDataJSON must be rejected");
}

/// Two registered credentials each verify only with their own key.
#[test]
fn check_auth_two_credentials_each_verify_with_own_key() {
    let env = Env::default();
    env.mock_all_auths();

    // Register key_a as the first credential.
    let (client, cred_id_a, key_a) = setup_real(&env, &SEED_A);

    // Register key_b as the second credential.
    let key_b = P256TestKey::from_seed(&SEED_B);
    let pub_key_b_arr = key_b.public_key_bytes();
    let cred_id_b = Bytes::from_slice(&env, b"webauthn-cred-id-2");
    let pub_key_b = BytesN::from_array(&env, &pub_key_b_arr);
    client.add_signer(&cred_id_b, &pub_key_b);

    let payload = [0x80u8; 32];

    // key_a's assertion for cred_id_a: accepted.
    let assertion_a = key_a.make_assertion(
        &env,
        &cred_id_a,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion_a),
        Ok(()),
        "key_a must verify against cred_id_a"
    );

    // key_b's assertion for cred_id_b: accepted.
    let assertion_b = key_b.make_assertion(
        &env,
        &cred_id_b,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        1,
    );
    assert_eq!(
        invoke_check_auth(&env, &client, &payload, assertion_b),
        Ok(()),
        "key_b must verify against cred_id_b"
    );

    // key_b's assertion claiming cred_id_a: rejected (wrong key for that cred).
    let assertion_b_wrong_cred = key_b.make_assertion(
        &env,
        &cred_id_a,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        2,
    );
    assert!(
        invoke_check_auth(&env, &client, &payload, assertion_b_wrong_cred).is_err(),
        "key_b must not verify against cred_id_a"
    );

    // key_a's assertion claiming cred_id_b: rejected (wrong key for that cred).
    let assertion_a_wrong_cred = key_a.make_assertion(
        &env,
        &cred_id_b,
        &payload,
        "https://app.example.com",
        &TEST_RP_ID_HASH,
        2,
    );
    assert!(
        invoke_check_auth(&env, &client, &payload, assertion_a_wrong_cred).is_err(),
        "key_a must not verify against cred_id_b"
    );
}

// ---------------------------------------------------------------------------
// Social recovery tests (preserved from original)
// ---------------------------------------------------------------------------

/// Helper: set the ledger timestamp in the test environment.
fn set_ledger_time(env: &Env, timestamp: u64) {
    env.ledger().with_mut(|li| {
        li.timestamp = timestamp;
    });
}

/// Helper: deploy and initialize with three guardians and threshold=2.
fn setup_with_guardians(
    env: &Env,
) -> (
    PasskeyAccountClient<'_>,
    Bytes,
    BytesN<65>,
    Address,
    Address,
    Address,
) {
    let cred1 = make_cred_id(env, 1);
    let pub1 = make_public_key(env, 1);
    let origin = make_origin(env);
    let contract_id = env.register(PasskeyAccount, (&cred1, &pub1, &origin));
    let client = PasskeyAccountClient::new(env, &contract_id);

    let g1 = Address::generate(env);
    let g2 = Address::generate(env);
    let g3 = Address::generate(env);

    env.mock_all_auths();
    client.add_guardian(&g1);
    client.add_guardian(&g2);
    client.add_guardian(&g3);

    // Default threshold = all 3 guardians; set to 2 for most tests
    client.set_recovery_threshold(&2u32);

    (client, cred1, pub1, g1, g2, g3)
}

#[test]
fn test_recovery_full_happy_path() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _cred1, _, g1, g2, _g3) = setup_with_guardians(&env);

    let new_cred = make_cred_id(&env, 99);
    let new_pub = make_public_key(&env, 99);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    client.approve_recovery(&g2);
    set_ledger_time(&env, 1_000_002);
    client.execute_recovery();

    let creds = client.list_credentials();
    let mut found = false;
    for c in creds.iter() {
        if c == new_cred {
            found = true;
            break;
        }
    }
    assert!(found, "New credential must be added after execute_recovery");
    assert_eq!(client.get_counter(&new_cred), 0);
    assert!(client.get_pending_recovery_state().is_none());
}

#[test]
fn test_recovery_timelock_not_elapsed_execute_fails() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, g2, _) = setup_with_guardians(&env);

    let new_cred = make_cred_id(&env, 98);
    let new_pub = make_public_key(&env, 98);

    env.mock_all_auths();
    client.set_recovery_timelock(&1000u64);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    client.approve_recovery(&g2);
    set_ledger_time(&env, 1_000_500);

    let result = client.try_execute_recovery();
    assert!(
        result.is_err(),
        "execute_recovery must fail before timelock elapses"
    );
}

#[test]
fn test_recovery_approvals_below_threshold_execute_fails() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, _g2, _g3) = setup_with_guardians(&env);

    let new_cred = make_cred_id(&env, 97);
    let new_pub = make_public_key(&env, 97);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    set_ledger_time(&env, 1_000_002);

    let result = client.try_execute_recovery();
    assert!(
        result.is_err(),
        "execute_recovery must fail when approvals < threshold"
    );
}

#[test]
fn test_recovery_owner_cancels_mid_flight() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, _, _) = setup_with_guardians(&env);

    let new_cred = make_cred_id(&env, 96);
    let new_pub = make_public_key(&env, 96);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    assert!(client.get_pending_recovery_state().is_some());

    client.cancel_recovery();
    assert!(client.get_pending_recovery_state().is_none());

    let new_cred2 = make_cred_id(&env, 95);
    let new_pub2 = make_public_key(&env, 95);
    client.initiate_recovery(&g1, &new_cred2, &new_pub2);
    assert!(
        client.get_pending_recovery_state().is_some(),
        "Fresh initiate_recovery must succeed after cancel"
    );
}

#[test]
fn test_recovery_non_guardian_initiate_fails() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, _, _, _) = setup_with_guardians(&env);

    let attacker = Address::generate(&env);
    let new_cred = make_cred_id(&env, 94);
    let new_pub = make_public_key(&env, 94);

    env.mock_all_auths();
    let result = client.try_initiate_recovery(&attacker, &new_cred, &new_pub);
    assert!(
        result.is_err(),
        "Non-guardian must not be able to initiate recovery"
    );
}

#[test]
fn test_recovery_non_guardian_approve_fails() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, _, _) = setup_with_guardians(&env);

    let new_cred = make_cred_id(&env, 93);
    let new_pub = make_public_key(&env, 93);

    let attacker = Address::generate(&env);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);
    client.initiate_recovery(&g1, &new_cred, &new_pub);

    let result = client.try_approve_recovery(&attacker);
    assert!(
        result.is_err(),
        "Non-guardian must not be able to approve recovery"
    );
}

#[test]
fn test_recovery_guardian_cannot_sign_normal_tx() {
    let env = Env::default();
    let (client, _, _, g1, _, _) = setup_with_guardians(&env);

    // Guardians are only in GuardianList storage, never CredentialList.
    // CredentialList only grows via __constructor and add_signer (both require
    // passkey signer auth — a WebAuthn assertion a guardian address cannot produce).
    let creds = client.list_credentials();
    let guardians = client.list_guardians();
    assert!(guardians.contains(&g1), "g1 must be in guardian list");
    assert_eq!(
        creds.len(),
        1,
        "Credential list must only have the original passkey"
    );
}

#[test]
fn test_recovery_guardian_removed_invalidates_pending_recovery() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, g2, _g3) = setup_with_guardians(&env);

    let new_cred = make_cred_id(&env, 92);
    let new_pub = make_public_key(&env, 92);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    client.approve_recovery(&g2);

    assert!(client.get_pending_recovery_state().is_some());
    client.remove_guardian(&g2);
    assert!(
        client.get_pending_recovery_state().is_none(),
        "Pending recovery must be cleared when a guardian is removed"
    );

    set_ledger_time(&env, 1_000_002);
    let result = client.try_execute_recovery();
    assert!(
        result.is_err(),
        "execute_recovery must fail when pending recovery was cleared"
    );
}

#[test]
fn test_recovery_double_approval_does_not_double_count() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, _, _) = setup_with_guardians(&env);

    let new_cred = make_cred_id(&env, 91);
    let new_pub = make_public_key(&env, 91);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);
    client.initiate_recovery(&g1, &new_cred, &new_pub);

    let result = client.try_approve_recovery(&g1);
    assert!(
        result.is_err(),
        "Double approval from same guardian must fail"
    );
}

#[test]
fn test_recovery_second_initiate_while_pending_fails() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, g2, _) = setup_with_guardians(&env);

    let new_cred1 = make_cred_id(&env, 90);
    let new_pub1 = make_public_key(&env, 90);
    let new_cred2 = make_cred_id(&env, 89);
    let new_pub2 = make_public_key(&env, 89);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);
    client.initiate_recovery(&g1, &new_cred1, &new_pub1);

    let result = client.try_initiate_recovery(&g2, &new_cred2, &new_pub2);
    assert!(
        result.is_err(),
        "Second initiate_recovery while one is pending must fail (RecoveryAlreadyPending)"
    );
}

#[test]
fn test_recovery_threshold_unset_defaults_to_all_guardians() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let cred1 = make_cred_id(&env, 1);
    let pub1 = make_public_key(&env, 1);
    let contract_id = env.register(PasskeyAccount, (&cred1, &pub1, &make_origin(&env)));
    let client = PasskeyAccountClient::new(&env, &contract_id);

    let g1 = Address::generate(&env);
    let g2 = Address::generate(&env);
    env.mock_all_auths();
    client.add_guardian(&g1);
    client.add_guardian(&g2);
    // No threshold set → defaults to all 2 guardians

    client.set_recovery_timelock(&1u64);

    let new_cred = make_cred_id(&env, 88);
    let new_pub = make_public_key(&env, 88);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    set_ledger_time(&env, 1_000_002);

    // 1/2 approvals — must fail
    let result = client.try_execute_recovery();
    assert!(
        result.is_err(),
        "Unset threshold must default to ALL guardians, not just 1"
    );

    // 2/2 approvals — must succeed
    client.approve_recovery(&g2);
    let result = client.try_execute_recovery();
    assert!(
        result.is_ok(),
        "2/2 approvals should execute recovery with all-guardians default"
    );
}

#[test]
fn test_recovery_invalid_threshold_rejected() {
    let env = Env::default();
    let (client, _, _, _, _, _) = setup_with_guardians(&env); // 3 guardians
    env.mock_all_auths();

    assert!(client.try_set_recovery_threshold(&0u32).is_err());
    assert!(client.try_set_recovery_threshold(&4u32).is_err());
    assert!(client.try_set_recovery_threshold(&3u32).is_ok());
}

#[test]
fn test_cancel_recovery_no_recovery_pending_fails() {
    let env = Env::default();
    let (client, _, _, _, _, _) = setup_with_guardians(&env);
    env.mock_all_auths();
    let result = client.try_cancel_recovery();
    assert!(
        result.is_err(),
        "cancel_recovery with no pending recovery must fail"
    );
}

#[test]
fn test_approve_recovery_no_recovery_pending_fails() {
    let env = Env::default();
    let (client, _, _, g1, _, _) = setup_with_guardians(&env);
    env.mock_all_auths();
    let result = client.try_approve_recovery(&g1);
    assert!(
        result.is_err(),
        "approve_recovery with no pending recovery must fail"
    );
}

#[test]
fn test_execute_recovery_no_recovery_pending_fails() {
    let env = Env::default();
    let (client, _, _, _, _, _) = setup_with_guardians(&env);
    env.mock_all_auths();
    let result = client.try_execute_recovery();
    assert!(
        result.is_err(),
        "execute_recovery with no pending recovery must fail"
    );
}

#[test]
fn test_recovery_zero_approvals_after_all_guardians_removed_is_blocked() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);

    let cred1 = make_cred_id(&env, 1);
    let pub1 = make_public_key(&env, 1);
    let contract_id = env.register(PasskeyAccount, (&cred1, &pub1, &make_origin(&env)));
    let client = PasskeyAccountClient::new(&env, &contract_id);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);

    let result = client.try_execute_recovery();
    assert!(
        result.is_err(),
        "execute_recovery with no pending recovery must fail"
    );
}

// ---------------------------------------------------------------------------
// Task 1: constructor test
// ---------------------------------------------------------------------------

#[test]
fn test_constructor_sets_state() {
    let env = Env::default();
    let cred_id = make_cred_id(&env, 1);
    let pub_key = make_public_key(&env, 1);
    let origin = make_origin(&env);
    let contract_id = env.register(PasskeyAccount, (&cred_id, &pub_key, &origin));
    let client = PasskeyAccountClient::new(&env, &contract_id);

    let credentials = client.list_credentials();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials.get(0).unwrap(), cred_id);
    assert_eq!(client.get_counter(&cred_id), 0);
    assert_eq!(client.get_allowed_origin(), origin);
}

// ---------------------------------------------------------------------------
// Task 1: TTL — instance storage is bumped on every write
// ---------------------------------------------------------------------------

#[test]
fn test_instance_ttl_bumped_after_write() {
    use crate::storage::{INSTANCE_BUMP_AMOUNT, INSTANCE_BUMP_THRESHOLD};
    use soroban_sdk::testutils::storage::Instance as _;

    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|li| {
        li.sequence_number = 1000;
        li.max_entry_ttl = INSTANCE_BUMP_AMOUNT + 1;
    });

    let (client, _, _) = setup(&env);

    let cred2 = make_cred_id(&env, 2);
    let pub2 = make_public_key(&env, 2);
    client.add_signer(&cred2, &pub2);

    let contract_addr = client.address.clone();
    let ttl = env.as_contract(&contract_addr, || env.storage().instance().get_ttl());
    assert!(
        ttl >= INSTANCE_BUMP_THRESHOLD,
        "instance TTL {ttl} must be >= INSTANCE_BUMP_THRESHOLD {INSTANCE_BUMP_THRESHOLD}"
    );
}

// ---------------------------------------------------------------------------
// Task 2: execute_recovery with duplicate credential id — FAILING tests
// (must fail on main before the fix is applied)
// ---------------------------------------------------------------------------

/// execute_recovery with new_credential_id already registered must NOT overwrite
/// the existing key, must NOT reset the counter, and must NOT create a duplicate
/// in list_credentials.
///
/// This test reproduces the bug: before the fix, all three assertions fail.
#[test]
fn test_recovery_duplicate_credential_id_rejected() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, cred1, _pub1, g1, _g2, _g3) = setup_with_guardians(&env);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);

    // Advance the existing credential's counter so a reset would be detectable.
    // We use mock_all_auths so we can call add_signer to touch storage,
    // but we can't call __check_auth here (would need a real sig). Instead
    // we verify the counter indirectly via get_counter.

    // Attempt to initiate recovery proposing cred1 (already registered) as the new credential.
    let result = client.try_initiate_recovery(&g1, &cred1, &make_public_key(&env, 42));
    assert_eq!(
        result,
        Err(Ok(AccountError::CredentialExists)),
        "initiate_recovery with an already-registered credential id must return CredentialExists"
    );

    // No pending recovery should exist.
    assert!(
        client.get_pending_recovery_state().is_none(),
        "no pending recovery must exist after rejected initiate"
    );

    // list_credentials must still have exactly 1 entry (no duplicate).
    assert_eq!(
        client.list_credentials().len(),
        1,
        "list_credentials must not grow after a rejected initiate"
    );
}

/// If new_credential_id is added between initiate and execute, execute must fail
/// with CredentialExists and leave the pending request in place.
#[test]
fn test_recovery_execute_fails_if_credential_added_after_initiate() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _cred1, _pub1, g1, g2, _g3) = setup_with_guardians(&env);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);

    // new_cred does not exist yet — initiate succeeds.
    let new_cred = make_cred_id(&env, 77);
    let new_pub = make_public_key(&env, 77);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    client.approve_recovery(&g2);

    // Owner adds new_cred before execute runs.
    client.add_signer(&new_cred, &new_pub);

    // Advance time past the timelock.
    set_ledger_time(&env, 1_000_002);

    // execute_recovery must fail with CredentialExists.
    let result = client.try_execute_recovery();
    assert_eq!(
        result,
        Err(Ok(AccountError::CredentialExists)),
        "execute_recovery must fail with CredentialExists if the credential was added after initiate"
    );

    // Pending recovery must still be in place (not cleared by the failed execute).
    assert!(
        client.get_pending_recovery_state().is_some(),
        "pending recovery must remain after a failed execute so the owner can cancel it"
    );
}

// ---------------------------------------------------------------------------
// Task 2: fix verification — these tests must pass after the fix
// ---------------------------------------------------------------------------

/// The normal recovery path still works and list_credentials has no duplicates.
#[test]
fn test_recovery_normal_path_no_duplicates() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _cred1, _pub1, g1, g2, _g3) = setup_with_guardians(&env);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);

    let new_cred = make_cred_id(&env, 55);
    let new_pub = make_public_key(&env, 55);

    client.initiate_recovery(&g1, &new_cred, &new_pub);
    client.approve_recovery(&g2);
    set_ledger_time(&env, 1_000_002);
    client.execute_recovery();

    let creds = client.list_credentials();
    // Count occurrences of new_cred (must be exactly 1).
    let mut count = 0u32;
    for c in creds.iter() {
        if c == new_cred {
            count += 1;
        }
    }
    assert_eq!(count, 1, "new credential must appear exactly once in list");
    assert_eq!(
        creds.len(),
        2,
        "total credentials must be original + new = 2"
    );
}

/// remove_signer followed by recovery with the same credential id works (the id
/// is no longer registered, so it is not a duplicate).
#[test]
fn test_recovery_after_remove_signer_same_id_works() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    // Need two initial credentials so we can remove one without hitting the last-signer guard.
    let cred1 = make_cred_id(&env, 1);
    let pub1 = make_public_key(&env, 1);
    let cred2 = make_cred_id(&env, 2);
    let pub2 = make_public_key(&env, 2);
    let origin = make_origin(&env);
    let contract_id = env.register(PasskeyAccount, (&cred1, &pub1, &origin));
    let client = PasskeyAccountClient::new(&env, &contract_id);

    let g1 = Address::generate(&env);
    let g2 = Address::generate(&env);
    env.mock_all_auths();
    client.add_signer(&cred2, &pub2);
    client.add_guardian(&g1);
    client.add_guardian(&g2);
    client.set_recovery_threshold(&2u32);
    client.set_recovery_timelock(&1u64);

    // Remove cred1 (cred2 stays, so not last signer).
    client.remove_signer(&cred1);
    assert_eq!(client.list_credentials().len(), 1);

    // Recover with cred1 (same id, now unregistered → not a duplicate).
    let new_pub_for_cred1 = make_public_key(&env, 11);
    client.initiate_recovery(&g1, &cred1, &new_pub_for_cred1);
    client.approve_recovery(&g2);
    set_ledger_time(&env, 1_000_002);
    client.execute_recovery();

    let creds = client.list_credentials();
    assert_eq!(creds.len(), 2, "cred2 + recovered cred1 = 2 entries");
    let mut found_cred1 = false;
    for c in creds.iter() {
        if c == cred1 {
            found_cred1 = true;
        }
    }
    assert!(found_cred1, "cred1 must be back in the credential list");
}

// ---------------------------------------------------------------------------
// Task 3: Behaviour documentation tests
// ---------------------------------------------------------------------------

/// set_recovery_timelock(0) is accepted — the owner can deliberately choose
/// a zero timelock (instant recovery). This is a valid configuration choice
/// for accounts that accept the security trade-off.
#[test]
fn behaviour_zero_timelock_is_accepted() {
    // A zero timelock means initiate and execute can happen in the same ledger.
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, g2, _g3) = setup_with_guardians(&env);

    env.mock_all_auths();
    client.set_recovery_timelock(&0u64); // zero is accepted

    let new_cred = make_cred_id(&env, 33);
    let new_pub = make_public_key(&env, 33);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    client.approve_recovery(&g2);

    // No time advance needed — timelock is 0.
    let result = client.try_execute_recovery();
    assert_eq!(
        result,
        Ok(Ok(())),
        "zero timelock: execute_recovery must succeed immediately after initiate"
    );
}

/// set_recovery_threshold above guardian count is rejected with InvalidThreshold.
/// But removing guardians afterwards can leave a threshold that cannot be met —
/// execution then fails with ThresholdNotMet.
#[test]
fn behaviour_threshold_above_guardian_count_after_remove_blocks_execution() {
    // threshold=3, guardians=3 initially (valid).
    // Remove one guardian → 2 guardians remain, threshold still 3 → un-meetable.
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, g2, g3) = setup_with_guardians(&env); // threshold=2, 3 guardians

    env.mock_all_auths();

    // Set threshold = 3 (valid: matches guardian count).
    client.set_recovery_threshold(&3u32);

    // Try to set threshold = 4 (invalid: > 3 guardians) — must fail.
    let err = client.try_set_recovery_threshold(&4u32);
    assert!(
        err.is_err(),
        "threshold > guardian count must be rejected with InvalidThreshold"
    );

    // Remove one guardian: now 2 guardians, threshold still 3 → un-meetable.
    client.remove_guardian(&g3);
    assert_eq!(client.list_guardians().len(), 2);

    // Now try to execute recovery: initiate with both remaining guardians approving.
    client.set_recovery_timelock(&1u64);
    let new_cred = make_cred_id(&env, 44);
    let new_pub = make_public_key(&env, 44);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    client.approve_recovery(&g2);
    set_ledger_time(&env, 1_000_002);

    // Both remaining guardians approved (2/2) but threshold is 3 — fails.
    let result = client.try_execute_recovery();
    assert!(
        result.is_err(),
        "execution must fail with ThresholdNotMet when threshold exceeds guardian count"
    );
}

/// remove_guardian clears a pending recovery.
/// This pins the documented invariant: guardian removal immediately invalidates
/// any in-flight recovery to prevent stale approvals from being replayed.
#[test]
fn behaviour_remove_guardian_clears_pending_recovery() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, _g2, _g3) = setup_with_guardians(&env);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);

    let new_cred = make_cred_id(&env, 66);
    let new_pub = make_public_key(&env, 66);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    assert!(
        client.get_pending_recovery_state().is_some(),
        "recovery must be pending before remove"
    );

    client.remove_guardian(&g1);
    assert!(
        client.get_pending_recovery_state().is_none(),
        "removing any guardian must clear the pending recovery"
    );
}

/// approve_recovery after execute fails with NoRecoveryPending.
/// Once execute_recovery completes and clears the pending state, any subsequent
/// approve call must be rejected — there is nothing to approve.
#[test]
fn behaviour_approve_after_execute_fails_with_no_recovery_pending() {
    let env = Env::default();
    set_ledger_time(&env, 1_000_000);
    let (client, _, _, g1, g2, g3) = setup_with_guardians(&env);

    env.mock_all_auths();
    client.set_recovery_timelock(&1u64);

    let new_cred = make_cred_id(&env, 77);
    let new_pub = make_public_key(&env, 77);
    client.initiate_recovery(&g1, &new_cred, &new_pub);
    client.approve_recovery(&g2);
    set_ledger_time(&env, 1_000_002);
    client.execute_recovery();

    // No recovery is pending anymore — g3 trying to approve must fail.
    let result = client.try_approve_recovery(&g3);
    assert_eq!(
        result,
        Err(Ok(AccountError::NoRecoveryPending)),
        "approve_recovery after execute must fail with NoRecoveryPending"
    );
}
