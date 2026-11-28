# Security Policy

## Not audited

This contract has not been professionally audited. It has not been deployed on mainnet.
Real-network behaviour on the Stellar test network has been exercised (see
`docs/testnet-run.md`); mainnet behaviour is not verified. See `docs/claims-audit.md` for
the full list of claims and their verification status.

## Supported versions

| Version | Supported |
|---|---|
| 0.x (current) | ✅ |

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Please report security issues by opening a [GitHub Security Advisory](https://github.com/obalogunolabimpeoluwakanyinsol-ai/soroban-passkey-account/security/advisories/new) on this repository. This keeps the report confidential until a fix is ready.

Include:
- A description of the vulnerability
- Steps to reproduce or a proof-of-concept
- The potential impact
- Any suggested fix if you have one

You will receive an acknowledgment within 48 hours (target, not a guarantee). We aim to produce a fix and coordinated disclosure within 90 days (target, not a guarantee).

## Known limitations

These are documented design decisions or known gaps, not vulnerabilities. Each has been
verified against the contract code. See `docs/claims-audit.md` for the backing tests.

- **No `rpIdHash` or flag validation.** The contract does not check the `rpIdHash` (bytes
  0–31 of `authenticatorData`) or the user-presence / user-verification flags (byte 32).
  Origin is checked as an exact string match, which provides phishing resistance but does
  not enforce WebAuthn's binding to a specific relying party ID.

- **`clientDataJSON` parsed by byte scanning.** Fields are located by scanning for literal
  byte sequences, not a full JSON parser. The first matching occurrence is used. Unusual JSON
  structure could produce incorrect field extraction.

- **Counter=0 compatibility mode.** Credentials that always report counter=0 are exempt from
  counter checking. Transaction uniqueness relies on the challenge binding instead, but
  counter-based cloning detection is unavailable for such credentials.

- **Zero timelock is accepted.** `set_recovery_timelock(0)` is valid. With a zero timelock,
  initiate and execute can run in the same ledger, removing the cancellation window for the
  owner.

- **One guardian with threshold 1 can complete recovery.** A guardian set with `threshold=1`
  means any single guardian can execute recovery after the timelock. This is an explicit trust
  assumption the owner accepts when setting the threshold.

- **Threshold can exceed guardian count after guardian removal.** Removing a guardian does
  not automatically lower the threshold. If the threshold exceeds the remaining guardian count,
  recovery becomes impossible until the owner lowers the threshold.

- **Account recovery requires a pre-configured guardian network.** If all passkeys are lost
  and no guardians were set up in advance, the account is unrecoverable.

- **No on-chain credential discovery.** The caller must know which `credential_id` to present.
  There is no way to enumerate credentials from outside the contract.

- **Origin validation is exact-match only.** Subdomains of the allow-listed origin are not
  accepted. This is intentional.

- **Not professionally audited.** This contract has not been reviewed by an independent
  security firm.

- **Not deployed on mainnet.** The contract has been run on the Stellar test network
  (see `docs/testnet-run.md`) but not on mainnet.

## Scope

In scope for security reports:
- Logic errors in `__check_auth` (signature verification, counter checking, origin validation)
- Storage manipulation that bypasses authentication
- Denial-of-service vectors that permanently brick accounts

Out of scope:
- Issues in Soroban's native `secp256r1_verify` host function (report those to the Stellar
  core team)
- Social engineering attacks on WebAuthn (these are user/browser issues, not contract issues)
