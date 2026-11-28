# Contributing to soroban-passkey-account

This is a security-sensitive contract — please read this guide before submitting changes.

## Before you start

- Check existing issues for the work item you want to tackle. If none exists, open one first to discuss the approach before writing code.
- For security vulnerabilities, do **not** open a public issue. See [SECURITY.md](SECURITY.md).

## Development setup

```bash
# The rust-toolchain.toml in the repo root pins the exact toolchain version.
# rustup will install it automatically on first use.

# Build the WASM artifact
cargo build --target wasm32v1-none --release --locked

# Run all tests
cargo test --locked

# Check formatting (must be clean before submitting a PR)
cargo fmt --all -- --check

# Run lints (both targets — must pass with zero warnings)
cargo clippy --all-targets -- -D warnings
cargo clippy --target wasm32v1-none -- -D warnings

# Verify claims table against test names
bash scripts/check_claims.sh
```

All six commands must pass before submitting a PR. CI runs the same commands.

## What we accept

- Bug fixes with a test that reproduces the bug
- Security improvements (discuss in an issue first)
- Performance improvements with benchmarks
- Documentation improvements

## What is out of scope for v1

See the open GitHub issues for planned v2 features. Do not implement social recovery, session keys, or spending limits as part of this contract — those are tracked as separate future projects.

## Pull request process

1. Fork the repo and create a branch off `main`.
2. Write tests for your change. New security-relevant paths require tests.
3. Run all six commands above — all must be clean.
4. Open a PR with a clear description of what changed and why.
5. A maintainer will review. Security-relevant changes require two approvals.

## Code style

- Follow standard Rust formatting (`cargo fmt`).
- No `unsafe` code.
- No hand-rolled cryptography. Use Soroban host functions.
- All `unwrap()` calls must either be in tests or have a comment explaining why panic is correct.
- Public functions must have doc comments.

## License

By contributing, you agree your contributions are licensed under MIT.
