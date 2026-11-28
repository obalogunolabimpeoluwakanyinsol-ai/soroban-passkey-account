/**
 * Guard test: no foreign contract IDs in documentation files.
 *
 * Scans README.md, SECURITY.md, CHANGELOG.md, and every file under docs/ for
 * contract-ID-shaped strings (C[A-Z2-7]{55}) and fails if any appear that are
 * not on the allow-list below.  Also fails if FORBIDDEN_CONTRACT_IDS= is
 * immediately followed by a contract-ID-shaped string (C[A-Z2-7]{55}), which
 * would mean a guard-list command line was embedded verbatim.  Prose that
 * merely names the variable or the pattern — without an actual ID after the
 * equals sign — does not trigger the check.
 *
 * Run with: node --test
 *
 * Why this test exists
 * --------------------
 * docs/testnet-run.md originally embedded the shell command that started the
 * live run, which included FORBIDDEN_CONTRACT_IDS= followed by 11 IDs from
 * other projects.  Those IDs do not belong in this repo.  This test prevents
 * the same mistake from recurring.
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

// ---------------------------------------------------------------------------
// Allow-list: contract-ID-shaped strings that are legitimate in these files.
// ---------------------------------------------------------------------------

const ALLOWED_IDS = new Set([
  // This repo's own contract, deployed on the Stellar test network 2026-11-28.
  'CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV',

  // The Soroban all-zeros contract address (StrKey of 32 zero bytes).
  // It appears in testnet/test/sim-auth.mjs as an offline test placeholder
  // and in test_snapshots/ as the Soroban test-env contract address.
  // Those files are not in the scanned set, but keep the entry here for
  // documentation in case they are ever added to the scan list.
  'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAITA4',
]);

// ---------------------------------------------------------------------------
// Files to scan: repo root docs + three named root-level files.
// Paths are relative to the repository root.
// ---------------------------------------------------------------------------

// Find the repo root by going one level above the testnet/ directory.
const testnetDir = resolve(new URL('.', import.meta.url).pathname, '..');
const repoRoot = resolve(testnetDir, '..');

function collectFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...collectFiles(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

const scanTargets = [
  join(repoRoot, 'README.md'),
  join(repoRoot, 'SECURITY.md'),
  join(repoRoot, 'CHANGELOG.md'),
  ...collectFiles(join(repoRoot, 'docs')),
];

// ---------------------------------------------------------------------------
// Regex patterns
// ---------------------------------------------------------------------------

// Matches any Stellar contract ID (C + 55 base-32 uppercase chars).
const CONTRACT_ID_RE = /C[A-Z2-7]{55}/g;

// Matches FORBIDDEN_CONTRACT_IDS= immediately followed by a contract-ID-shaped
// string (C[A-Z2-7]{55}).  This catches a real guard list being embedded in
// docs.  It does NOT match prose that merely names the variable (e.g.
// "FORBIDDEN_CONTRACT_IDS=<placeholder>") because <, letters like 'l', 'i',
// and lower-case characters are outside [A-Z2-7].
const EMBEDDED_GUARD_LIST_RE = /FORBIDDEN_CONTRACT_IDS=C[A-Z2-7]{55}/g;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('no-foreign-ids', () => {
  it('no foreign contract IDs in README, SECURITY, CHANGELOG, docs/', () => {
    const violations = [];

    for (const filePath of scanTargets) {
      let text;
      try {
        text = readFileSync(filePath, 'utf8');
      } catch {
        // File may not exist on some branches; skip gracefully.
        continue;
      }

      let match;
      CONTRACT_ID_RE.lastIndex = 0;
      while ((match = CONTRACT_ID_RE.exec(text)) !== null) {
        const id = match[0];
        if (!ALLOWED_IDS.has(id)) {
          // Find approximate line number for the error message.
          const lineNum = text.slice(0, match.index).split('\n').length;
          const relPath = filePath.slice(repoRoot.length + 1);
          violations.push(`${relPath}:${lineNum}: foreign contract ID ${id}`);
        }
      }
    }

    assert.deepStrictEqual(
      violations,
      [],
      `Foreign contract IDs found:\n${violations.join('\n')}`,
    );
  });

  it('FORBIDDEN_CONTRACT_IDS guard list not embedded verbatim in docs', () => {
    const violations = [];

    for (const filePath of scanTargets) {
      let text;
      try {
        text = readFileSync(filePath, 'utf8');
      } catch {
        continue;
      }

      EMBEDDED_GUARD_LIST_RE.lastIndex = 0;
      if (EMBEDDED_GUARD_LIST_RE.test(text)) {
        const relPath = filePath.slice(repoRoot.length + 1);
        violations.push(
          `${relPath}: contains FORBIDDEN_CONTRACT_IDS= followed by a contract-ID-shaped string`,
        );
      }
    }

    assert.deepStrictEqual(
      violations,
      [],
      `Embedded guard list found:\n${violations.join('\n')}`,
    );
  });

  // -------------------------------------------------------------------------
  // Inline regex unit tests — no files needed.
  // These verify that EMBEDDED_GUARD_LIST_RE matches only an actual embedded
  // list (a real contract-ID-shaped string after the equals sign) and not
  // prose that merely names the variable or uses a placeholder.
  // -------------------------------------------------------------------------

  it('EMBEDDED_GUARD_LIST_RE does NOT match a placeholder value', () => {
    // A redacted command line like the one in docs/testnet-run.md must not
    // trigger the check.  The placeholder starts with '<', which is outside
    // [A-Z2-7], so the regex cannot match.
    const safe = 'FORBIDDEN_CONTRACT_IDS=<list of contract IDs from other projects, not published> node run.mjs';
    EMBEDDED_GUARD_LIST_RE.lastIndex = 0;
    assert.strictEqual(
      EMBEDDED_GUARD_LIST_RE.test(safe),
      false,
      'placeholder value should not match EMBEDDED_GUARD_LIST_RE',
    );
  });

  it('EMBEDDED_GUARD_LIST_RE DOES match an actual contract-ID-shaped value', () => {
    // Build a syntactically valid contract-ID-shaped string without writing
    // a real or meaningful ID literally in this source file.
    const fakeId = 'C' + 'A'.repeat(54) + 'B';   // 56 chars: C + 54 A's + B
    assert.match(fakeId, /^C[A-Z2-7]{55}$/);       // confirm it has the right shape
    const dangerous = `FORBIDDEN_CONTRACT_IDS=${fakeId},CDEYIZKESX4E6NU35YE2RWMI3CAJ6RNHOAUJSELPANDNNDZPPCP7BVWV node run.mjs`;
    EMBEDDED_GUARD_LIST_RE.lastIndex = 0;
    assert.strictEqual(
      EMBEDDED_GUARD_LIST_RE.test(dangerous),
      true,
      'actual contract-ID-shaped value must match EMBEDDED_GUARD_LIST_RE',
    );
  });
});
