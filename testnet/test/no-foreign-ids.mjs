/**
 * Guard test: no foreign contract IDs in documentation files.
 *
 * Scans README.md, SECURITY.md, CHANGELOG.md, and every file under docs/ for
 * contract-ID-shaped strings (C[A-Z2-7]{55}) and fails if any appear that are
 * not on the allow-list below.  Also fails if the literal text
 * `FORBIDDEN_CONTRACT_IDS=C` appears anywhere in those files (which would
 * mean a guard-list command line was embedded verbatim).
 *
 * Run with: node --test
 *
 * Why this test exists
 * --------------------
 * docs/testnet-run.md originally embedded the shell command that started the
 * live run, which included FORBIDDEN_CONTRACT_IDS=<11 IDs from other projects>.
 * Those IDs do not belong in this repo.  This test prevents the same mistake
 * from recurring.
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

// Find the repo root: walk up from this file until we find package.json
// (testnet/package.json), then one more level up.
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
// Note: the character class is [A-Z2-7] which is base32 upper-case alphabet.
const CONTRACT_ID_RE = /C[A-Z2-7]{55}/g;

// Matches a guard-list that starts with an actual contract ID rather than a
// placeholder.  FORBIDDEN_CONTRACT_IDS=<... is fine; =C (actual ID) is not.
const FORBIDDEN_CMD_RE = /FORBIDDEN_CONTRACT_IDS=C/g;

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

      FORBIDDEN_CMD_RE.lastIndex = 0;
      if (FORBIDDEN_CMD_RE.test(text)) {
        const relPath = filePath.slice(repoRoot.length + 1);
        violations.push(`${relPath}: contains FORBIDDEN_CONTRACT_IDS=C`);
      }
    }

    assert.deepStrictEqual(
      violations,
      [],
      `Embedded guard list found:\n${violations.join('\n')}`,
    );
  });
});
