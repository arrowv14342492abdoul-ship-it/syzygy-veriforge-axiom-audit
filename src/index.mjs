/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/veriforge-axiom-audit — Core Library (Zero External Dependencies · Node 22+ ESM)
 *
 * Implements SYZ-VERIFORGE-OS Open-Core Gates:
 *   1. Zero-Axiom & Zero-Sorry Lean 4 / Verus scanner (permits strictly standard kernel axioms:
 *      propext, Classical.choice, Quot.sound; rejects sorry, sorryAx, admit, custom axiom, unsafe,
 *      implemented_by, Verus assume(false) / admit()).
 *   2. Mutation-Driven Spec-Falsification Gate (>=98.0% mutation-kill threshold) defeating vacuous
 *      autoformalized specifications and benchmark gaming.
 *   3. Canonical SHA-512||SHA3-512 Dual-Kernel Attestation digest for CI / DO-178C evidence binders.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const ALLOWED_LEAN_KERNEL_AXIOMS = Object.freeze([
  'propext',
  'Classical.choice',
  'Quot.sound',
]);

const ALLOWED_SET = new Set(ALLOWED_LEAN_KERNEL_AXIOMS);

const FORBIDDEN_SOURCE_PATTERNS = [
  { code: 'LEAN_SORRY', regex: /\bsorry\b/g, message: 'Forbidden `sorry` placeholder found' },
  { code: 'LEAN_SORRY_AX', regex: /\bsorryAx\b/g, message: 'Forbidden `sorryAx` axiom dependency' },
  { code: 'LEAN_ADMIT', regex: /\badmit\b/g, message: 'Forbidden `admit` tactic/call found' },
  {
    code: 'LEAN_CUSTOM_AXIOM',
    regex: /^\s*axiom\s+([A-Za-z0-9_'.]+)/gm,
    message: 'Custom `axiom` declaration forbidden under Gate 1',
  },
  {
    code: 'LEAN_UNSAFE',
    regex: /^\s*(?:unsafe\s+def|@\[implemented_by\b)/gm,
    message: 'Unsafe/implemented_by escape hatch forbidden in verified slice',
  },
  {
    code: 'VERUS_ASSUME_FALSE',
    regex: /\bassume\s*\(\s*false\s*\)/g,
    message: 'Verus `assume(false)` unsound bypass detected',
  },
];

/**
 * Audits Lean 4 source, Verus Rust source, or `#print axioms` output text.
 */
export function auditLeanAxiomReport(text, fileLabel = '<inline>') {
  const findings = [];
  const src = String(text ?? '');

  for (const rule of FORBIDDEN_SOURCE_PATTERNS) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(src)) !== null) {
      const lineNum = src.slice(0, match.index).split('\n').length;
      findings.push({
        file: fileLabel,
        line: lineNum,
        code: rule.code,
        snippet: match[0].trim(),
        message: rule.message,
      });
    }
  }

  // Parse `#print axioms` lines of the form: "'Foo.bar' depends on axioms: [propext, customAx]"
  const printAxRegex = /depends on axioms:\s*\[([^\]]*)\]/g;
  let axMatch;
  while ((axMatch = printAxRegex.exec(src)) !== null) {
    const lineNum = src.slice(0, axMatch.index).split('\n').length;
    const rawList = axMatch[1]
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const ax of rawList) {
      if (!ALLOWED_SET.has(ax)) {
        findings.push({
          file: fileLabel,
          line: lineNum,
          code: 'NON_STANDARD_KERNEL_AXIOM',
          snippet: ax,
          message: `Axiom '${ax}' is outside allowed kernel set [${ALLOWED_LEAN_KERNEL_AXIOMS.join(', ')}]`,
        });
      }
    }
  }

  return {
    file: fileLabel,
    passed: findings.length === 0,
    findingCount: findings.length,
    findings,
  };
}

/**
 * Recursively scans a directory for `.lean`, `.rs`, and `.axioms.txt` files.
 */
export function scanDirectoryForAxioms(rootDir) {
  const results = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'dist') {
        continue;
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (
        entry.name.endsWith('.lean') ||
        entry.name.endsWith('.rs') ||
        entry.name.endsWith('.axioms.txt')
      ) {
        const text = fs.readFileSync(full, 'utf8');
        results.push(auditLeanAxiomReport(text, path.relative(rootDir, full)));
      }
    }
  };
  walk(rootDir);
  const totalFindings = results.reduce((acc, r) => acc + r.findingCount, 0);
  return {
    rootDir,
    filesScanned: results.length,
    passed: totalFindings === 0,
    totalFindings,
    results,
  };
}

/**
 * Evaluates mutation-driven spec falsification against a minimum kill threshold (default 98.0%).
 */
export function scoreMutationFalsification(mutants, minKillPct = 98.0) {
  const list = Array.isArray(mutants) ? mutants : [];
  const total = list.length;
  const killed = list.filter((m) => m && m.killed === true).length;
  const survived = list.filter((m) => !m || m.killed !== true);
  const killRatePct = total > 0 ? Math.round((killed / total) * 10_000) / 100 : 0;
  const passed = total > 0 && killRatePct >= minKillPct;

  return {
    totalMutants: total,
    killedMutants: killed,
    survivedMutants: survived.length,
    killRatePct,
    minKillPct,
    passed,
    vacuousSpecFlag: !passed,
    survivedIds: survived.map((m, i) => (m && m.id ? String(m.id) : `mutant-${i}`)),
  };
}

/**
 * Builds canonical SHA-512||SHA3-512 attestation digest over dual-kernel & mutation audit output.
 */
export function buildDualKernelAttestation(summary) {
  const canonical = JSON.stringify(summary);
  const domain = 'SYZYGY-VERIFORGE-AXIOM-AUDIT-V1';
  const prefix = Buffer.from(`${domain}\n`, 'utf8');
  const payload = Buffer.from(canonical, 'utf8');
  const sha512 = crypto.createHash('sha512').update(prefix).update(payload).digest('hex');
  const sha3_512 = crypto.createHash('sha3-512').update(prefix).update(payload).digest('hex');
  return {
    domain,
    issuedAtIso: new Date().toISOString(),
    sha512,
    sha3_512,
    combinedHex: `${sha512}${sha3_512}`,
    summary,
  };
}

export function runSelfTest() {
  const cleanLean = `
    theorem ml_kem_ntt_bounds : True := trivial
    -- 'ml_kem_ntt_bounds' depends on axioms: [propext, Classical.choice, Quot.sound]
  `;
  const dirtyLean = `
    axiom backdoor_skip : False
    theorem fake : True := by sorry
    -- 'fake' depends on axioms: [propext, sorryAx, backdoor_skip]
  `;
  const cleanRes = auditLeanAxiomReport(cleanLean, 'clean.lean');
  const dirtyRes = auditLeanAxiomReport(dirtyLean, 'dirty.lean');
  const mutPass = scoreMutationFalsification(
    Array.from({ length: 100 }, (_, i) => ({ id: `m-${i}`, killed: i < 99 })),
    98.0,
  );
  const mutFail = scoreMutationFalsification(
    Array.from({ length: 100 }, (_, i) => ({ id: `m-${i}`, killed: i < 92 })),
    98.0,
  );
  if (!cleanRes.passed || dirtyRes.passed || !mutPass.passed || mutFail.passed) {
    throw new Error('veriforge-axiom-audit selftest invariant mismatch');
  }
  return {
    ok: true,
    cleanPassed: cleanRes.passed,
    dirtyFindings: dirtyRes.findingCount,
    mutPassRatePct: mutPass.killRatePct,
    mutFailVacuousFlagged: mutFail.vacuousSpecFlag,
    attestation: buildDualKernelAttestation({
      cleanPassed: cleanRes.passed,
      dirtyBlocked: !dirtyRes.passed,
      mutPassRatePct: mutPass.killRatePct,
    }),
  };
}
