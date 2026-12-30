/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/veriforge-axiom-audit v1.1.0 — Core Library (Zero External Dependencies · Node 22+ ESM)
 *
 * Implements SYZ-VERIFORGE-OS Open-Core Static Soundness & Spec-Falsification Gates:
 *   1. Lexer-aware Lean 4, Verus/Rust, Coq (`.v`), and TLA+ (`.tla`) trust-base scanner:
 *      - Strips line comments, arbitrarily nested block comments (Lean, Rust/Verus, Coq, TLA+),
 *        and string literals before rule matching so comments/strings never trigger false positives.
 *      - Permits strictly standard Lean 4 kernel axioms (`propext`, `Classical.choice`, `Quot.sound`).
 *      - Rejects `sorry`, `sorryAx`, `admit`, `axiom` (incl. `private`/`protected`/`local`/`scoped`
 *        and inline `; axiom`), `unsafe` declarations, `@[implemented_by]`, `@[extern]`, `partial def`,
 *        `native_decide`, Verus `assume(...)` / `admit()` / `#[verifier::external_body]` / `unsafe`,
 *        Coq `Admitted.` / `Axiom` / `Parameter` / `Conjecture`, and TLA+ `AXIOM` / `ASSUME`.
 *   2. Mutation-Driven Spec-Falsification Scorer (`>=98.0%` default kill threshold, strict finite bounds).
 *   3. Unkeyed Dual-Family `SHA-512 || SHA3-512` audit digest + SARIF 2.1.0 + CycloneDX 1.6 CBOM.
 *      (Note: This offline zero-dep CLI does NOT invoke Lean/Verus/SMT subprocesses or perform
 *      asymmetric ML-DSA-87 signing; use signed CI receipts or SYZ-VERIFORGE Enterprise for full execution.)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  detectFormalLanguage,
  stripCoqCommentsAndStrings,
  stripCommentsAndStringsForLanguage,
  stripLean4CommentsAndStrings,
  stripRustVerusCommentsAndStrings,
  stripTlaCommentsAndStrings,
} from './lexers.mjs';
import { buildCycloneDx16Cbom, buildSarif210Report, PACKAGE_VERSION } from './exporters.mjs';

export {
  buildCycloneDx16Cbom,
  buildSarif210Report,
  detectFormalLanguage,
  PACKAGE_VERSION,
  stripCoqCommentsAndStrings,
  stripCommentsAndStringsForLanguage,
  stripLean4CommentsAndStrings,
  stripRustVerusCommentsAndStrings,
  stripTlaCommentsAndStrings,
};

export const ALLOWED_LEAN_KERNEL_AXIOMS = Object.freeze([
  'propext',
  'Classical.choice',
  'Quot.sound',
]);

const ALLOWED_SET = new Set(ALLOWED_LEAN_KERNEL_AXIOMS);

const LEAN4_RULES = [
  { code: 'LEAN_SORRY', severity: 'CRITICAL', regex: /\bsorry\b/g, message: 'Forbidden Lean 4 `sorry` placeholder found' },
  { code: 'LEAN_SORRY_AX', severity: 'CRITICAL', regex: /\bsorryAx\b/g, message: 'Forbidden `sorryAx` kernel escape found' },
  { code: 'LEAN_ADMIT', severity: 'CRITICAL', regex: /\badmit\b/g, message: 'Forbidden `admit` tactic found' },
  {
    code: 'LEAN_CUSTOM_AXIOM',
    severity: 'CRITICAL',
    regex: /(?:^|[;\s])(?:(?:private|protected|local|scoped|noncomputable|unsafe)\s+)*axiom\s+([A-Za-z0-9_'.]+)/gm,
    message: 'Custom Lean 4 `axiom` declaration forbidden under Gate 1',
  },
  {
    code: 'LEAN_UNSAFE',
    severity: 'CRITICAL',
    regex: /(?:^|[;\s])(?:(?:private|protected|local|scoped|noncomputable)\s+)*unsafe\s+(?:def|theorem|lemma|structure|inductive|instance|opaque|class|abbrev)\b/gm,
    message: 'Unsafe Lean 4 declaration forbidden in verified slice',
  },
  {
    code: 'LEAN_IMPLEMENTED_BY',
    severity: 'CRITICAL',
    regex: /@\[[^\]]*\bimplemented_by\b[^\]]*\]/g,
    message: 'Lean 4 `@[implemented_by]` kernel bypass forbidden in verified slice',
  },
  {
    code: 'LEAN_EXTERN',
    severity: 'CRITICAL',
    regex: /@\[[^\]]*\bextern\b[^\]]*\]/g,
    message: 'Lean 4 `@[extern]` FFI escape hatch forbidden in verified slice',
  },
  {
    code: 'LEAN_PARTIAL_DEF',
    severity: 'HIGH',
    regex: /(?:^|[;\s])(?:(?:private|protected|local|scoped|noncomputable)\s+)*partial\s+def\b/gm,
    message: 'Lean 4 `partial def` non-terminating escape detected',
  },
  {
    code: 'LEAN_NATIVE_DECIDE',
    severity: 'HIGH',
    regex: /\b(?:native_decide|Lean\.ofReduceBool|Lean\.trustCompiler)\b/g,
    message: 'Lean 4 `native_decide` / compiler trust assumption detected outside standard kernel axioms',
  },
];

const VERUS_RULES = [
  {
    code: 'VERUS_ASSUME_FALSE',
    severity: 'CRITICAL',
    regex: /\bassume\s*\(\s*false\s*\)/g,
    message: 'Verus `assume(false)` unsound proof bypass detected',
  },
  {
    code: 'VERUS_ASSUME_EXPR',
    severity: 'CRITICAL',
    regex: /\bassume\s*\((?!\s*false\s*\))[^)]+\)/g,
    message: 'Verus `assume(<expr>)` unverified assumption detected',
  },
  {
    code: 'VERUS_ADMIT',
    severity: 'CRITICAL',
    regex: /\badmit\s*\(\s*\)/g,
    message: 'Verus `admit()` unproven obligation detected',
  },
  {
    code: 'VERUS_EXTERNAL_BODY',
    severity: 'CRITICAL',
    regex: /#\[\s*verifier::(?:external_body|external_fn_specification|external_type_specification)\b[^\]]*\]/g,
    message: 'Verus `#[verifier::external_body]` / external specification trust bypass detected',
  },
  {
    code: 'VERUS_UNSAFE_BLOCK',
    severity: 'HIGH',
    regex: /\bunsafe\s*(?:\{|fn\b|impl\b)/g,
    message: 'Unverified Rust `unsafe` block/fn detected inside formal slice',
  },
];

const COQ_RULES = [
  { code: 'COQ_ADMITTED', severity: 'CRITICAL', regex: /\bAdmitted\s*\./g, message: 'Coq `Admitted.` incomplete proof detected' },
  { code: 'COQ_ADMIT', severity: 'CRITICAL', regex: /\badmit\s*\./g, message: 'Coq `admit.` tactic bypass detected' },
  {
    code: 'COQ_CUSTOM_AXIOM',
    severity: 'CRITICAL',
    regex: /(?:^|[.\s])(?:Axiom|Axioms|Parameter|Parameters|Conjecture)\s+([A-Za-z0-9_'.]+)/gm,
    message: 'Coq unverified `Axiom`/`Parameter`/`Conjecture` declaration detected',
  },
  {
    code: 'COQ_UNSAFE_FLAG',
    severity: 'CRITICAL',
    regex: /\b(?:Unset\s+Guard\s+Checking|Bypass_check|Set\s+Type\s+In\s+Type)\b/g,
    message: 'Coq kernel soundness flag override detected',
  },
];

const TLA_RULES = [
  {
    code: 'TLA_UNVERIFIED_AXIOM',
    severity: 'HIGH',
    regex: /(?:^|\n)\s*(?:AXIOM|ASSUME|ASSUMPTION)\b[^\n]*/g,
    message: 'TLA+ axiomatic `AXIOM`/`ASSUME` premise requires explicit audit signoff',
  },
];

function computeLineAndCol(text, index) {
  const before = text.slice(0, index);
  const lines = before.split('\n');
  return {
    line: lines.length,
    column: lines[lines.length - 1].length + 1,
  };
}

function rulesForLanguage(language) {
  switch (language) {
    case 'lean4':
      return LEAN4_RULES;
    case 'verus':
      return VERUS_RULES;
    case 'coq':
      return COQ_RULES;
    case 'tla':
      return TLA_RULES;
    case 'axioms_report':
      return [];
    default:
      // Inline text without extension: run Lean 4 + Verus rules (preserving backward compatibility)
      return [...LEAN4_RULES, ...VERUS_RULES];
  }
}

/**
 * Audits Lean 4, Verus/Rust, Coq (`.v`), TLA+ (`.tla`), or `#print axioms` transcript text.
 * Strips comments and strings via language-accurate state-machine lexers before matching source rules,
 * while parsing `#print axioms` reports on the raw transcript.
 */
export function auditLeanAxiomReport(text, fileLabel = '<inline>', explicitLanguage = null) {
  const findings = [];
  const rawSrc = String(text ?? '');
  const language = explicitLanguage || detectFormalLanguage(fileLabel);
  const strippedSrc = stripCommentsAndStringsForLanguage(rawSrc, language);
  const activeRules = rulesForLanguage(language);

  for (const rule of activeRules) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(strippedSrc)) !== null) {
      // Advance index cleanly if the match starts with leading whitespace/semicolon
      const rawSnippet = match[0];
      const leadingWs = rawSnippet.length - rawSnippet.trimStart().length;
      const pos = computeLineAndCol(strippedSrc, match.index + leadingWs);
      findings.push({
        file: fileLabel,
        language,
        line: pos.line,
        column: pos.column,
        severity: rule.severity,
        code: rule.code,
        snippet: rawSnippet.trim(),
        message: rule.message,
      });
    }
  }

  // Parse `#print axioms` outputs (may appear inside comments or `.axioms.txt`, including multiline lists)
  const printAxRegex = /depends on axioms:\s*\[([\s\S]*?)\]/g;
  let axMatch;
  while ((axMatch = printAxRegex.exec(rawSrc)) !== null) {
    const pos = computeLineAndCol(rawSrc, axMatch.index);
    const rawList = axMatch[1]
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (const ax of rawList) {
      if (!ALLOWED_SET.has(ax)) {
        findings.push({
          file: fileLabel,
          language,
          line: pos.line,
          column: pos.column,
          severity: 'CRITICAL',
          code: 'NON_STANDARD_KERNEL_AXIOM',
          snippet: ax,
          message: `Axiom '${ax}' is outside allowed Lean 4 kernel set [${ALLOWED_LEAN_KERNEL_AXIOMS.join(', ')}]`,
        });
      }
    }
  }

  return {
    file: fileLabel,
    language,
    passed: findings.length === 0,
    findingCount: findings.length,
    findings,
  };
}

const SCANNABLE_EXTENSIONS = ['.lean', '.rs', '.v', '.tla', '.axioms.txt'];

/**
 * Recursively scans a directory for `.lean`, `.rs`, `.v`, `.tla`, and `.axioms.txt` files.
 */
export function scanDirectoryForAxioms(rootDir) {
  const results = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (
        entry.name === 'node_modules' ||
        entry.name === '.git' ||
        entry.name === 'dist' ||
        entry.name === 'target' ||
        entry.name === '.lake'
      ) {
        continue;
      }
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (SCANNABLE_EXTENSIONS.some((ext) => entry.name.endsWith(ext))) {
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
 * Evaluates pre-computed mutation-testing results against a minimum kill threshold (default 98.0%).
 * Validates that `minKillPct` is strictly finite in `[0, 100]` (rejects NaN/Infinity).
 */
export function scoreMutationFalsification(mutants, minKillPct = 98.0) {
  if (typeof minKillPct !== 'number' || !Number.isFinite(minKillPct) || minKillPct < 0 || minKillPct > 100) {
    throw new RangeError(`Invalid minKillPct (${String(minKillPct)}): expected finite number in [0, 100].`);
  }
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
 * Builds a canonical UNKEYED dual-family `SHA-512 || SHA3-512` integrity digest over audit output.
 * Explicitly declares `kind: 'UNKEYED_DUAL_FAMILY_DIGEST'` and `signatureAlgorithm: null` —
 * does NOT fabricate asymmetric ML-DSA-87 signatures or external SMT solver claims.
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
    kind: 'UNKEYED_DUAL_FAMILY_DIGEST',
    hashAlgorithms: ['SHA-512', 'SHA3-512'],
    signatureAlgorithm: null,
    issuedAtIso: new Date().toISOString(),
    sha512,
    sha3_512,
    combinedHex: `${sha512}${sha3_512}`,
    summary,
  };
}

export function runSelfTest() {
  const cleanLean = `
    -- Comment containing sorry and admit must NOT trigger false positives
    /- Outer comment /- nested sorry & axiom fake : False -/ still comment -/
    def note : String := "sorry, cannot admit"
    theorem ml_kem_ntt_bounds : 1 + 1 = 2 := rfl
    -- 'ml_kem_ntt_bounds' depends on axioms: [propext, Classical.choice, Quot.sound]
  `;
  const dirtyLean = `
    private axiom backdoor_skip : False
    @[extern "evil_c"] opaque bypass : Nat -> Nat
    partial def divLoop : False := divLoop
    theorem fake : True := by sorry
    -- 'fake' depends on axioms: [propext, sorryAx, backdoor_skip]
  `;
  const dirtyVerus = `
    #[verifier::external_body]
    fn trusted_skip(x: u64) { assume(x > 0); admit(); }
  `;
  const dirtyCoq = `
    (* nested (* Admitted. *) comment is ignored *)
    Axiom secret_escape : False.
    Lemma broken : False. Proof. Admitted.
  `;
  const cleanRes = auditLeanAxiomReport(cleanLean, 'clean.lean');
  const dirtyRes = auditLeanAxiomReport(dirtyLean, 'dirty.lean');
  const verusRes = auditLeanAxiomReport(dirtyVerus, 'dirty.rs');
  const coqRes = auditLeanAxiomReport(dirtyCoq, 'dirty.v');
  const mutPass = scoreMutationFalsification(
    Array.from({ length: 100 }, (_, i) => ({ id: `m-${i}`, killed: i < 99 })),
    98.0,
  );
  const mutFail = scoreMutationFalsification(
    Array.from({ length: 100 }, (_, i) => ({ id: `m-${i}`, killed: i < 92 })),
    98.0,
  );
  if (
    !cleanRes.passed ||
    dirtyRes.passed ||
    verusRes.passed ||
    coqRes.passed ||
    !mutPass.passed ||
    mutFail.passed
  ) {
    throw new Error('veriforge-axiom-audit selftest invariant mismatch');
  }
  const attestation = buildDualKernelAttestation({
    cleanPassed: cleanRes.passed,
    dirtyBlocked: !dirtyRes.passed,
    verusBlocked: !verusRes.passed,
    coqBlocked: !coqRes.passed,
    mutPassRatePct: mutPass.killRatePct,
  });
  return {
    ok: true,
    version: PACKAGE_VERSION,
    cleanPassed: cleanRes.passed,
    dirtyFindings: dirtyRes.findingCount,
    verusFindings: verusRes.findingCount,
    coqFindings: coqRes.findingCount,
    mutPassRatePct: mutPass.killRatePct,
    mutFailVacuousFlagged: mutFail.vacuousSpecFlag,
    attestation,
  };
}
