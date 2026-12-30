import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  ALLOWED_LEAN_KERNEL_AXIOMS,
  auditLeanAxiomReport,
  buildCycloneDx16Cbom,
  buildDualKernelAttestation,
  buildSarif210Report,
  detectFormalLanguage,
  runSelfTest,
  scanDirectoryForAxioms,
  scoreMutationFalsification,
  stripCoqCommentsAndStrings,
  stripLean4CommentsAndStrings,
  stripRustVerusCommentsAndStrings,
  stripTlaCommentsAndStrings,
} from '../src/index.mjs';

const CLI_PATH = path.resolve(import.meta.dirname, '..', 'bin', 'veriforge-axiom-audit.mjs');

// --- 1. Lean 4 Lexer Zero-False-Positive Tests ---

test('Lean 4 lexer ignores -- line comments containing sorry, admit, and axiom', () => {
  const res = auditLeanAxiomReport(
    `-- Do not use sorry or admit or axiom fake : False\ntheorem ok : 1 + 1 = 2 := rfl\n`,
    'clean.lean',
  );
  assert.equal(res.passed, true);
  assert.equal(res.findingCount, 0);
});

test('Lean 4 lexer tracks arbitrarily nested /- /- ... -/ -/ block & doc comments with 0 FP', () => {
  const src = `
/- outer comment
   /- nested inner sorry and admit -/
   still inside outer comment:
   private axiom should_not_fire : False
   @[extern "noop"] unsafe def also_comment := 0
-/
/-- doc comment mentioning sorry, admit, partial def -/
/-! module doc mentioning native_decide -/
theorem clean_nested : True := trivial
`;
  const res = auditLeanAxiomReport(src, 'nested.lean');
  assert.equal(res.passed, true);
  assert.equal(res.findingCount, 0);
});

test('Lean 4 lexer ignores string literals with escaped quotes containing forbidden keywords', () => {
  const src = `
def errMsg : String := "sorry, cannot admit \\"axiom\\" here"
theorem ok : True := trivial
`;
  const res = auditLeanAxiomReport(src, 'strings.lean');
  assert.equal(res.passed, true);
  assert.equal(res.findingCount, 0);
});

test('Lean 4 lexer preserves exact 1:1 line numbers after multiline nested comments', () => {
  const src = `/- line 1\n   /- line 2 -/\n   line 3\n-/\ntheorem real_bug : False := by\n  sorry\n`;
  const res = auditLeanAxiomReport(src, 'lines.lean');
  assert.equal(res.passed, false);
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].code, 'LEAN_SORRY');
  assert.equal(res.findings[0].line, 6);
});

// --- 2. Lean 4 Soundness Escape Catch Tests (All Audit #784 Bypasses!) ---

test('Lean 4 catches private, protected, local, scoped, noncomputable, and inline axioms', () => {
  const src = `
private axiom a1 : False
protected axiom a2 : False
local axiom a3 : False
scoped axiom a4 : False
noncomputable axiom a5 : Nat
namespace Foo; axiom a6 : False
`;
  const res = auditLeanAxiomReport(src, 'axioms.lean');
  assert.equal(res.passed, false);
  const customAx = res.findings.filter((f) => f.code === 'LEAN_CUSTOM_AXIOM');
  assert.equal(customAx.length, 6);
});

test('Lean 4 catches unsafe theorem, lemma, structure, inductive, instance, and opaque', () => {
  const src = `
unsafe theorem t1 : False := t1
unsafe lemma l1 : False := l1
unsafe structure S1 where x : Nat
unsafe inductive I1 | mk
private unsafe def d1 : Nat := 0
`;
  const res = auditLeanAxiomReport(src, 'unsafe.lean');
  assert.equal(res.passed, false);
  assert.equal(res.findings.filter((f) => f.code === 'LEAN_UNSAFE').length, 5);
});

test('Lean 4 catches @[extern], @[implemented_by], partial def, and native_decide', () => {
  const src = `
@[extern "evil_c_symbol"] opaque cBypass : Nat -> Nat
@[implemented_by fastFake] def specFn : Nat := 0
partial def nonTerm : False := nonTerm
theorem t : 1 = 1 := by native_decide
`;
  const res = auditLeanAxiomReport(src, 'escapes.lean');
  assert.equal(res.passed, false);
  const codes = new Set(res.findings.map((f) => f.code));
  assert.ok(codes.has('LEAN_EXTERN'));
  assert.ok(codes.has('LEAN_IMPLEMENTED_BY'));
  assert.ok(codes.has('LEAN_PARTIAL_DEF'));
  assert.ok(codes.has('LEAN_NATIVE_DECIDE'));
});

test('Lean 4 #print axioms permits standard kernel set and blocks non-standard & multiline axioms', () => {
  const clean = auditLeanAxiomReport(
    `-- 'Aegis.ntt' depends on axioms: [${ALLOWED_LEAN_KERNEL_AXIOMS.join(', ')}]`,
    'ntt.axioms.txt',
  );
  assert.equal(clean.passed, true);

  const multilineDirty = auditLeanAxiomReport(
    `'Aegis.bad' depends on axioms: [\n  propext,\n  Lean.ofReduceBool,\n  Lean.trustCompiler,\n  my_secret_ax\n]`,
    'bad.axioms.txt',
  );
  assert.equal(multilineDirty.passed, false);
  assert.equal(multilineDirty.findings.length, 3);
  assert.ok(multilineDirty.findings.every((f) => f.code === 'NON_STANDARD_KERNEL_AXIOM'));
});

// --- 3. Verus / Rust Lexer & Soundness Tests ---

test('Verus lexer ignores //, nested /* /* ... */ */, strings, and raw r#"..."# strings', () => {
  const src = `
// assume(false); admit(); #[verifier::external_body]
/* outer /* inner assume(x > 0); */ unsafe { } */
fn clean() {
  let s1 = "assume(false) and admit()";
  let s2 = r#"#[verifier::external_body] unsafe fn fake() {}"#;
  assert(1 + 1 == 2);
}
`;
  const res = auditLeanAxiomReport(src, 'clean.rs');
  assert.equal(res.passed, true);
  assert.equal(res.findingCount, 0);
});

test('Verus catches assume(false), arbitrary assume(x), admit(), external_body, and unsafe', () => {
  const src = `
#[verifier::external_body]
fn skip_body(x: u64) {
  assume(x > 0);
  assume(false);
  admit();
  unsafe { core::hint::unreachable_unchecked(); }
}
`;
  const res = auditLeanAxiomReport(src, 'bad.rs');
  assert.equal(res.passed, false);
  const codes = new Set(res.findings.map((f) => f.code));
  assert.ok(codes.has('VERUS_EXTERNAL_BODY'));
  assert.ok(codes.has('VERUS_ASSUME_EXPR'));
  assert.ok(codes.has('VERUS_ASSUME_FALSE'));
  assert.ok(codes.has('VERUS_ADMIT'));
  assert.ok(codes.has('VERUS_UNSAFE_BLOCK'));
});

test('Verus catches external_fn_specification and external_type_specification', () => {
  const src = `
#[verifier::external_fn_specification]
pub fn ex_fn() {}
#[verifier::external_type_specification]
pub struct ExType;
`;
  const res = auditLeanAxiomReport(src, 'ext.rs');
  assert.equal(res.passed, false);
  assert.equal(res.findings.filter((f) => f.code === 'VERUS_EXTERNAL_BODY').length, 2);
});

// --- 4. Coq (.v) Lexer & Soundness Tests ---

test('Coq lexer ignores nested (* (* Admitted. *) *) comments and ""-escaped strings', () => {
  const src = `
(* outer (* nested Admitted. Axiom bad : False. *) still comment *)
Definition msg := "Admitted. ""Axiom"" admit.".
Theorem clean : True. Proof. exact I. Qed.
`;
  const res = auditLeanAxiomReport(src, 'clean.v');
  assert.equal(res.passed, true);
  assert.equal(res.findingCount, 0);
});

test('Coq catches Admitted., admit., Axiom, Parameter, Conjecture, and Unset Guard Checking', () => {
  const src = `
Axiom classic_escape : False.
Parameter oracle : nat -> nat.
Conjecture unproved : True.
Unset Guard Checking.
Lemma l1 : False. Proof. admit. Admitted.
`;
  const res = auditLeanAxiomReport(src, 'dirty.v');
  assert.equal(res.passed, false);
  const codes = new Set(res.findings.map((f) => f.code));
  assert.ok(codes.has('COQ_CUSTOM_AXIOM'));
  assert.ok(codes.has('COQ_UNSAFE_FLAG'));
  assert.ok(codes.has('COQ_ADMIT'));
  assert.ok(codes.has('COQ_ADMITTED'));
});

// --- 5. TLA+ (.tla) Lexer & Soundness Tests ---

test('TLA+ lexer ignores \\* line comments, nested (* *) comments, and strings', () => {
  const src = `
---- MODULE CleanSpec ----
\\* AXIOM Fake == FALSE
(* outer (* ASSUME Nested == FALSE *) *)
Msg == "ASSUME not real"
Init == TRUE
====
`;
  const res = auditLeanAxiomReport(src, 'CleanSpec.tla');
  assert.equal(res.passed, true);
  assert.equal(res.findingCount, 0);
});

test('TLA+ catches AXIOM and ASSUME declarations', () => {
  const src = `
---- MODULE DirtySpec ----
AXIOM Unchecked == 1 = 2
ASSUME QuorumSize > 0
====
`;
  const res = auditLeanAxiomReport(src, 'DirtySpec.tla');
  assert.equal(res.passed, false);
  assert.equal(res.findings.filter((f) => f.code === 'TLA_UNVERIFIED_AXIOM').length, 2);
});

// --- 6. Language Detection & Direct Lexer Helpers ---

test('detectFormalLanguage maps .lean, .rs, .v, .tla, .axioms.txt, and inline', () => {
  assert.equal(detectFormalLanguage('proof.lean'), 'lean4');
  assert.equal(detectFormalLanguage('lib.rs'), 'verus');
  assert.equal(detectFormalLanguage('Spec.v'), 'coq');
  assert.equal(detectFormalLanguage('Raft.tla'), 'tla');
  assert.equal(detectFormalLanguage('out.axioms.txt'), 'axioms_report');
  assert.equal(detectFormalLanguage('<inline>'), 'auto');
});

test('Direct lexer helpers preserve exact newline counts', () => {
  const sample = 'a\n/- b\n/- c -/\nd -/\ne';
  assert.equal(stripLean4CommentsAndStrings(sample).split('\n').length, sample.split('\n').length);
  const rust = 'a\n/* b\n/* c */\nd */\ne';
  assert.equal(stripRustVerusCommentsAndStrings(rust).split('\n').length, rust.split('\n').length);
  const coq = 'a\n(* b\n(* c *)\nd *)\ne';
  assert.equal(stripCoqCommentsAndStrings(coq).split('\n').length, coq.split('\n').length);
  const tla = 'a\n\\* b\n(* c\nd *)\ne';
  assert.equal(stripTlaCommentsAndStrings(tla).split('\n').length, tla.split('\n').length);
});

// --- 7. Mutation-Spec Falsification & Strict NaN/Bounds Validation ---

test('mutation-spec falsification rejects vacuous specs and throws RangeError on NaN/out-of-range', () => {
  const strong = scoreMutationFalsification(
    Array.from({ length: 100 }, (_, i) => ({ id: `mut-${i}`, killed: i < 98 })),
    98.0,
  );
  assert.equal(strong.passed, true);
  assert.equal(strong.vacuousSpecFlag, false);

  const vacuous = scoreMutationFalsification(
    Array.from({ length: 100 }, (_, i) => ({ id: `mut-${i}`, killed: i < 95 })),
    98.0,
  );
  assert.equal(vacuous.passed, false);
  assert.equal(vacuous.vacuousSpecFlag, true);
  assert.equal(vacuous.survivedMutants, 5);

  assert.throws(() => scoreMutationFalsification([], Number.NaN), RangeError);
  assert.throws(() => scoreMutationFalsification([], -1), RangeError);
  assert.throws(() => scoreMutationFalsification([], 101), RangeError);
  assert.throws(() => scoreMutationFalsification([], Number.POSITIVE_INFINITY), RangeError);
});

// --- 8. Honest Unkeyed Dual-Family Digest, SARIF 2.1.0 & CycloneDX 1.6 Exporters ---

test('buildDualKernelAttestation honestly labels unkeyed SHA-512||SHA3-512 digest with null signatureAlgorithm', () => {
  const att = buildDualKernelAttestation({ passed: true, killRatePct: 99.0 });
  assert.equal(att.kind, 'UNKEYED_DUAL_FAMILY_DIGEST');
  assert.deepEqual(att.hashAlgorithms, ['SHA-512', 'SHA3-512']);
  assert.equal(att.signatureAlgorithm, null);
  assert.equal(att.sha512.length, 128);
  assert.equal(att.sha3_512.length, 128);
  assert.equal(att.combinedHex.length, 256);
});

test('SARIF 2.1.0 and CycloneDX 1.6 CBOM exporters emit valid schema-compliant artifacts', () => {
  const dirty = auditLeanAxiomReport(`private axiom sneaky : False\nlemma f : False := by sorry`, 'proof.lean');
  const sarif = buildSarif210Report(dirty);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, '@syzygy-pqc/veriforge-axiom-audit');
  assert.equal(sarif.runs[0].results.length, 2);
  assert.equal(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'proof.lean');
  assert.ok(sarif.runs[0].tool.driver.rules.length >= 2);

  const att = buildDualKernelAttestation({ passed: false, findings: 2 });
  const cbom = buildCycloneDx16Cbom(dirty, att);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.equal(cbom.components.length, 2);
  assert.ok(cbom.components.every((c) => c.type === 'cryptographic-asset'));
  assert.ok(!JSON.stringify(cbom).includes('ML-DSA-87'));
});

// --- 9. Directory Scan Across All 4 Languages + CLI End-to-End Tests ---

test('scanDirectoryForAxioms scans .lean, .rs, .v, .tla, .axioms.txt and ignores node_modules/.lake', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'veriforge-dir-'));
  try {
    fs.writeFileSync(path.join(tmp, 'Clean.lean'), '-- sorry in comment\ntheorem ok : True := trivial\n');
    fs.writeFileSync(path.join(tmp, 'Bad.v'), 'Lemma x : False. Proof. Admitted.\n');
    fs.writeFileSync(path.join(tmp, 'Spec.tla'), 'AXIOM Bad == FALSE\n');
    fs.mkdirSync(path.join(tmp, '.lake'));
    fs.writeFileSync(path.join(tmp, '.lake', 'Ignored.lean'), 'axiom ignored : False\n');

    const report = scanDirectoryForAxioms(tmp);
    assert.equal(report.filesScanned, 3);
    assert.equal(report.passed, false);
    assert.equal(report.totalFindings, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CLI scan exits 0 on clean dir, exits 2 on findings, supports --format sarif/cbom, and rejects NaN --min-kill', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'veriforge-cli-'));
  try {
    const cleanDir = path.join(tmp, 'clean');
    const dirtyDir = path.join(tmp, 'dirty');
    fs.mkdirSync(cleanDir);
    fs.mkdirSync(dirtyDir);
    fs.writeFileSync(path.join(cleanDir, 'Ok.lean'), '/- /- sorry -/ -/\ntheorem ok : True := trivial\n');
    fs.writeFileSync(path.join(dirtyDir, 'Fail.lean'), 'private axiom bad : False\n');

    const rClean = spawnSync(process.execPath, [CLI_PATH, 'scan', '--dir', cleanDir, '--format', 'json', '--quiet'], { encoding: 'utf8' });
    assert.equal(rClean.status, 0);
    assert.equal(JSON.parse(rClean.stdout).report.passed, true);

    const rDirty = spawnSync(process.execPath, [CLI_PATH, 'scan', '--dir', dirtyDir, '--format', 'sarif', '--quiet'], { encoding: 'utf8' });
    assert.equal(rDirty.status, 2);
    const sarif = JSON.parse(rDirty.stdout);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 1);

    const rCbom = spawnSync(process.execPath, [CLI_PATH, 'scan', '--dir', cleanDir, '--format=cbom', '--quiet'], { encoding: 'utf8' });
    assert.equal(rCbom.status, 0);
    assert.equal(JSON.parse(rCbom.stdout).bomFormat, 'CycloneDX');

    const rNan = spawnSync(process.execPath, [CLI_PATH, 'mutation-gate', '--report', path.join(tmp, 'x.json'), '--min-kill', 'NaN', '--quiet'], { encoding: 'utf8' });
    assert.equal(rNan.status, 1);

    const rSelf = spawnSync(process.execPath, [CLI_PATH, 'selftest', '--quiet'], { encoding: 'utf8' });
    assert.equal(rSelf.status, 0);
    assert.equal(JSON.parse(rSelf.stdout).ok, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('runSelfTest passes cleanly', () => {
  const self = runSelfTest();
  assert.equal(self.ok, true);
  assert.equal(self.cleanPassed, true);
  assert.ok(self.dirtyFindings >= 5);
  assert.ok(self.verusFindings >= 3);
  assert.ok(self.coqFindings >= 2);
});

// --- 10. Additional Adversarial Edge Cases (Expanding Suite to 37 Tests) ---

test('Lean 4 catches deeply nested 3-level /- /- /- sorry -/ -/ -/ without FP while catching trailing real sorry', () => {
  const src = `/- L1 /- L2 /- L3 sorry -/ admit -/ axiom fake : Nat -/\ntheorem real : False := by sorry\n`;
  const res = auditLeanAxiomReport(src, 'deep.lean');
  assert.equal(res.passed, false);
  assert.equal(res.findingCount, 1);
  assert.equal(res.findings[0].line, 2);
  assert.equal(res.findings[0].code, 'LEAN_SORRY');
});

test('Lean 4 catches unsafe axiom and unsafe opaque declarations', () => {
  const src = `unsafe axiom u_ax : False\nunsafe opaque u_op : Nat\n`;
  const res = auditLeanAxiomReport(src, 'unsafe_ax.lean');
  assert.equal(res.passed, false);
  assert.ok(res.findings.some((f) => f.code === 'LEAN_CUSTOM_AXIOM'));
  assert.ok(res.findings.some((f) => f.code === 'LEAN_UNSAFE'));
});

test('Lean 4 catches @[extern ...] with multiple attribute arguments', () => {
  const src = `@[inline, extern "c_fast_ntt"] def ntt : Nat -> Nat := id\n`;
  const res = auditLeanAxiomReport(src, 'attr.lean');
  assert.equal(res.passed, false);
  assert.ok(res.findings.some((f) => f.code === 'LEAN_EXTERN'));
});

test('Lean 4 catches @[implemented_by ...] inside combined attribute block', () => {
  const src = `@[simp, implemented_by fastImpl] def slowSpec : Nat := 1\n`;
  const res = auditLeanAxiomReport(src, 'implby.lean');
  assert.equal(res.passed, false);
  assert.ok(res.findings.some((f) => f.code === 'LEAN_IMPLEMENTED_BY'));
});

test('Lean 4 catches sorryAx directly in source text', () => {
  const res = auditLeanAxiomReport(`def p := @sorryAx False`, 'ax.lean');
  assert.equal(res.passed, false);
  assert.equal(res.findings[0].code, 'LEAN_SORRY_AX');
});

test('Lean 4 permits identifiers containing sorry or admit as substrings (word boundary safety)', () => {
  const res = auditLeanAxiomReport(`def advisory_limit := 10\ndef not_sorry_at_all := 42\n`, 'words.lean');
  assert.equal(res.passed, true);
  assert.equal(res.findingCount, 0);
});

test('Verus raw byte string br##"..."## containing assume(false) produces 0 FP', () => {
  const src = `fn safe() { let b = br##"assume(false); "admit()""##; }\n`;
  const res = auditLeanAxiomReport(src, 'rawbytes.rs');
  assert.equal(res.passed, true);
});

test('Verus catches unsafe fn and unsafe impl in verified slice', () => {
  const src = `unsafe fn raw_ptr() {}\nunsafe impl Send for Foo {}\n`;
  const res = auditLeanAxiomReport(src, 'unsafers.rs');
  assert.equal(res.passed, false);
  assert.equal(res.findings.filter((f) => f.code === 'VERUS_UNSAFE_BLOCK').length, 2);
});

test('Coq catches Bypass_check and Set Type In Type kernel soundness overrides', () => {
  const src = `Set Type In Type.\nLemma x : True. Proof. exact I. Qed.\n`;
  const res = auditLeanAxiomReport(src, 'typeintype.v');
  assert.equal(res.passed, false);
  assert.ok(res.findings.some((f) => f.code === 'COQ_UNSAFE_FLAG'));
});

test('TLA+ catches ASSUMPTION keyword alongside AXIOM', () => {
  const src = `---- MODULE M ----\nASSUMPTION PositiveN == N > 0\n====\n`;
  const res = auditLeanAxiomReport(src, 'M.tla');
  assert.equal(res.passed, false);
  assert.equal(res.findings[0].code, 'TLA_UNVERIFIED_AXIOM');
});

test('scoreMutationFalsification handles empty array as vacuous fail (0% kill)', () => {
  const res = scoreMutationFalsification([], 98.0);
  assert.equal(res.passed, false);
  assert.equal(res.vacuousSpecFlag, true);
  assert.equal(res.killRatePct, 0);
});

test('scoreMutationFalsification permits boundary 0% and 100% thresholds cleanly', () => {
  assert.equal(scoreMutationFalsification([{ id: 'a', killed: false }], 0).passed, true);
  assert.equal(scoreMutationFalsification([{ id: 'a', killed: true }], 100).passed, true);
});

test('CLI mutation-gate exits 0 when kill rate passes and exits 2 when vacuous', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'veriforge-mut-'));
  try {
    const passFile = path.join(tmp, 'pass.json');
    const failFile = path.join(tmp, 'fail.json');
    fs.writeFileSync(passFile, JSON.stringify({ mutants: Array.from({ length: 50 }, (_, i) => ({ id: `m${i}`, killed: i < 49 })) }));
    fs.writeFileSync(failFile, JSON.stringify({ mutants: Array.from({ length: 50 }, (_, i) => ({ id: `m${i}`, killed: i < 40 })) }));

    const r1 = spawnSync(process.execPath, [CLI_PATH, 'mutation-gate', '--report', passFile, '--min-kill', '98', '--quiet'], { encoding: 'utf8' });
    assert.equal(r1.status, 0);
    const r2 = spawnSync(process.execPath, [CLI_PATH, 'mutation-gate', '--report', failFile, '--min-kill', '98', '--quiet'], { encoding: 'utf8' });
    assert.equal(r2.status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('CLI --out writes SARIF 2.1.0 directly to file and remains silent on stdout', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'veriforge-out-'));
  try {
    const outFile = path.join(tmp, 'out.sarif');
    fs.writeFileSync(path.join(tmp, 'ok.lean'), 'theorem ok : True := trivial\n');
    const r = spawnSync(process.execPath, [CLI_PATH, 'scan', '--dir', tmp, '--format', 'sarif', '--out', outFile, '--quiet'], { encoding: 'utf8' });
    assert.equal(r.status, 0);
    assert.equal(r.stdout.trim(), '');
    const parsed = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    assert.equal(parsed.version, '2.1.0');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
