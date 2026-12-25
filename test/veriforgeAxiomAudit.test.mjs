import assert from 'node:assert/strict';
import test from 'node:test';
import {
  auditLeanAxiomReport,
  buildDualKernelAttestation,
  runSelfTest,
  scoreMutationFalsification,
} from '../src/index.mjs';

test('permits standard Lean 4 kernel axioms and blocks custom axioms, sorry & Verus assume(false)', () => {
  const clean = auditLeanAxiomReport(
    `'Aegis.ntt_correct' depends on axioms: [propext, Classical.choice, Quot.sound]`,
    'ntt.lean',
  );
  assert.equal(clean.passed, true);
  assert.equal(clean.findingCount, 0);

  const dirty = auditLeanAxiomReport(
    `axiom unsafe_shortcut : True\nlemma l : False := by sorry\nfn bad() { assume(false); }\n'l' depends on axioms: [propext, sorryAx, unsafe_shortcut]`,
    'bad.lean',
  );
  assert.equal(dirty.passed, false);
  assert.ok(dirty.findingCount >= 5);
  assert.ok(dirty.findings.some((f) => f.code === 'LEAN_CUSTOM_AXIOM'));
  assert.ok(dirty.findings.some((f) => f.code === 'LEAN_SORRY'));
  assert.ok(dirty.findings.some((f) => f.code === 'VERUS_ASSUME_FALSE'));
  assert.ok(dirty.findings.some((f) => f.code === 'NON_STANDARD_KERNEL_AXIOM'));
});

test('mutation-spec falsification gate rejects vacuous specifications below 98.0% kill rate', () => {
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
});

test('dual-kernel attestation digest and selftest pass cleanly', () => {
  const att = buildDualKernelAttestation({ passed: true, killRatePct: 99.0 });
  assert.equal(att.sha512.length, 128);
  assert.equal(att.sha3_512.length, 128);
  assert.equal(att.combinedHex.length, 256);

  const self = runSelfTest();
  assert.equal(self.ok, true);
});
