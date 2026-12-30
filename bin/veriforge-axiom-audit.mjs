#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cbom')) || (__syzArgv.includes('--format') && ['json', 'sarif', 'cbom'].includes((__syzArgv[__syzArgv.indexOf('--format') + 1] || '').toLowerCase()));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'veriforge-axiom-audit', starterSkuId: 'syz-veriforge-pro-monthly', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI for @syzygy-pqc/veriforge-axiom-audit v1.1.0
 * Commands:
 *   veriforge-axiom-audit scan --dir <path> [--format json|sarif|cbom] [--out <file>]
 *   veriforge-axiom-audit mutation-gate --report <json> [--min-kill 98]
 *   veriforge-axiom-audit selftest
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  buildCycloneDx16Cbom,
  buildDualKernelAttestation,
  buildSarif210Report,
  runSelfTest,
  scanDirectoryForAxioms,
  scoreMutationFalsification,
} from '../src/index.mjs';

function parseArg(args, flag, fallback) {
  const eq = args.find((a) => a.startsWith(`${flag}=`));
  if (eq) return eq.slice(flag.length + 1);
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return fallback;
}

function writeOutput(serialized, outPath) {
  if (outPath) {
    const abs = path.resolve(outPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, `${serialized}\n`, 'utf8');
  } else {
    console.log(serialized);
  }
}

const args = process.argv.slice(2);
const cmd = args[0] ?? 'selftest';

if (cmd === '--help' || cmd === '-h') {
  console.log(`@syzygy-pqc/veriforge-axiom-audit v1.1.0 — Lean 4 / Verus / Coq / TLA+ Soundness Auditor

Commands:
  scan --dir <path> [--format json|sarif|cbom] [--out <file>]  Scan proof tree (exit 0 clean, exit 2 findings)
  mutation-gate --report <json> [--min-kill 98]                Score mutation kill rate (exit 0 pass, exit 2 vacuous)
  selftest                                                     Run built-in multi-language soundness selftest`);
  process.exit(0);
}

if (cmd === 'scan') {
  const dir = parseArg(args, '--dir', '.');
  const format = String(parseArg(args, '--format', args.includes('--sarif') ? 'sarif' : 'json')).toLowerCase();
  const outPath = parseArg(args, '--out', '');
  if (!['json', 'sarif', 'cbom'].includes(format)) {
    console.error(`Invalid --format "${format}". Expected json | sarif | cbom.`);
    process.exit(1);
  }
  const report = scanDirectoryForAxioms(dir);
  const attestation = buildDualKernelAttestation({
    filesScanned: report.filesScanned,
    totalFindings: report.totalFindings,
    passed: report.passed,
  });
  let payload;
  if (format === 'sarif') {
    payload = buildSarif210Report(report);
  } else if (format === 'cbom') {
    payload = buildCycloneDx16Cbom(report, attestation);
  } else {
    payload = { report, attestation };
  }
  writeOutput(JSON.stringify(payload, null, 2), outPath);
  process.exit(report.passed ? 0 : 2);
} else if (cmd === 'mutation-gate') {
  const reportPath = parseArg(args, '--report', '');
  const rawMinKill = parseArg(args, '--min-kill', '98');
  const minKill = Number(rawMinKill);
  if (!reportPath) {
    console.error('Usage: veriforge-axiom-audit mutation-gate --report <json> [--min-kill 98]');
    process.exit(1);
  }
  if (!Number.isFinite(minKill) || minKill < 0 || minKill > 100) {
    console.error(`Invalid --min-kill value "${rawMinKill}". Expected finite number in [0, 100].`);
    process.exit(1);
  }
  const parsed = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  const mutants = Array.isArray(parsed) ? parsed : parsed.mutants ?? [];
  const res = scoreMutationFalsification(mutants, minKill);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.passed ? 0 : 2);
} else if (cmd === 'selftest') {
  const res = runSelfTest();
  console.log(
    JSON.stringify(
      {
        ok: res.ok,
        version: res.version,
        cleanPassed: res.cleanPassed,
        dirtyFindings: res.dirtyFindings,
        verusFindings: res.verusFindings,
        coqFindings: res.coqFindings,
        mutPassRatePct: res.mutPassRatePct,
        mutFailVacuousFlagged: res.mutFailVacuousFlagged,
        digestKind: res.attestation.kind,
        digestPrefix: res.attestation.combinedHex.slice(0, 32),
      },
      null,
      2,
    ),
  );
} else {
  console.error(`Unknown command: ${cmd}. Use scan | mutation-gate | selftest.`);
  process.exit(1);
}
