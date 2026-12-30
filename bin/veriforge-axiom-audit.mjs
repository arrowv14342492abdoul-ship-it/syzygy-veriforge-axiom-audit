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
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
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
 * CLI for @syzygy-pqc/veriforge-axiom-audit
 * Commands:
 *   veriforge-axiom-audit scan --dir <path>
 *   veriforge-axiom-audit mutation-gate --report <json> [--min-kill 98]
 *   veriforge-axiom-audit selftest
 */

import fs from 'node:fs';
import {
  buildDualKernelAttestation,
  runSelfTest,
  scanDirectoryForAxioms,
  scoreMutationFalsification,
} from '../src/index.mjs';

function parseArg(args, flag, fallback) {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) return args[idx + 1];
  return fallback;
}

const args = process.argv.slice(2);
const cmd = args[0] ?? 'selftest';

if (cmd === 'scan') {
  const dir = parseArg(args, '--dir', '.');
  const report = scanDirectoryForAxioms(dir);
  const attestation = buildDualKernelAttestation({
    filesScanned: report.filesScanned,
    totalFindings: report.totalFindings,
    passed: report.passed,
  });
  console.log(JSON.stringify({ report, attestation }, null, 2));
  process.exit(report.passed ? 0 : 1);
} else if (cmd === 'mutation-gate') {
  const reportPath = parseArg(args, '--report', '');
  const minKill = Number(parseArg(args, '--min-kill', '98'));
  if (!reportPath) {
    console.error('Usage: veriforge-axiom-audit mutation-gate --report <json> [--min-kill 98]');
    process.exit(2);
  }
  const parsed = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
  const mutants = Array.isArray(parsed) ? parsed : parsed.mutants ?? [];
  const res = scoreMutationFalsification(mutants, minKill);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.passed ? 0 : 1);
} else if (cmd === 'selftest') {
  const res = runSelfTest();
  console.log(
    JSON.stringify(
      {
        ok: res.ok,
        cleanPassed: res.cleanPassed,
        dirtyFindings: res.dirtyFindings,
        mutPassRatePct: res.mutPassRatePct,
        mutFailVacuousFlagged: res.mutFailVacuousFlagged,
        digestPrefix: res.attestation.combinedHex.slice(0, 32),
      },
      null,
      2,
    ),
  );
} else {
  console.error(`Unknown command: ${cmd}. Use scan | mutation-gate | selftest.`);
  process.exit(2);
}
