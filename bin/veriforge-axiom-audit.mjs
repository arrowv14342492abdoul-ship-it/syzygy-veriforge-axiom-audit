#!/usr/bin/env node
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
