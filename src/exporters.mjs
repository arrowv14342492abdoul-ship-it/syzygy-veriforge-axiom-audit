/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Official OASIS SARIF 2.1.0 & OWASP CycloneDX 1.6 CBOM Exporters for `@syzygy-pqc/veriforge-axiom-audit`.
 * Zero external runtime dependencies.
 */

import crypto from 'node:crypto';

export const PACKAGE_VERSION = '1.1.0';

function flattenFindings(reportOrFileResult) {
  if (!reportOrFileResult) return [];
  if (Array.isArray(reportOrFileResult.findings)) {
    return reportOrFileResult.findings;
  }
  if (Array.isArray(reportOrFileResult.results)) {
    return reportOrFileResult.results.flatMap((r) => (Array.isArray(r.findings) ? r.findings : []));
  }
  return [];
}

function severityToSarifLevel(severity) {
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'error';
  if (severity === 'MEDIUM') return 'warning';
  return 'note';
}

/**
 * Emits an OASIS SARIF 2.1.0 JSON log compatible with GitHub Code Scanning (`upload-sarif@v3`).
 */
export function buildSarif210Report(reportOrFileResult) {
  const findings = flattenFindings(reportOrFileResult);
  const rulesMap = new Map();

  for (const f of findings) {
    if (!rulesMap.has(f.code)) {
      rulesMap.set(f.code, f);
    }
  }

  const rules = Array.from(rulesMap.entries()).map(([ruleId, sample]) => ({
    id: ruleId,
    name: ruleId
      .toLowerCase()
      .split('_')
      .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
      .join(''),
    shortDescription: { text: sample.message },
    defaultConfiguration: { level: severityToSarifLevel(sample.severity || 'CRITICAL') },
    properties: {
      tags: ['formal-verification', 'soundness', 'veriforge', 'do-178c'],
      precision: 'high',
      'security-severity': sample.severity === 'MEDIUM' ? '5.5' : '9.0',
    },
  }));

  const results = findings.map((f) => ({
    ruleId: f.code,
    level: severityToSarifLevel(f.severity || 'CRITICAL'),
    message: { text: `${f.message} (${f.snippet})` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: String(f.file || '<inline>').replace(/\\/g, '/') },
          region: {
            startLine: Math.max(1, Number(f.line) || 1),
            startColumn: Math.max(1, Number(f.column) || 1),
            snippet: { text: String(f.snippet || '') },
          },
        },
      },
    ],
    properties: {
      language: f.language || 'unknown',
      severity: f.severity || 'CRITICAL',
    },
  }));

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/veriforge-axiom-audit',
            version: PACKAGE_VERSION,
            informationUri: 'https://syzygy-pqc.eu/?dealroom=commercial&pkg=veriforge-axiom-audit',
            rules,
          },
        },
        results,
      },
    ],
  };
}

/**
 * Emits an OWASP CycloneDX 1.6 CBOM accurately listing ONLY the unkeyed SHA-512 and SHA3-512
 * digest primitives actually executed by this offline verifier (never fabricating ML-DSA-87 or SMT claims).
 */
export function buildCycloneDx16Cbom(scanReport, attestation = null) {
  const targetName = String(scanReport?.rootDir || scanReport?.file || 'proof-tree');
  const targetRef = 'proof-tree/root';
  const sha512Ref = 'crypto/algorithm/sha-512';
  const sha3Ref = 'crypto/algorithm/sha3-512';
  const filesScanned = Number(scanReport?.filesScanned ?? 1);
  const totalFindings = Number(scanReport?.totalFindings ?? scanReport?.findingCount ?? 0);
  const passed = Boolean(scanReport?.passed);

  const metadataProperties = [
    { name: 'syzygy:audit:files-scanned', value: String(filesScanned) },
    { name: 'syzygy:audit:total-findings', value: String(totalFindings) },
    { name: 'syzygy:audit:passed', value: String(passed) },
    { name: 'syzygy:attestation:kind', value: 'UNKEYED_DUAL_FAMILY_DIGEST' },
  ];

  if (attestation?.sha512) {
    metadataProperties.push({ name: 'syzygy:digest:sha512', value: attestation.sha512 });
  }
  if (attestation?.sha3_512) {
    metadataProperties.push({ name: 'syzygy:digest:sha3-512', value: attestation.sha3_512 });
  }

  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: '@syzygy-pqc/veriforge-axiom-audit',
            version: PACKAGE_VERSION,
            author: 'Syzygy Holdings B.V.',
            description:
              'Zero-dependency Lean 4, Verus, Coq & TLA+ soundness scanner with unkeyed SHA-512||SHA3-512 audit digests.',
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': targetRef,
        name: targetName,
      },
      properties: metadataProperties,
    },
    components: [
      {
        type: 'cryptographic-asset',
        'bom-ref': sha512Ref,
        name: 'SHA-512',
        description: 'NIST FIPS 180-4 SHA-512 hash used in unkeyed dual-family audit digest',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.2.3',
          algorithmProperties: {
            primitive: 'hash',
            parameterSetIdentifier: '512',
            cryptoFunctions: ['digest'],
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
        },
      },
      {
        type: 'cryptographic-asset',
        'bom-ref': sha3Ref,
        name: 'SHA3-512',
        description: 'NIST FIPS 202 SHA3-512 sponge hash paired with SHA-512 in dual-family audit digest',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.2.10',
          algorithmProperties: {
            primitive: 'hash',
            parameterSetIdentifier: '512',
            cryptoFunctions: ['digest'],
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
        },
      },
    ],
    dependencies: [
      {
        ref: targetRef,
        dependsOn: [sha512Ref, sha3Ref],
      },
    ],
  };
}
