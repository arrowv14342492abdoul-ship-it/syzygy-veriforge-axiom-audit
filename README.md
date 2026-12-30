# `@syzygy-pqc/veriforge-axiom-audit`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fveriforge-axiom-audit?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/veriforge-axiom-audit)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veriforge-axiom-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-veriforge-pro-monthly)
<!-- SYZYGY_W87_BADGES_END -->

Zero-dependency Apache-2.0 (`€0 Forever`) formal-verification CI auditor closing the autoformalization spec-fidelity gap for Lean 4 (`#print axioms`), Verus (`admit()` / `assume(false)`), and mutation-driven specification falsification (`>=98%` kill rate).

## Quickstart
```bash
node bin/veriforge-axiom-audit.mjs selftest
node bin/veriforge-axiom-audit.mjs scan --dir ./proofs
node --test test/veriforgeAxiomAudit.test.mjs
```

Licensed under **Apache-2.0** by **Syzygy Holdings B.V.** (Netherlands) & **Syzygy Defense, Inc.** (United States, standalone entities).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/veriforge-axiom-audit` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €2,450/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veriforge-axiom-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-veriforge-pro-monthly) |
| **Enterprise Suite (`SYZ-VERIFORGE Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veriforge-axiom-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-veriforge-pro-monthly) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/veriforge-axiom-check`) | **Micro-metered** | [`veriforge-axiom-check`](https://syzygy-pqc.eu/api/x402/invoke/veriforge-axiom-check) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
