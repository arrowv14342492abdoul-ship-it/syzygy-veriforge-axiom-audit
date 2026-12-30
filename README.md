# `@syzygy-pqc/veriforge-axiom-audit`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fveriforge-axiom-audit?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/veriforge-axiom-audit)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veriforge-axiom-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-veriforge-pro-monthly)
<!-- SYZYGY_W87_BADGES_END -->

**Zero-dependency** (`dependencies: {}`, Apache-2.0 `€0 Forever`) static formal-verification soundness auditor and spec-falsification gate for **Lean 4** (`.lean` & `#print axioms`), **Verus / Rust** (`.rs`), **Coq** (`.v`), and **TLA+** (`.tla`).

## Capabilities & Honest Scope (v1.1.0)

- **True Zero External Runtime Dependencies**: Runs strictly on Node.js `>=22` built-in modules (`node:crypto`, `node:fs`, `node:path`).
- **Lexer-Aware Comment & String Stripping (`src/lexers.mjs`)**: Tracks arbitrarily nested Lean 4 `/- ... -/` block/doc comments, `--` line comments, Rust/Verus nested `/* ... */` & raw strings `r#"..."#`, Coq `(* ... *)`, and TLA+ `\*` / `(* ... *)` with 1:1 line preservation — zero false positives on comments or string literals.
- **Multi-Language Soundness Rules**:
  - **Lean 4**: Permits strictly standard kernel axioms (`propext`, `Classical.choice`, `Quot.sound`); flags `sorry`, `sorryAx`, `admit`, `axiom` (including `private`/`protected`/`local`/`scoped`/`noncomputable` and inline `; axiom`), `unsafe` declarations (`def`/`theorem`/`lemma`/`structure`/`inductive`/`instance`/`opaque`), `@[implemented_by]`, `@[extern]`, `partial def`, `native_decide`, and non-standard `#print axioms` entries.
  - **Verus / Rust**: Flags `assume(false)`, arbitrary `assume(<expr>)`, `admit()`, `#[verifier::external_body]` / `external_fn_specification`, and `unsafe` blocks/functions.
  - **Coq (`.v`) & TLA+ (`.tla`)**: Flags Coq `Admitted.`, `admit.`, `Axiom`/`Parameter`/`Conjecture`, kernel guard bypass flags, and TLA+ `AXIOM`/`ASSUME` premises.
- **Mutation-Spec Falsification Scorer**: Evaluates pre-computed mutation-testing JSON reports against a strictly validated finite kill-rate threshold (`[0, 100]`, default `98.0%`).
- **SARIF 2.1.0, CycloneDX 1.6 CBOM & Unkeyed Dual-Family Digests**: Emits OASIS SARIF 2.1.0, OWASP CycloneDX 1.6 CBOM, and an **unkeyed `SHA-512 || SHA3-512` integrity digest** (`kind: "UNKEYED_DUAL_FAMILY_DIGEST"`). *(Note: This offline zero-dependency CLI performs static auditing and hash-digest generation only; it does not invoke external Lean/Verus/SMT solver binaries or asymmetric ML-DSA-87 signing keys locally.)*

## Quickstart

```bash
yarn add @syzygy-pqc/veriforge-axiom-audit
node bin/veriforge-axiom-audit.mjs selftest
node bin/veriforge-axiom-audit.mjs scan --dir ./proofs --format sarif --out audit.sarif
node bin/veriforge-axiom-audit.mjs scan --dir ./proofs --format cbom --out audit.cbom.json
node bin/veriforge-axiom-audit.mjs mutation-gate --report ./mutants.json --min-kill 98
node --test test/veriforgeAxiomAudit.test.mjs
```

Exit codes: `0` = clean pass, `2` = soundness/mutation findings detected, `1` = invalid CLI arguments or I/O error.

## GitHub Actions Usage (`action.yml`)

```yaml
- uses: arrowv14342492abdoul-ship-it/syzygy-veriforge-axiom-audit@v1.1.0
  with:
    dir: ./proofs
    sarif-file: veriforge.sarif
    cbom-file: veriforge.cbom.json
```

Licensed under **Apache-2.0** by **Syzygy Holdings B.V.** (Netherlands) & **Syzygy Defense, Inc.** (United States, standalone entities).

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster solver orchestration, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Action (`action.yml`), SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/veriforge-axiom-audit` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €2,450/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veriforge-axiom-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-veriforge-pro-monthly) |
| **Enterprise Suite (`SYZ-VERIFORGE Enterprise`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veriforge-axiom-audit&cliff=cnsa2-cra-nis2-jan1&sku=syz-veriforge-pro-monthly) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/veriforge-axiom-check`) | **Micro-metered** | [`veriforge-axiom-check`](https://syzygy-pqc.eu/api/x402/invoke/veriforge-axiom-check) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
