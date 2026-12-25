# `@syzygy-pqc/veriforge-axiom-audit`

Zero-dependency Apache-2.0 (`€0 Forever`) formal-verification CI auditor closing the autoformalization spec-fidelity gap for Lean 4 (`#print axioms`), Verus (`admit()` / `assume(false)`), and mutation-driven specification falsification (`>=98%` kill rate).

## Quickstart
```bash
node bin/veriforge-axiom-audit.mjs selftest
node bin/veriforge-axiom-audit.mjs scan --dir ./proofs
node --test test/veriforgeAxiomAudit.test.mjs
```

Licensed under **Apache-2.0** by **Syzygy Holdings B.V.** (Netherlands) & **Syzygy Defense, Inc.** (United States, standalone entities).
