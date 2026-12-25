# Security Policy — `@syzygy-pqc/veriforge-axiom-audit`

- Zero external runtime dependencies; executes strictly on Node.js >=22 built-in modules.
- Fail-closed CI behavior: exits with non-zero status code whenever any custom axiom, `sorry`, `admit`, `unsafe`, Verus `assume(false)`, or sub-98% mutation-kill spec vacuity is detected.
- Report security findings via GitHub Security Advisories for the owning standalone entity (`Syzygy Holdings B.V.` EU / `Syzygy Defense, Inc.` US).
