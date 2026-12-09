# Changelog

All notable changes to `@deepwissen/preflight-core` are documented here.

## 0.2.0

### ⚠️ Output-contract change

`SecretFinding` now carries an optional **`confidence`** level (`"high" | "medium" | "low"`),
surfaced in SARIF as `properties.confidence`. Heuristic matches (keyword, entropy) are stamped
`low`; provider-format tokens and private keys are `high`. Consumers that gate on findings should
decide whether to block on low-confidence findings — the `@deepwissen/preflight` CLI blocks only on
non-low by default (see its `--strict` flag). This is why the minor version bumps to **0.2.0**;
`^0.1.x` consumers keep the old format until they opt in.

### False-positive reduction (Phase 0)

A real-world run over 1,825 skills from 7 repos blocked 151 (8.3%) on 0.1.38 — all false positives
or deliberate examples. These fixes reduce that to 37 (2.03%) with **zero loss of real detection**
(every attack/secret control stays green):

- **Confidence gating.** keyword/entropy secret matches → `low` (shown, non-blocking); provider
  tokens + private keys → `high`.
- **Keyword tokenization.** Whole-word secret-name matching (`keyNameKind`) replaces the
  wide-match-then-subtract approach — `shift+enter`, `standard_inchi_key`, `monkey`, `PASS:"PASS"`
  no longer match; bare `key` now requires a token-shaped value.
- **Self-referential field values.** A value that spells out its own field name
  (`ForgotPassword="forgot-password"`, `password:"hashed_password"`) is a label, not a credential.
- **Shape-aware entropy.** An alphabet constant (all-distinct, single-case, known/sorted order —
  e.g. the amino-acid validation string `ACDEFGHIKLMNPQRSTVWYBXZUO`) is exempt; mixed-case /
  digit-bearing / unsorted keys still fire.
- **Quoted-injection downgrade.** A prompt-injection phrase wrapped in quotes/backticks (a
  documented attack signature, a threat-model table cell) is reported as `info`, not a
  `suspicious-instruction` warning; bare imperative and obfuscated phrases still block.
- **Documented-example allowlist (exact-value).** The famous public samples — `AKIAIOSFODNN7EXAMPLE`
  and the AWS `wJalr…EXAMPLEKEY` secret, the jwt.io demo token, Google's sample sheet id,
  repeated-char filler (`ghp_aaaa…`), and connection strings with placeholder creds
  (`postgres://user:pass@`) — are allow-listed. Matching is **exact-value**: a real key that merely
  resembles an example (e.g. ends in `EXAMPLE`) still fires. `localhost` connection strings still
  fire (CredData control).

## 0.1.x

Prior releases — provider-credential, prompt-injection, integrity, MCP, scope, and waste analyzers.
