# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

### Added
- `max_batch_operations` (`--graphql-max-batch-operations`): caps the number of operations in a
  batched JSON request. Unset (unlimited) by default.
- Tests that run the built binary (`tests/cli.rs`), and more unit and integration tests for the
  proxy, the configuration and `dvga-like-server`.

### Changed
- A request whose URL holds a valid query but whose body is not GraphQL is now blocked when
  `block_invalid_query` is on (the default), because the body is no longer ignored.

### Fixed
- The `graphql_security` fuzz target was missing two settings and did not compile.

### Security
- GraphQL limits are now applied to the query document and variables in the URL **and** in the
  body, and to every repeated `query` / `variables` parameter. Previously only the first one found
  was checked, so `POST /graphql?query={__typename}` let any body through.
- Depth and cost of nested fragments are computed in linear time. Previously a request of under
  1 KB could hold a CPU for many seconds, and a long chain of fragments could overflow the stack.
- Query and variables limits, and field-suggestion stripping, now apply to every operation of a
  batched JSON request. Previously batches skipped them unless `block_batch` was set. Limits are
  per operation; set `max_batch_operations` to cap their number.
- `application/graphql+json` bodies are read as JSON, and introspection written with JSON escapes
  (`\u005f_schema`) is detected.

## [0.1.1] - 2026-07-29

### Added
- Extracted proxy logic out of `src/main.rs` into a proper `graphql_waf` library crate
  (`src/lib.rs` + `src/proxy.rs`), with `src/main.rs` reduced to a thin CLI/runtime bootstrap.
- Integration test suite for the proxy (`tests/proxy_integration.rs`).
- `dvga-like-server`: standalone `main.rs` entrypoint so it can run outside of the workspace
  example harness.
- Additional ModSecurity rules and a dedicated GoTestWAF-tuned ruleset
  (`rules/modsec-gotestwaf-100.conf`, expanded `rules/modsec-graphql.conf`), plus a
  `rules/wirefilter-graphql.example` starter expression.
- OWASP API-focused GoTestWAF test cases (BOLA, broken auth, excessive data exposure, resource
  consumption) under `gotestwaf-testcases/owasp-api/`.
- `k6/graphql_loadtest.js` load-test script for proxy performance measurement.
- `.github/dependabot.yml` for automated dependency updates, and an expanded
  `.github/workflows/release.yml` / `security.yml` (RustSec audit, cargo-deny, CodeQL, Semgrep,
  scheduled fuzzing).
- `deny.toml` for license and advisory enforcement via `cargo-deny`.

### Changed
- GraphQL security checks (`src/graphql_security.rs`) hardened further — additional structural
  validation logic (+25 lines in the latest pass) beyond the existing depth/alias/directive/cost
  limits.
- `Makefile` reworked with more targets for running the upstream test server, the WAF, and
  Semgrep.

### Removed
- Committed WAF evaluation reports (CSV/PDF) that had been checked into the repo under
  `gotestwaf-testcases/` are no longer tracked.
- `examples/verify_modsec_rules.rs` removed (superseded by the integration test suite).

### Fixed
- CI: `RustSec (cargo audit)` job no longer fails to build `cargo-audit` from source against a
  newer-than-supported `rustc`; it now installs a prebuilt binary via `taiki-e/install-action`.
- CI: `cargo-deny` no longer fails on the `Unicode-3.0`-licensed `icu_*`/`unicode-ident` transitive
  dependencies (added to the license allow-list) or on the unsound-but-unpatchable `failure` crate
  advisory (`RUSTSEC-2019-0036`, pulled in transitively via `wirefilter-engine`; ignored with
  justification in `deny.toml`).

## [0.1.0]

Initial tagged release.
