# Changelog

All notable changes to this project will be documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-29

Initial release.

- `audit`: offline, read-only blast-radius audit of Claude Code permission
  allow rules.
  - 58 finding codes across policy level, direct capability, transitive
    reach and rule hygiene ([references/rule-taxonomy.md](references/rule-taxonomy.md)).
  - Transitive resolution: Makefile targets with prerequisites, `justfile`
    recipes, `package.json` scripts with npm `pre`/`post` hooks, and local
    shell scripts named by allow rules.
  - `--auto` discovery of managed, user, shared project and local settings in
    precedence order; `--rules` for plain-text allow lists; stdin with `-`.
  - Blast-radius summary over eleven capabilities, guards observed, an
    explicit "not assessed" block, and `--suggest` narrowing candidates that
    always require human review.
  - Deterministic `text` and `json` reports; exit codes 0 clean, 1 findings,
    2 refused or usage error, 3 internal error.
- Security: rule text treated as untrusted data (control, bidi and invisible
  characters escaped), bounded reading, refusal instead of a partial audit,
  never writes without `--out`, never overwrites inputs or recipe files.
- 158 tests: engine internals, adversarial inputs, CLI, documentation
  consistency and one regression test per bug found during development.
