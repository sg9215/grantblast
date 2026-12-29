# Design (Phase 2)

Defined before implementation, on 2026-12-29.

| Item | Decision |
| --- | --- |
| Name | `grantblast` - the blast radius of what you granted |
| Triggering conditions | a user asks to review, tighten, audit or explain an agent allow list or `settings.json` permissions; a rollout review; a rule was added or broadened |
| Target users | platform and security engineers approving coding-agent rollout; developers tightening their own policy; CI gating a policy change |
| Core problem | permission rules are prefix patterns; the risk is one hop away in a build file or script, and nobody reviews that hop |
| Main capabilities | direct capability classes; transitive reach through make, just, npm scripts and local shell scripts; ineffective and inert rules; policy level (modes, locks, directories); blast radius; narrowing candidates |
| Unique selling point | resolves the indirection and cites the line: `make:clean:12: rm -rf dist` |
| Inputs | settings JSON (explicit files, or `--auto` discovery), or a plain allow-rule list; a repository root for recipes |
| Outputs | deterministic `text` or `json` report: verdict, inputs with SHA-256, blast radius, guards, findings with evidence, unassessed, notes; exit code 0/1/2/3 |
| User workflow | locate policy, run, read CRITICAL then REVIEW, summarise the blast radius, offer candidates, recommend guards; a human applies changes |
| Required tools | Python 3.10+; nothing else |
| Structure | single-file engine `grantblast.py`; `SKILL.md`; `references/`; `examples/`; `tests/`; `docs/` |
| Dependencies | none (nine standard-library modules) |
| Security boundaries | never executes what it reads; reads recipes only inside `--repo`; writes only with `--out` and never over an input or recipe file; escapes control and invisible characters; bounded reading; refuses rather than reports partially |
| Failure scenarios | malformed or oversized settings; empty permissions; missing Makefile; recipe cycles; recipes that change after the audit; unknown rule syntax; parameter rules Claude Code ignores; a managed policy that disables user rules |
| Testing strategy | engine internals with synthetic Makefile/package.json/justfile fixtures; adversarial inputs that must stay data; CLI exit codes; documentation consistency; one regression test per bug found |

## Choices that shaped the code

- **Classify rule text; do not simulate the matcher.** A faithful simulation
  would need to track Claude Code's implementation in detail and would be
  wrong silently when it drifts. The audit states what a rule's *prefix*
  reaches and says in the documentation which escapes it does not enumerate.
- **Inert rules are skipped, not reported as capabilities.** Deny, then ask,
  then allow: an allow rule that is also denied or asked-for never auto-approves,
  so it is reported by the hygiene pass as INFO and excluded from the blast
  radius.
- **Interpreters in recipes are INFO.** Running the project's tests is normal;
  marking it REVIEW would make every build target noisy. The information is
  kept because anyone who can edit the repository can run code through it.
- **Suggestions are candidates.** The engine never edits a settings file;
  `--suggest` lists targets whose recipes contain no REVIEW-or-higher hit and
  flags the ones that run an interpreter.
- **Makefile variables vs command substitution.** `$(CC)` in a Makefile recipe
  is a variable; `$(shell ...)`, backticks and a variable in program position
  are reported as dynamic because the command cannot be known statically.
- **A test-only override for the managed directory** (`GRANTBLAST_MANAGED_DIR`)
  because `/etc/claude-code` cannot be written in CI; it is documented as a way
  to audit a copy of another machine's policy.

## Sizes at release

58 finding codes, 298 programs with a class, 158 tests.
