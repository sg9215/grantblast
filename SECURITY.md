# Security policy

## Scope

grantblast is an offline, read-only audit tool. Its own security matters because
it reads files an attacker may control: a repository's
`.claude/settings.json`, its Makefile, `package.json`, `justfile` and shell
scripts. Everything below is enforced by code and checked by tests in
[tests/test_security.py](tests/test_security.py).

## Threat model

| Threat | Control | Test |
| --- | --- | --- |
| Instruction smuggling in a rule or recipe (fake system-prompt overrides, hostile directives) | treated as string data; nothing in a settings or recipe file is ever followed | `UntrustedContentTests` |
| Command substitution or a dangerous command in a recipe | recipes are read and classified, never executed; `$(...)`, backticks and `$(shell ...)` are reported as dynamic | `test_recipe_with_command_substitution_is_never_run`, `test_make_shell_function_in_recipe` |
| Terminal control, bidi or invisible Unicode in a rule | every rule, program name and recipe line is escaped before it reaches a report | `test_bidi_override_is_escaped_and_reported`, `test_unassisted_names_are_sanitized_in_the_report` |
| Oversized or malformed input | settings over 256 KiB refused; devices, sockets and pipes are never read; non-UTF-8, non-JSON and non-object input refused | `InputLimitTests` |
| A build file that cannot be read reported as clean | an oversized, too long or unparseable build file makes the verdict REVIEW (`GB-220`), never CLEAN | `test_oversized_recipe_file_is_reported_not_clean`, `test_oversized_makefile_is_reported_not_clean` |
| A report that carries a raw control character from a hostile target name, path or note | every string in a report is escaped, not only rule text | `ReviewRegressions.test_suggestions_escape_hostile_names` |
| The engine gaining a capability through `from os import ...` or an import alias | import forms are allowlisted by a test that parses the source; writes may happen only inside `emit` | `test_import_forms_are_allowlisted`, `test_files_are_written_only_by_emit` |
| Resource exhaustion | rule budget, line caps, 200-target closure limit, 400-line evidence cap | `test_rule_budget_is_a_refusal`, `test_evidence_budget_caps_listing`, `test_dependency_cycle_terminates` |
| Path traversal through a script rule (`../x.sh`) or `--out` | the repository root is resolved and files outside it are never read; `--out` refuses inputs and recipe files | `test_script_path_traversal_is_not_read`, `OutputSafetyTests` |
| A refused or failed audit reported as clean | refusals exit 2 and write no report; internal errors exit 3 | `test_refused_audit_writes_no_report_file` |
| The engine gaining a network or process capability | imports are limited to nine standard-library modules and checked by a test that parses the source | `StaticGuaranteeTests` |

## Honest limits

- **grantblast reviews; Claude Code enforces.** Bash rules are pattern-only and
  the documentation says they are not a security boundary. A CLEAN report is
  not a guarantee that an agent cannot escape its rules; absolute paths,
  `bash -c` and `git -C` are known ways a command can miss a rule, and the
  audit does not enumerate them.
- **Coverage is finite.** 298 programs have a class; everything else is listed
  under `unassessed` and not flagged. A recipe that uses a tool outside the
  tables reads as clean.
- **Static analysis only.** Recipes are read as text. Variable expansion,
  generated makefiles, included files, Taskfiles, tox and non-shell scripts are
  reported as unresolved, not analysed.
- **Documentation, not a live system.** Rule semantics follow the Claude Code
  documentation reviewed on 2026-12-29; they were not verified against a
  running Claude Code instance.
- **Settings files are read as given.** A file could change between the audit
  and the agent's use of it.

## Reporting a vulnerability

Open a private security advisory on the repository, or email the maintainer
through the contact on the author's GitHub profile. Please include the policy
and repository shape that reproduces the problem and do not include real
credentials.

## Supported versions

Only the latest release on `main` receives fixes.
