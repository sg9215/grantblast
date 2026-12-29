# How grantblast resolves what a rule reaches

A prefix rule names a program. Programs such as `make`, `just`, `npm run` and
local scripts run whatever a file in the repository says at call time. grantblast
reads those files inside the repository given with `--repo` and reports the
commands each approved target would run, with `file:line` evidence.

Nothing is executed. Only files directly under `--repo` are read, and only
those named here.

## What is resolved

| Rule shape | Resolved through | Evidence label |
| --- | --- | --- |
| `Bash(make:*)`, `Bash(make)` | every target of `Makefile`, `makefile` or `GNUmakefile` | `make:<target>` |
| `Bash(make build)` | that target and its prerequisite targets, transitively | `make:build` |
| `Bash(just:*)`, `Bash(just deploy)` | every recipe, or one recipe, of `justfile`, `Justfile` or `.justfile` | `just:<recipe>` |
| `Bash(npm run *)`, `Bash(pnpm run build)`, `Bash(yarn test)` | `package.json` `scripts`, including `pre<script>`/`post<script>` hooks | `npm:<script>` |
| `Bash(bun run *)` | `package.json` `scripts`, without `pre`/`post` hooks | `npm:<script>` |
| `Bash(./scripts/release.sh:*)` | the script itself, when it is inside the repository | `repo:./scripts/release.sh` |

Build runners whose recipes live in files grantblast does not parse - `task`
(Taskfile), `cmake`, `tox`, `nox`, `bazel` and the rest - are reported as
`GB-103` with a `GB-209` pointer naming the file that was not analysed.

## Makefile

- Targets are lines without a leading tab that contain `:`; recipes are the tab
  indented lines that follow. Backslash continuations are joined.
- Variable assignments, conditionals, `define`/`endef`, comments, special
  targets such as `.PHONY`, pattern rules and names containing a variable are
  skipped. Recipes under `ifeq`/`ifdef` are reported whichever branch they sit
  in: an audit should show every path.
- A target's prerequisites that are themselves targets are followed, so
  `make deploy` shows what `deploy: build` pulls in. Cycles terminate; at most
  200 targets are visited per rule.
- `include` lines are reported as `GB-209`: the included file is not read.
- `make -C`, `-f` and `--directory` are reported as `GB-209`: the recipes are
  not where the rule points.
- `$(VAR)` references in a recipe are variables and are left alone. `$(shell
  ...)`, backticks, or a variable in program position (`$(CC) -c ...`) are
  reported as INFO `GB-206`: the command cannot be known statically.

## package.json

Only the `scripts` object is read. `npm run <name>` triggers `pre<name>` and
`post<name>` when they exist, so both are scanned. `npm install`, `npm ci` and
the other install verbs, and the bare `npm`, are reported as `GB-217`: they run
lifecycle scripts of the project and of every dependency, and dependencies are
not analysed here.

## Local scripts

When an approved program is a path inside the repository (`./scripts/x.sh`,
`bin/tool`), the file is read if it is inside `--repo`, at most 1 MiB, and
contains text. A file whose name is credential-bearing (`.env*`, `*.pem`,
`~/.ssh/**`, ...) is never opened, whatever the rule says. Lines are scanned as shell commands only when the file has a
shell shebang (`#!/bin/sh`, `#!/usr/bin/env bash`) or a `.sh`, `.bash`, `.zsh`
or `.ksh` suffix. Otherwise `GB-208` says why: a binary, a Python or JavaScript
file (its lines are not shell commands), or no shebang at all. Absolute paths
are never read.

## Limits

| Limit | Value | Behaviour when exceeded |
| --- | --- | --- |
| settings file | 256 KiB | the audit is refused (exit 2) |
| rules per audit | 2000 (`--max-rules`) | refused (exit 2) |
| recipe file | 1 MiB | REVIEW `GB-220`: present but not analyzed, so the verdict is never CLEAN |
| Makefile / justfile length | 20 000 lines | REVIEW `GB-220` |
| package.json not JSON, or a device/socket where a file was expected | - | REVIEW `GB-220` / refused (exit 2) |
| evidence lines per report | 400 | remaining hits are counted and `GB-219` is reported |

## What "clean" means

`GB-218 RESOLVED-CLEAN` says that the recipe or script was read line by line and
no command matched a flagging class. It is not a safety proof:

- commands outside the class tables are listed under `unassessed.recipe_programs`
  and not flagged;
- interpreters are INFO (`GB-203`), because running the project's own tests is
  normal, yet anyone who can edit the repository can run code through them;
- a recipe can change after the audit. Re-run grantblast when build files
  change, and in CI.

## Suggested narrowing

With `--suggest`, a wholesale build rule (`Bash(make:*)`) gets the targets
whose recipes contain no REVIEW-or-higher hit as candidates, for example
`Bash(make build)`. Only plainly named targets (letters, digits and `. _ + -`)
become candidates, and every candidate string is escaped. No candidates are
offered when a build file could not be analyzed. Every suggestion carries
`requires_human_review: true`; the engine never edits a settings file.
