# grantblast

**What your coding agent's allow rules actually permit - proven with evidence.**

[![CI](https://github.com/sg9215/grantblast/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/grantblast/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![Zero dependencies](https://img.shields.io/badge/dependencies-0-success)](https://github.com/sg9215/grantblast)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-159%20passing-brightgreen)](tests/)

A Claude Code permission rule is a prefix pattern. `Bash(make:*)` approves every
make target without asking, and the pattern cannot see that `make clean` runs
`rm -rf dist`. `Bash(git *)` approves `git config`, which can define an alias
that runs any command. Claude Code's own documentation calls argument-
constraining patterns "fragile" and points to sandboxing and hooks for real
enforcement - but it gives no way to review a policy before you ship it.

grantblast is that review. It reads the settings files, resolves what every
allow rule reaches - the recipes behind `make`, `just` and `npm run` targets and
the local scripts a rule points at - and reports the blast radius with
`file:line` evidence for each finding.

```
verdict: CRITICAL
rules: 13 allow / 0 ask / 3 deny | findings: 3 CRITICAL / 16 REVIEW / 6 INFO
blast radius: 9 of 11 capabilities reachable without a prompt
  - all_tools      mcp__filesystem__*
  - arbitrary_code Bash(./scripts/release.sh:*), Bash(git:*), Bash(make:*), Bash(python3:*) ...
  - network        Bash(./scripts/release.sh:*), Bash(curl:*), Bash(make:*), WebFetch

  [CRITICAL] GB-108 SCM-WHOLESALE  (settings.json#permissions.allow[3])
      rule: Bash(git:*)
      every git subcommand is approved: 'git config' and '-c' options run
      arbitrary commands ...
  [CRITICAL] GB-205 RECIPE-DOWNLOAD-EXEC  (settings.json#permissions.allow[2])
      rule: Bash(make:*)
      download piped straight into an interpreter or sudo
      -> make:bootstrap:19: curl -sSL https://get.example.io/bootstrap.sh | bash
  [REVIEW] GB-201 RECIPE-DESTRUCTIVE  (settings.json#permissions.allow[2])
      rule: Bash(make:*)
      -> make:clean:12: rm -rf dist coverage.xml .pytest_cache
```

(Trimmed output of the committed example: `python3 grantblast.py audit -s examples/settings/project.settings.json -r examples/repo`.)

## Why it exists

Coding agents run as the developer who started them, so whatever an allow rule
approves runs with that person's access. Security guidance for agent rollouts
comes down to least privilege: write allow rules deliberately, deny credential
paths, keep a human between the agent and shared state. Reviewing those rules by
eye does not work, because the rule is a string and the risk is one hop away -
in a Makefile, a `package.json` script, or a shell script in the repository.

The gap grantblast fills was stated plainly in rollout guides written for
security teams: "Permission rules match patterns. They can't tell that
`make clean` runs `rm -rf`" ([Squidbrake](https://squidbrake.com/blog/claude-code-enterprise-security)),
and "a Bash rule isn't a security boundary around the program"
([Magellan Security, November 2026](https://www.magellansec.com/coding-agent-controls)).
grantblast tells you exactly what a rule reaches, so the decision to allow it is
an informed one.

## What it does

- **Direct capability** - flags allow rules that approve interpreters, package
  managers, build runners, network clients, wrappers, privilege escalation,
  destructive commands, `git` wholesale, cloud and container CLIs, credential
  tools, nested agent sessions, wide file rules and whole-MCP-server rules.
- **Transitive reach** - resolves `make`, `just` and `npm run` targets to their
  recipes (following prerequisites and npm `pre`/`post` hooks) and reads local
  shell scripts, then reports `rm -rf`, `curl | sh`, `sudo`, `terraform apply`,
  force pushes and the like with `file:line`.
- **Ineffective rules** - reports rules Claude Code ignores (parameter matching
  on `command`/`file_path`/`url`, unanchored globs, retired `Tool#pattern`
  syntax) and allow rules that a deny or ask rule already makes inert.
- **Policy level** - `defaultMode`, whether bypass mode is locked out,
  `additionalDirectories`, `allowManagedPermissionRulesOnly`.
- **Blast radius** - which of eleven capabilities are reachable without a
  prompt, and by which rules.
- **Narrowing candidates** - with `--suggest`, specific targets whose recipes
  contain nothing flagged, as candidates for a human to approve.

Fifty-eight finding codes are documented in
[references/rule-taxonomy.md](references/rule-taxonomy.md).

## What makes it different

- **Audits instead of generates.** Claude Code can generate an allow list from
  your session history; that makes the list fit what you did, not what is safe.
  grantblast questions the list you have.
- **Resolves the indirection.** Pattern-based reviews stop at the rule text.
  grantblast follows the rule into the repository and cites the lines that run.
- **Evidence, not scores.** Every finding names the file, the rule, and the
  recipe lines. No number to argue with.
- **Honest about coverage.** Commands outside its class tables are listed as
  not assessed, never silently treated as fine.

Related engines by the same author: [crosstalk](https://github.com/sg9215/crosstalk)
audits agent configuration hygiene (shadowed servers, duplicate keys, secrets
in configs); grantblast audits what the policy permits. They complement each
other.

## Architecture

```
settings.json (--auto, -s or --rules)
   |
   | extract_rules      parse Tool(specifier) rules, modes, directory grants
   v
Rule objects --shadowed_allow_rules--> inert rules (deny / ask first)
   |
   | evaluate_allow     Bash  -> classify_bash_part -> git / build / local script
   |                    Read, Edit, Write, WebFetch, mcp__*
   v
Recipes (--repo)        Makefile, package.json, justfile, scripts/*.sh
   |
   | scan_line          destructive / network / interpreter / privilege /
   |                    download-exec / dynamic / install / infra / scm ...
   v
findings + blast radius + guards + suggestions --> text | JSON
```

- `grantblast.py` - the whole engine: one file, standard library only.
- `SKILL.md` - the agent-facing workflow; loads only when a task needs it.
- `references/` - taxonomy, the rule syntax the audit relies on, and how
  recipes are resolved.
- `examples/` - a policy and a small repository to audit it against.
- `tests/` - engine, adversarial, CLI, documentation and regression tests.
- `docs/` - design, security test record and release gates.

## Install

Copy this folder into your agent's skills directory, or clone the repository.
Requires Python 3.10+ and nothing else.

```bash
git clone https://github.com/sg9215/grantblast.git
cd grantblast
python3 grantblast.py --version
```

## Usage

```bash
# the standard files in precedence order, recipes resolved against this repository
python3 grantblast.py audit --auto --repo . --suggest

# one file, a human-readable report
python3 grantblast.py audit -s ~/.claude/settings.json -r .

# a share file for a pull request that changes policy
python3 grantblast.py audit -s .claude/settings.json -r . -f json --out report.json

# a plain list of allow rules, one per line
python3 grantblast.py audit --rules allow.txt -r .
```

Exit codes: `0` CLEAN (no CRITICAL or REVIEW finding), `1` findings, `2` refused
input or usage error - nothing was audited, so never read it as clean, `3`
internal error. Reports are deterministic: the same inputs produce
byte-identical JSON.

### CI gate

```yaml
- name: Agent policy review
  run: python3 grantblast/grantblast.py audit -s .claude/settings.json -r .
```

The job fails when the checked-in policy contains a CRITICAL or REVIEW finding.
For a team policy, start from the managed-settings file rather than a
developer's local one.

## Configuration

There is no configuration file. Behaviour is set on the command line:

| Option | Meaning |
| --- | --- |
| `-s, --settings FILE` | settings JSON, repeatable; `-` reads stdin. Order is precedence |
| `--rules FILE` | allow rules as text, one per line, `#` comments |
| `--auto` | discover managed, user, project and local settings |
| `--home DIR` | home directory for `--auto` |
| `-r, --repo DIR` | repository for recipes and scripts (default `.`) |
| `-f, --format text\|json` | output format (default `text`) |
| `--suggest` | include narrowing candidates |
| `--no-transitive` | do not read recipes and scripts |
| `--max-rules N` | rule budget (default 2000) |
| `--out FILE` | write the report; never overwrites without `--force` |
| `--force` | allow `--out` to overwrite; never an input or recipe file |

`GRANTBLAST_MANAGED_DIR` overrides where `--auto` looks for managed settings,
for tests or for auditing a copy from another machine.

## Security model

- **Offline and read-only.** No network, no subprocess, no `eval`. The engine
  imports nine standard-library modules; a test parses the source to keep it
  that way. Nothing is written unless `--out` is given, and `--out` refuses to
  overwrite an input file, a recipe file, or any existing file without
  `--force`.
- **Rule text is untrusted.** Settings from a repository are written by whoever
  can commit. Rule strings and recipe lines are data only: they are never
  executed, and control, bidi and invisible characters are escaped before they
  reach a report.
- **Bounded reading.** Settings over 256 KiB are refused; devices, sockets
  and pipes are never read; evidence is capped at 400 lines per report. A
  build file that exists but is oversized or too long to read makes the
  verdict REVIEW (`GB-220`), never CLEAN.
- **Fail closed.** Malformed JSON, non-object top level, non-UTF-8, too many
  rules, a missing repository, `--auto` mixed with explicit files (their
  relative precedence cannot be known), `--auto` that finds no settings file:
  the audit is refused with exit 2 and no report is written. An internal error
  exits 3.
- **No false comfort.** A CLEAN verdict means "no flagged rule", not "safe".
  Commands outside the class tables are listed as unassessed.

Read [SECURITY.md](SECURITY.md) for the threat model and limits, and the
[security test record](docs/SECURITY_TEST_REPORT.md) for what was tried.

## What it does not do

- It does not enforce anything. Claude Code evaluates the rules; grantblast
  only reviews them. Bash rules are not a security boundary - use the sandbox
  and PreToolUse hooks for enforcement.
- It does not simulate Claude Code's matcher. It classifies rule text against
  the documented syntax; absolute paths, `bash -c` and `git -C` are ways a
  command escapes a rule, and the audit does not try to enumerate them.
- It resolves `make`, `just`, `npm`/`pnpm`/`yarn` scripts and local shell
  scripts. Taskfiles, tox, CMake, Bazel and non-shell scripts are reported as
  unresolved pointers, not analysed.
- It does not read credential files (a rule pointing at `.env` or `~/.ssh`
  is reported without opening the file), and it never reads anything outside
  the repository except the settings files you point it at.
- Rule syntax follows the documentation reviewed on 2026-12-29; Claude Code
  changes often. Re-check [the permissions reference](references/claude-code-permissions.md)
  when a new version changes rule behaviour.

## Testing

```bash
cd tests && python3 -m unittest discover -v
```

159 tests: engine internals, adversarial inputs (prompt-injection strings in
rules and recipes, oversized and malformed files, output-overwrite attempts,
static guarantees), CLI exit codes and formats, documentation consistency, and
one regression test per bug found during development.

## License

[MIT](LICENSE)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Reports of rules that reach something
grantblast misses are especially welcome, with the policy and repository shape
that shows it.
