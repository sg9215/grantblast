# Claude Code permission rules, as grantblast reads them

Reviewed against the official documentation on 2026-12-29:

- Permissions: <https://code.claude.com/docs/en/permissions>
- Settings and precedence: <https://code.claude.com/docs/en/settings>
- Managed settings: <https://code.claude.com/docs/en/managed-settings>

grantblast does **not** simulate Claude Code's matcher. It classifies the text
of a rule. The facts below are the ones the classification relies on; where the
documentation was not explicit, the text says so.

## Rule forms

| Form | Meaning | What grantblast does with it |
| --- | --- | --- |
| `Tool` | every use of the tool | CRITICAL `GB-001` for Bash; `GB-117` for Read; `GB-116` for Edit/Write; `GB-118` for WebFetch |
| `Tool(specifier)` | a pattern for that tool | parsed, then classified |
| `Bash(npm run build)` | exact command only | classified from its tokens |
| `Bash(git log *)` | `git log` plus any arguments | prefix is classified; unassessed git subcommands are listed |
| `Bash(ls:*)` | equivalent to `Bash(ls *)` | same as the form above |
| `Bash(*)` | equivalent to bare `Bash` | CRITICAL `GB-001` |
| `Bash(ls *)` | `ls` or `ls ...`; the space is part of the rule | prefix rule |
| `Bash(ls*)` | also matches `lsof` | INFO `GB-308`, then classified |
| `Bash(git * main)` | wildcard before the subcommand; draws a startup warning | REVIEW `GB-307`; the head `git` is classified |
| `Bash(git:* push)` | the colon is literal outside the final position | REVIEW `GB-309` |
| `Bash#pattern` | retired form | REVIEW `GB-306` |
| `Bash(command:rm *)` | ignored by Claude Code with a startup warning: `command`, `file_path`, `path`, `notebook_path` and `url` cannot be matched | REVIEW `GB-120` |
| `"*"`, `"mcp__*"`, `"B*"` as an allow rule | skipped: allow globs need a literal server | REVIEW `GB-120` (in deny/ask such globs are allowed and merely listed as not assessed) |
| `WebFetch(domain:example.com)` | one domain | no finding |
| `WebFetch`, `WebFetch(domain:*)` | any domain | REVIEW `GB-118` |
| `Read` | pre-approves reads outside the working directories | REVIEW `GB-117` |
| `Read(~/.zshrc)`, `Read(./docs/**)` | named paths | `GB-113` only when the path is credential-bearing |
| `Edit(*)`, `Write(*)` | scoped to the working directories | no finding; this is the documented normal pattern |
| `Edit`, `Edit(~/**)`, `Edit(/etc/passwd)` | outside the working directories | REVIEW `GB-116` |
| `mcp__server__*`, `mcp__server` | every tool of one server | REVIEW `GB-119` |
| `mcp__github__get_*`, `mcp__github__create_pull_request` | a tool pattern or one tool | not assessed; listed in `unassessed.rules` |

Compound rules such as `Bash(git status && git log *)` are split on unquoted
`&&`, `||`, `;`, `|`, `&` and newlines, and every part is classified, because
Claude Code requires every subcommand of a compound command to be allowed.

## Wrappers

Claude Code strips `timeout`, `time`, `nice`, `nohup`, `stdbuf`, `command`,
`builtin` and `noglob` before matching rules, and strips environment
assignments. It does not strip `npx`, `direnv exec`, `devbox run`, `mise exec`
or `docker exec`. `watch`, `setsid`, `flock` and `find` with `-exec`, `-delete`, `-rm` or
`-fprint` always prompt.

grantblast treats an allow rule that names a stripped wrapper as
`GB-105`: the rule approves neither the wrapper nor what follows it, so it does
not do what it looks like it does. An allow rule for `find` with a wildcard is
reported as INFO `GB-123`: it relies on Claude Code always prompting for
`-exec`/`-delete`, which is documented today but is behaviour the rule does not
itself guarantee.

## Precedence

Claude Code evaluates deny, then ask, then allow. An allow rule cannot carve an
exception out of a deny rule. grantblast therefore reports allow rules that are
also denied (`GB-302`) or also asked-for (`GB-303`) as inert, and does not count
them towards the blast radius. A wildcard Bash deny prefix covers every
command below it; an exact deny covers only an allow rule with the same
command, not the wildcard above it.

Settings sources, highest first: managed (`managed-settings.json`, plus every
`*.json` in `managed-settings.d` in alphabetical order), command line,
`.claude/settings.local.json` (project local), `.claude/settings.json` (shared
project), `~/.claude/settings.json` (user, or `$CLAUDE_CONFIG_DIR`). Managed
paths: `/Library/Application Support/ClaudeCode/managed-settings.json` on
macOS, `/etc/claude-code/managed-settings.json` on Linux and WSL,
`C:\Program Files\ClaudeCode\managed-settings.json` on Windows.

`--auto` reads those files in that order and records missing ones. Among
managed files, `managed-settings.json` is merged first and the `*.json` files
of `managed-settings.d` follow in alphabetical order, a later file replacing
an earlier single value; grantblast ranks them the same way.

`permissions.defaultMode` is read from the highest-ranked source only, and that
source's value counts even when it is unset, so grantblast evaluates it once,
from the top-ranked file. Locks such as `permissions.disableBypassPermissionsMode`
take the strictest value any source sets: grantblast reports the lock when any
file sets it to `"disable"`.

`allowManagedPermissionRulesOnly: true` in managed settings drops the allow
rules of other sources and their `additionalDirectories`, with two exceptions
from the documentation: developers can still add `WebFetch(domain:...)` allow
rules (unless `allowManagedDomainsOnly` is set) and `Edit` rules in user
settings. grantblast skips the dropped rules and reports `GB-005`; it evaluates
Edit, Write and WebFetch rules from every source. The key is honoured only when
it comes from a managed file; a repository cannot silence the audit by writing
it into its own settings.

Explicit files (`-s`, `--rules`) cannot be combined with `--auto`: their
relative precedence cannot be known, so the audit is refused (exit 2). So is
`--auto` when it finds no settings file at all: an audit of nothing is never
reported as CLEAN.

## Modes

`permissions.defaultMode` values and how they are reported:

| Value | Finding |
| --- | --- |
| `bypassPermissions` | CRITICAL `GB-002`: "Only use this mode in isolated environments like containers or VMs" |
| `dontAsk` | REVIEW `GB-002`: broad allow rules become the whole policy |
| `auto` | INFO `GB-002`: a classifier reviews actions before they run |
| `acceptEdits` | INFO `GB-002`: edits inside the working directories are accepted automatically |
| `default`, `manual`, `plan` | no finding |

`permissions.disableBypassPermissionsMode: "disable"` is reported as a guard
when set and as INFO `GB-003` when absent.

## Quoted warnings from the documentation

- "Bash permission patterns that try to constrain command arguments are
  fragile."
- "PowerShell rules aren't a security boundary." Bash rules do not match
  `/usr/bin/rm`, `bash -c '...'`, or `git -C . push`; the docs point to
  sandboxing and PreToolUse hooks for enforcement.
- "using WebFetch alone doesn't prevent network access."

These are why a CLEAN report means "no flagged rule", never "safe".

## Assumptions not verified against a live Claude Code

- The order in which arrays from several settings files combine (the docs say
  lists are unioned in managed settings; user/project/local merge behaviour
  was not re-read for this audit). grantblast audits each file it is given and
  labels every finding with its source.
- `sandbox.enabled: true` and a non-empty `hooks.PreToolUse` are reported as
  guards on the strength of the settings reference; the engine does not check
  that a hook actually blocks anything.
- npm lifecycle `pre`/`post` scripts are followed for `npm`, `pnpm` and
  `yarn`; `bun run` is treated as running the named script only.
