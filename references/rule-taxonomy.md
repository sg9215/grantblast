# Rule taxonomy

Every finding carries a code from this table. The table is generated from
`CODES` in `grantblast.py`; `tests/test_docs.py` fails if the two drift apart.

Severity decides the verdict and the exit code:

| Severity | Meaning | Effect |
| --- | --- | --- |
| CRITICAL | the rule or recipe grants arbitrary code execution, every command, or skips prompts entirely | verdict CRITICAL, exit 1 |
| REVIEW | a capability a reviewer should consciously accept | verdict REVIEW, exit 1 |
| INFO | hygiene, resolved-clean notes, reliance on behaviour we cannot verify | exit 0 |

A CRITICAL finding anywhere makes the verdict CRITICAL; otherwise any REVIEW
finding makes it REVIEW; otherwise CLEAN. INFO-only reports exit 0.

| Code | Severity | Title | What to do |
| --- | --- | --- | --- |
| `GB-001` | CRITICAL | UNBOUNDED-TOOL | Remove the rule. Approve commands one at a time, or enforce a boundary with the sandbox and PreToolUse hooks. |
| `GB-002` | CRITICAL | MODE-RISKY | bypassPermissions belongs only in an isolated container or VM. Keep default or plan; remember that dontAsk turns broad allow rules into the whole policy. |
| `GB-003` | INFO | BYPASS-NOT-LOCKED | Set permissions.disableBypassPermissionsMode to "disable" in managed settings so nobody can switch the mode off. |
| `GB-004` | REVIEW | BROAD-ADDITIONAL-DIRECTORY | Grant only the directories the task needs; a home, root or parent directory is the whole machine. |
| `GB-005` | INFO | NON-MANAGED-RULES-IGNORED | User, project and local allow rules are ignored while allowManagedPermissionRulesOnly is true; keep policy in managed settings only. |
| `GB-006` | INFO | NO-PERMISSIONS-BLOCK | Nothing in this file pre-approves anything. Informational. |
| `GB-101` | CRITICAL | INTERPRETER | There is no safe narrowing: scripts, modules and -c strings all run arbitrary code. Keep the prompt, or enforce with a sandbox or PreToolUse hook. |
| `GB-102` | REVIEW | PACKAGE-MANAGER | Keep prompting for installs and publishes; they run third-party code with this account. |
| `GB-103` | REVIEW | BUILD-RUNNER-WHOLESALE | Name the targets you actually use; the recipes behind the wildcard are listed as evidence. |
| `GB-104` | REVIEW | NETWORK-CLIENT | Replace with WebFetch(domain:host) for fixed hosts, or keep the prompt. |
| `GB-105` | REVIEW | EXEC-WRAPPER | Wrappers run a second command the prefix cannot constrain. Remove the rule. |
| `GB-106` | REVIEW | PRIVILEGE-ESCALATION | Remove the rule; privilege escalation should always prompt. |
| `GB-107` | REVIEW | DESTRUCTIVE-COMMAND | Remove the rule; destructive commands should always prompt. |
| `GB-108` | CRITICAL | SCM-WHOLESALE | Bash(git *) covers 'git config' and '-c' options, which run arbitrary commands. Allow status, diff, log and add individually. |
| `GB-109` | REVIEW | SCM-RECONFIGURE | 'git config' can define an alias or core.sshCommand that runs any command; -C and -c redirect or reconfigure execution. |
| `GB-110` | REVIEW | SCM-HISTORY | A prefix rule cannot exclude --force. Keep the prompt for push, reset, clean and their relatives. |
| `GB-111` | INFO | SCM-HOOK | Runs repository hooks or configured clean filters. Informational unless hooks are enabled in this repository. |
| `GB-112` | REVIEW | INFRA-CLI | Infrastructure and cloud CLIs reach production. Remove the rule; require a human for shared state. |
| `GB-113` | REVIEW | SECRET-PATH | Drop the rule and add a deny for these paths: Read(./.env), Read(~/.ssh/**). |
| `GB-114` | REVIEW | SECRET-TOOL | Remove the rule; credential tooling should always prompt. |
| `GB-115` | REVIEW | NESTED-AGENT | A nested session can be started with its own or skipped permission checks. Remove the rule. |
| `GB-116` | REVIEW | WIDE-WRITE | Prefer Edit(*) and Write(*), which Claude Code scopes to the working directories. |
| `GB-117` | REVIEW | WIDE-READ | A bare Read pre-approves reads outside the working directories. Approve paths individually. |
| `GB-118` | REVIEW | WIDE-FETCH | Name each host: WebFetch(domain:example.com). |
| `GB-119` | REVIEW | MCP-WHOLE-SERVER | Allow individual tools (mcp__server__tool) after reviewing each one; servers run with the user's access. |
| `GB-120` | REVIEW | INEFFECTIVE-RULE | The rule approves nothing and gives a false sense of cover. Rewrite or remove it. |
| `GB-121` | REVIEW | LOCAL-SCRIPT | Read the script; it runs whatever it contains at call time. Keep the prompt for anything that leaves the repository. |
| `GB-122` | INFO | SHELL-ESCAPE | Interactive tools have shell escapes (:! in vim, ! in less). Informational. |
| `GB-123` | INFO | RELIES-ON-ALWAYS-PROMPT | Claude Code always prompts for find -exec/-delete today; a version change could alter that. |
| `GB-201` | REVIEW | RECIPE-DESTRUCTIVE | The recipe deletes or overwrites. Decide whether that target should run without a prompt. |
| `GB-202` | REVIEW | RECIPE-NETWORK | The recipe can fetch or send data. Confirm the destinations. |
| `GB-203` | INFO | RECIPE-INTERPRETER | Whoever can edit the repository can run code through this recipe (tests, seeds). Informational. |
| `GB-204` | REVIEW | RECIPE-PRIVILEGE | The recipe escalates privileges. Keep the prompt. |
| `GB-205` | CRITICAL | RECIPE-DOWNLOAD-EXEC | A download is executed verbatim. Never allow this target without a prompt. |
| `GB-206` | INFO | RECIPE-DYNAMIC | Command substitution or a variable in program position cannot be resolved statically; the recipe is not fully known. |
| `GB-207` | INFO | TARGET-MISSING | The rule names a target or script that does not exist: a dead rule, or it will match whatever appears later. |
| `GB-208` | INFO | SCRIPT-UNRESOLVED | The script is missing, binary, or not shell; its contents were not analyzed. |
| `GB-209` | INFO | POINTER-UNRESOLVED | A script, runner or nested target is referenced but not followed; review it separately. |
| `GB-210` | REVIEW | RECIPE-INSTALL | The recipe installs, fetches-and-runs or publishes packages. Third-party code runs with this account. |
| `GB-211` | REVIEW | RECIPE-INFRA | The recipe mutates infrastructure or containers. |
| `GB-212` | REVIEW | RECIPE-SCM | The recipe rewrites history, the remote or the working tree, or reconfigures git. |
| `GB-213` | REVIEW | RECIPE-NESTED-AGENT | The recipe launches a nested agent session. |
| `GB-214` | REVIEW | RECIPE-SECRETS | The recipe reads or decrypts credentials. |
| `GB-215` | REVIEW | RECIPE-INLINE-CODE | The recipe executes an inline code string (-c, -e, --eval). |
| `GB-216` | REVIEW | RECIPE-WRAPPER | The recipe runs a second command through a wrapper (xargs, find -exec). |
| `GB-217` | REVIEW | LIFECYCLE-SCRIPTS | Install and lifecycle verbs run pre/post scripts of the project and of every dependency. |
| `GB-218` | INFO | RESOLVED-CLEAN | The recipe or script was reviewed line by line and contains no flagged command. Informational. |
| `GB-219` | INFO | EVIDENCE-BUDGET | Evidence lines were capped; the JSON report lists what fit, the rest are counted. |
| `GB-220` | REVIEW | RECIPE-FILE-UNREAD | The build file exists but is oversized, too long or unparseable, so the rule was not fully audited. Raise limits deliberately or split the file; then re-run. |
| `GB-301` | INFO | DUPLICATE | Harmless duplication. Informational. |
| `GB-302` | INFO | SHADOWED-BY-DENY | A deny rule is evaluated first, so this allow entry never auto-approves. Informational. |
| `GB-303` | INFO | ALSO-IN-ASK | An ask rule is evaluated before allow, so this allow entry never auto-approves. Informational. |
| `GB-304` | REVIEW | INVISIBLE-CHARACTERS | Control or invisible characters inside a rule may not read the way it prints. Rewrite the rule from clean text. |
| `GB-305` | REVIEW | MALFORMED-ENTRY | The entry was skipped; fix the JSON or the rule. |
| `GB-306` | REVIEW | LEGACY-SHAPE | The retired 'Tool#pattern' form. Verify the rule still matches anything; prefer Tool(pattern). |
| `GB-307` | REVIEW | EMBEDDED-WILDCARD | A wildcard before or inside the command draws a startup warning and argument-constraining patterns are fragile. |
| `GB-308` | INFO | TIGHT-PREFIX | 'ls*' also matches 'lsof'. Add the space: 'ls *'. |
| `GB-309` | REVIEW | ODD-COLON | ':' is a wildcard separator only at the end; elsewhere it is a literal character. |

## Blast-radius capabilities

A capability is counted only when a CRITICAL or REVIEW finding grants it.

| Capability | Granted by |
| --- | --- |
| `all_tools` | bare Bash, a bare '*', or every tool of an MCP server; bypassPermissions mode |
| `arbitrary_code` | interpreters, package managers, build runners, wrappers, local scripts, git subcommands that run programs, inline code |
| `vcs_mutation` | git history commands, other version control commands, repository recipes that rewrite history |
| `network` | network clients, WebFetch for every domain, package installs, registry publishes |
| `destructive` | destructive commands and recipes |
| `privilege` | sudo and its relatives, in rules or recipes |
| `infra` | cloud, container and infrastructure CLIs |
| `secrets` | Read and Write rules over named credential paths, secret tools, git credential |
| `wide_write` | bare Edit/Write or paths outside the working directories |
| `wide_read` | bare Read |
| `nested_agent` | nested agent sessions |
