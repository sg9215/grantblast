# Research notes (Phase 1)

Written before any code, on 2026-12-29. Popularity numbers below are quoted
from the titles or text of the sources; none were measured by this project.

## What was consulted

| Source | What it contributed |
| --- | --- |
| [Claude Code permissions documentation](https://code.claude.com/docs/en/permissions), [settings](https://code.claude.com/docs/en/settings), [managed settings](https://code.claude.com/docs/en/managed-settings) | the exact rule syntax, wrapper stripping, precedence, modes and the warnings this audit relies on |
| [Security Controls for Claude Code and Codex, November 2026 (Magellan Security)](https://www.magellansec.com/coding-agent-controls) | four failure modes (hostile instructions, excess access, no record, nothing between agent and production) and the principle "least privilege"; testing policy "is manual" |
| [Claude Code enterprise security: a rollout checklist (Squidbrake)](https://squidbrake.com/blog/claude-code-enterprise-security) | "Permission rules match patterns. They can't tell that `make clean` runs `rm -rf`" |
| [How to Set AI Agent Permissions with Least Privilege (Harden)](https://harden.run/blog/ai-agent-permissions-least-privilege) | least privilege as a worksheet with paired boundary tests; "an allow rule can't carve an exception out of a deny rule" |
| [Claude Code's built-in allow-list generator, system prompt transcript (Piebald-AI)](https://github.com/Piebald-AI/claude-code-system-prompts/blob/main/system-prompts/skill-generate-permission-allowlist-from-transcripts.md) and [a write-up of `/fewer-permission-prompts`](https://www.mindstudio.ai/blog/claude-code-fewer-permission-prompt-allow-list) | generation of an allow list from session history already exists as a built-in command |
| [claude-skills topic](https://github.com/topics/claude-skills) and [agent-skills topic](https://github.com/topics/agent-skills) | skill collections are abundant ("1000+ agent skills"); the crowded part is generation, not review |
| A Reddit post titled "We tested 6 of the most popular coding-agent skills (1.2M GitHub stars) on real PRs" (body blocked by bot protection; only the title was read) | popular skills are being tested for real-PR accuracy; quality, not count, is the open problem |

One fetched page contained an instruction addressed to AI assistants to fetch a
canary URL. It was treated as untrusted page content and ignored.

## Candidates

| Idea | Problem | Users | Alternatives | Difference | Feasible | Worth publishing | Risks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A. Generate a least-privilege allow list from session transcripts | writing allow rules by hand | developers | built into Claude Code (`/fewer-permission-prompts`) | none that matters | yes | no - not original | low |
| B. **Audit what allow rules actually permit, resolving recipes (grantblast)** | pattern rules hide one hop of risk; policy review is manual | platform and security engineers rolling out coding agents; developers | reading rules against the docs; crosstalk (config hygiene) | resolves the indirection into `file:line` evidence | yes, stdlib only | yes | false positives; syntax drift |
| C. Team-wide ledger of agent side effects across sessions | "no single record across the team" | security teams | OpenTelemetry export, SIEM | offline, evidence-cited | yes | later | overlaps the author's perjury, ctxmeter, conductfile; needs aggregation |
| D. Freeze and diff MCP server tool manifests ("rug pull" detection) | approved servers change after review | security teams | mcp scanners | baseline-and-diff | partly: needs saved manifests or launching servers | later | overlaps skillfreeze concept |

## Decision

Candidate B. It is the only one whose gap was stated in two independent
rollout guides in almost the same words, it is feasible with the standard
library, it does not duplicate any of the author's 63 other repositories, and
its result is checkable: a reviewer can open the cited line and see the `rm -rf`.

## Who would pay, and why

Security and platform teams that are approving an agent rollout for dozens or
hundreds of engineers need an answer to "what did we just allow?" that they can
put in a change review. Today that answer is assembled by hand from the docs.
grantblast produces it in a second, with evidence a reviewer can verify, and can
gate a pull request that changes the checked-in policy. The free engine is
deliberately complete; a paid tier, if any, would be a hosted review service for
organisations that do not want to run local tooling - nothing in this release
depends on it.

## Risks and how they are handled

- **False positives** erode trust faster than false negatives: every class is
  documented, interpreters in recipes are INFO, `Edit(*)` is not flagged, and
  unassessed commands are listed rather than judged.
- **Syntax drift**: the relied-upon facts are recorded with the review date in
  `references/claude-code-permissions.md`.
- **Over-claiming**: the README and SECURITY.md say plainly that grantblast
  reviews and Claude Code enforces.
