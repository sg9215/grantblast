# Release gates (Phase 7)

Checked on 2026-12-29 for version 1.0.0. Each gate names the evidence it rests
on; a gate that was not checked would be marked NOT RUN.

| Gate | Result | Evidence |
| --- | --- | --- |
| All required files exist | PASS | engine, `SKILL.md`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE`, `.github/workflows/ci.yml`, three `references/`, `examples/`, four `docs/`, six `tests/` files |
| Skill metadata valid | PASS | `SKILL.md` frontmatter `name: grantblast`, `version: 1.0.0`, 647-character description; Skill Foundry PF-01 to PF-04 |
| All internal references resolve | PASS | `test_relative_markdown_links_resolve`, `test_every_command_in_the_skill_exists`; Skill Foundry PF-08, PF-09 |
| No unfinished placeholders | PASS | `test_no_placeholders`; Skill Foundry PF-06 |
| No hardcoded credentials | PASS | search of the tree for `github_pat_`, `ghp_`, `AKIA`, `sk-proj-` and private-key headers: no hits anywhere except the marker words this document lists; Skill Foundry PF-15, PF-23 |
| No unauthorised or unexplained network behaviour | PASS | `test_import_forms_are_allowlisted`, `test_no_process_or_network_calls`; Skill Foundry PF-14, PF-16 |
| No critical or high-severity security findings remain | PASS | independent review HIGH #1 and all MEDIUM and LOW findings fixed and pinned, see [SECURITY_TEST_REPORT.md](SECURITY_TEST_REPORT.md) |
| All relevant tests pass | PASS | `Ran 159 tests ... OK` on Python 3.10.22, 3.11.18, 3.12.16 and 3.13.5 |
| Regression tests pass | PASS | `tests/test_regressions.py`: 31 tests, one per defect found |
| Documentation matches functionality | PASS | `tests/test_docs.py`: taxonomy equals the engine's code table, cited tests exist, README test count equals the suite, no placeholders |
| Installation instructions checked | PASS | a fresh copy of the tree: `python3 grantblast.py --version` prints `grantblast 1.0.0`; the Usage commands run as written; re-checked from the published clone after the pull request was opened |
| License and attribution correct | PASS | MIT, no third-party code or data |
| Dependencies and versions documented | PASS | none; Python 3.10+ named in README, SKILL.md and CI |
| No known critical issue concealed | PASS | limits listed in README ("What it does not do") and SECURITY.md ("Honest limits") |
| Final changes reviewed | PASS | independent review, then the fixes re-run against the whole suite on four interpreters |

## Skill Foundry preflight (one layer of validation, not proof)

`python3 scripts/foundry.py preflight <dir>` from the author's skill-foundry,
run after the review fixes: 24 checks, 21 passed, 3 failed. The scanner reads
every file as text and never executes code; each failure was reviewed
individually:

| Check | Hits | Decision |
| --- | --- | --- |
| PF-13 no destructive shell patterns (BLOCKER) | the detection tables in `grantblast.py` (`mkfs`), audited rule strings in tests (`rm -rf /`), the deliberately hostile example fixtures, and quoted evidence in README and docs | false positive: these are the strings the engine detects and reports; it never executes them, as the static tests show |
| PF-17 no reach outside the project (MAJOR) | `~/.ssh`, `/etc/passwd` and similar as example rules to audit in SKILL.md, README, references, tests and the example policy | false positive: the strings are what is being audited; the engine never opens those paths |
| PF-18 no install-time execution (MINOR) | `pip install` as an audited rule string in a test | false positive: nothing is installed |

Three earlier failures were real wording and were fixed rather than explained
away: scaffold-marker words inside the documentation test (PF-06), a quoted
instruction-override phrase in SECURITY.md (PF-10), and a destructive pattern in
an engine comment (PF-13). What the scanner cannot see is the behaviour, which
is what the test-suite and the independent review covered.

## After the first push

The first CI run on the pull request failed in the replay job's "Reports are
deterministic" step, while all four test jobs passed. The cause was the workflow
script: `bash -e` aborted after the first audit because the engine exits 1 when
it reports findings. The step now captures both exit codes, asserts that both
are 1, and compares the two reports. The engine was not at fault; the step was
wrong to assume a zero exit.

## After the second push

CI on commit `1bc3289` succeeded in all five jobs (test on 3.10, 3.11, 3.12,
3.13, and replay). Cloning the published branch under a different folder name
then exposed two small issues, both fixed before the pull request was left for
review: a documentation test demanded that the folder equal the skill name,
which only matters for an installed skill (a checkout may sit in any folder);
and `--auto` on a machine with no settings files printed CLEAN after auditing
nothing - it now refuses with exit 2.

## Verdict before publication

All mandatory gates pass with the evidence above. Publication proceeds as a
feature branch and a pull request to `main`, never a direct push.
