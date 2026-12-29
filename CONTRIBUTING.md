# Contributing

Thank you for helping make agent policy reviews better grounded.

## Ways to help

- **A rule that reaches something grantblast misses.** Open an issue with the
  allow rule, the shape of the repository (Makefile target, package.json
  script, script) and what the agent could actually run. No real credentials.
- **A false positive.** A rule you consider safe that is flagged, with your
  reasoning. The taxonomy says what each code means; disagreements about
  severity are useful in themselves.
- **A syntax change in Claude Code.** Quote the documentation line and the
  date; `references/claude-code-permissions.md` records what the audit relies
  on and when it was checked.
- **Another recipe source.** Taskfile, tox, CMake and non-shell scripts are
  reported as unresolved. A parser for one of them is welcome if it is
  deterministic, bounded and tested against hostile input.

## Ground rules

1. **Zero dependencies, standard library only.** The engine imports nine
   modules; `tests/test_security.py` fails if a tenth appears. Do not add
   `eval`, `exec`, `subprocess`, sockets or file writes outside `--out`.
2. **Read-only by default.** The engine must not execute anything it reads. A
   recipe line is data forever.
3. **Refuse rather than guess.** Malformed input exits 2 without a report.
   Never report an audit that did not happen as clean.
4. **Evidence with every finding.** A new code needs a taxonomy entry in
   `references/rule-taxonomy.md`; `tests/test_docs.py` keeps the two in step.
5. **A regression test for every fix.** Put it in `tests/test_regressions.py`
   and name the defect it pins.
6. **Do not weaken a test to make it pass.** If behaviour must change, change
   the documentation in the same pull request and say why in the changelog.

## Development

```bash
git clone https://github.com/sg9215/grantblast.git
cd grantblast
python3 grantblast.py audit -s examples/settings/project.settings.json -r examples/repo
cd tests && python3 -m unittest discover -v
```

Python 3.10 is the floor: code should run unchanged on 3.10 through 3.13,
which is the CI matrix. Keep `grantblast.py` a single file.

## Pull requests

Create a feature branch, commit with messages that explain why, and open a pull
request against `main`. The CI workflow runs the suite on four Python versions
and replays the committed examples. By opening a pull request you agree that
your contribution is licensed under the repository's MIT license.
