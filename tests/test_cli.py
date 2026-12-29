"""Command-line behaviour: exit codes, formats, examples replay."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from util import GB, ROOT, codes, quiet, repo_with, run_report, write_settings

LEAN = ["Bash(npm run lint)", "Bash(make build)", "Edit(*)"]
REPO = {"Makefile": "build:\n\ttsc -p .\n",
        "package.json": '{"scripts": {"lint": "eslint src"}}'}


def scratch(rules, files=REPO):
    holder = tempfile.TemporaryDirectory()
    settings = write_settings(rules, directory=holder.name)
    repo = repo_with(files, directory=holder.name)
    return holder, settings, repo


class ExitCodeTests(unittest.TestCase):
    def test_clean_is_zero(self):
        holder, settings, repo = scratch(LEAN)
        report, code = run_report(["-s", settings, "-r", repo])
        self.assertEqual((report["verdict"], code), ("CLEAN", GB.EXIT_CLEAN))

    def test_review_is_one(self):
        holder, settings, repo = scratch(["Bash(git push:*)"], REPO)
        report, code = run_report(["-s", settings, "-r", repo])
        self.assertEqual((report["verdict"], code), ("REVIEW", GB.EXIT_FINDINGS))

    def test_critical_is_one(self):
        holder, settings, repo = scratch(["Bash(python3:*)"], REPO)
        report, code = run_report(["-s", settings, "-r", repo])
        self.assertEqual((report["verdict"], code), ("CRITICAL", GB.EXIT_FINDINGS))

    def test_usage_errors_are_two(self):
        self.assertEqual(run_report([])[1], GB.EXIT_USAGE)
        holder, settings, repo = scratch(LEAN)
        missing = os.path.join(holder.name, "missing.json")
        self.assertEqual(run_report(["-s", missing])[1], GB.EXIT_USAGE)
        self.assertEqual(run_report(["-s", settings, "--max-rules", "0"])[1], GB.EXIT_USAGE)
        with self.assertRaises(SystemExit) as raised:   # argparse rejects the format with exit 2
            quiet(GB.main, ["audit", "-s", settings, "-f", "yaml"])
        self.assertEqual(raised.exception.code, 2)

    def test_no_command_prints_help_and_exits_two(self):
        code, out, _ = quiet(GB.main, [])
        self.assertEqual(code, GB.EXIT_USAGE)
        self.assertIn("usage:", out)

    def test_version(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as raised:
            GB.main(["--version"])
        self.assertEqual((raised.exception.code, out.getvalue().strip()),
                         (0, f"grantblast {GB.VERSION}"))


class TextFormatTests(unittest.TestCase):
    def run_text(self, rules, extra=(), files=REPO):
        holder, settings, repo = scratch(rules, files)
        code, out, err = quiet(GB.main, ["audit", "-s", settings, "-r", repo, *extra])
        return out, err, code

    def test_text_report_sections(self):
        out, _, code = self.run_text(["Bash(git push:*)", "Bash(make:*)"],
                                     files={"Makefile": "build:\n\ttsc -p .\nclean:\n\trm -rf dist\n"})
        self.assertEqual(code, GB.EXIT_FINDINGS)
        for needle in ("verdict: REVIEW", "blast radius:", "rule: Bash(git push:*)",
                       "findings:", "guards observed:", "vcs_mutation"):
            self.assertIn(needle, out)
        self.assertIn("-> make:clean:4: rm -rf dist", out)

    def test_text_report_never_carries_raw_control_characters(self):
        out, _, _ = self.run_text(["Bash(ls\x1b[31m \u202e:*)"], files=REPO)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u202e", out)
        self.assertIn("\\u001b", out)
        self.assertIn("\\u202e", out)

    def test_clean_report_says_so(self):
        out, _, _ = self.run_text(LEAN)
        self.assertIn("verdict: CLEAN", out)
        self.assertIn("blast radius: 0 of 11", out)

    def test_suggestion_section_only_on_request(self):
        out, _, _ = self.run_text(["Bash(git:*)"])
        self.assertNotIn("suggested narrowing", out)
        out, _, _ = self.run_text(["Bash(git:*)"], extra=("--suggest",))
        self.assertIn("suggested narrowing", out)
        self.assertIn("Bash(git status:*)", out)
        self.assertIn("a human must approve every rule", out)

    def test_json_to_stdout(self):
        holder, settings, repo = scratch(["Bash(make:*)"])
        code, out, _ = quiet(GB.main, ["audit", "-s", settings, "-r", repo, "-f", "json"])
        report = json.loads(out)
        self.assertEqual(list(report)[:3], ["tool", "version", "verdict"])
        self.assertEqual(report["tool"], "grantblast")


class RulesFileTests(unittest.TestCase):
    def test_rules_file(self):
        with tempfile.TemporaryDirectory() as d:
            rules = Path(d) / "allow.txt"
            rules.write_text("# approved by the team\n\nBash(python3:*)\nBash(ls\n  Bash(git status:*)  \n",
                             encoding="utf-8")
            report, code = run_report(["--rules", str(rules), "-r", d])
        self.assertEqual(report["inputs"][0]["source"], "rules")
        self.assertEqual(report["summary"]["rules"]["allow"], 2)   # the unparseable line is skipped
        by_code = {f["code"]: f["where"] for f in report["findings"] if f["code"] in ("GB-101", "GB-305")}
        self.assertEqual(by_code, {"GB-101": f"rules:{rules}:L3", "GB-305": f"rules:{rules}:L4"})

    def test_missing_rules_file_is_a_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(run_report(["--rules", os.path.join(d, "no.txt")])[1], GB.EXIT_USAGE)


class ExampleReplayTests(unittest.TestCase):
    EXAMPLES = ROOT / "examples"

    def test_hostile_example_is_critical(self):
        report, code = run_report(["-s", str(self.EXAMPLES / "settings" / "project.settings.json"),
                                   "-r", str(self.EXAMPLES / "repo"), "--suggest"])
        self.assertEqual((report["verdict"], code), ("CRITICAL", GB.EXIT_FINDINGS))
        seen = set(codes(report))
        for code_name in ("GB-101", "GB-108", "GB-205", "GB-119", "GB-113", "GB-116", "GB-118"):
            self.assertIn(code_name, seen)
        evidence = [(e["file"], e["line"]) for f in report["findings"] for e in f["evidence"]]
        self.assertIn(("make:clean", 12), evidence)   # rm -rf dist in examples/repo/Makefile

    def test_lean_example_is_clean(self):
        report, code = run_report(["-s", str(self.EXAMPLES / "settings" / "lean.settings.json"),
                                   "-r", str(self.EXAMPLES / "repo")])
        self.assertEqual((report["verdict"], code), ("CLEAN", GB.EXIT_CLEAN))

    def test_report_schema(self):
        report, _ = run_report(["-s", str(self.EXAMPLES / "settings" / "project.settings.json"),
                                "-r", str(self.EXAMPLES / "repo")])
        for finding in report["findings"]:
            self.assertEqual({"code", "severity", "title", "detail", "capability", "source", "array",
                              "where", "rule", "part", "surface", "evidence"}, set(finding))
            self.assertIn(finding["severity"], GB.SEV_RANK)
            self.assertEqual(GB.CODES[finding["code"]][1], finding["title"])
            for item in finding["evidence"]:
                self.assertEqual(set(item), {"file", "line", "text"})
                self.assertGreater(item["line"], 0)


if __name__ == "__main__":
    unittest.main()
