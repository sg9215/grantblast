"""Documentation must match what the engine actually does."""
import os
import re
import tempfile
import unittest
from pathlib import Path

from util import GB, ROOT, quiet, run_report

SKILL = ROOT / "SKILL.md"
README = ROOT / "README.md"
TEXT_FILES = sorted(p for p in ROOT.rglob("*") if p.is_file()
                    and p.suffix in (".md", ".py", ".yml", ".yaml", ".json", ".sh", ".txt")
                    and ".git" not in p.parts and "__pycache__" not in p.parts)


def relative_links(text):
    return re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", text)


class TaxonomyTests(unittest.TestCase):
    def test_taxonomy_lists_exactly_the_engine_codes(self):
        doc = (ROOT / "references" / "rule-taxonomy.md").read_text(encoding="utf-8")
        listed = {code: (severity, title) for code, severity, title in
                  re.findall(r"^\| `((?:GB-\d+))` \| (\w+) \| ([A-Z-]+) \|", doc, re.M)}
        self.assertEqual(set(listed), set(GB.CODES))
        for code, (severity, title) in GB.CODES.items():
            self.assertEqual(listed[code], (severity, title), code)

    def test_taxonomy_covers_every_capability(self):
        doc = (ROOT / "references" / "rule-taxonomy.md").read_text(encoding="utf-8")
        for capability in GB.CAPABILITIES:
            self.assertIn(f"`{capability}`", doc)


class SkillFileTests(unittest.TestCase):
    def setUp(self):
        self.text = SKILL.read_text(encoding="utf-8")
        match = re.match(r"^---\n(.*?)\n---\n", self.text, re.S)
        self.assertTrue(match, "SKILL.md needs a frontmatter block")
        self.front = dict(line.split(":", 1) for line in match.group(1).splitlines())
        self.body = self.text[match.end():]

    def test_frontmatter(self):
        if not (ROOT / ".git").exists():   # an installed skill folder must carry the skill's name
            self.assertEqual(self.front["name"].strip(), ROOT.name)   # a checkout may sit in any folder
        self.assertIn(f"sg9215/{self.front['name'].strip()}.git", README.read_text(encoding="utf-8"))
        self.assertEqual(self.front["version"].strip(), GB.VERSION)
        description = self.front["description"].strip()
        self.assertTrue(50 <= len(description) <= 1024, len(description))

    def test_body_is_short_and_links_resolve(self):
        self.assertLess(len(self.body.splitlines()), 200)
        for target in relative_links(self.text):
            self.assertTrue((ROOT / target).is_file(), target)

    def test_every_command_in_the_skill_exists(self):
        commands = re.findall(r"python3 grantblast\.py (\S+)((?: [\w./-]+)*)", self.text)
        self.assertTrue(commands)
        parser = GB.build_parser()
        known = {opt for action in parser._actions for opt in action.option_strings}
        audit = next(a for a in parser._actions if isinstance(a, type(parser._subparsers._group_actions[0]))
                     ).choices["audit"]
        known |= {opt for action in audit._actions for opt in action.option_strings}
        for subcommand, flags in commands:
            self.assertEqual(subcommand, "audit")
            for flag in flags.split():
                if flag.startswith("-"):
                    self.assertIn(flag, known, flag)


class ProjectHygieneTests(unittest.TestCase):
    def test_no_placeholders(self):
        markers = ("TO" + "DO", "TB" + "D", "FIX" + "ME", "X" + "XX", "CHANG" + "EME", "PEND" + "ING")
        upper = re.compile(r"(?<![A-Za-z])(?:" + "|".join(markers) + r")(?![A-Za-z])")
        other = ("lo" + "rem ip" + "sum", "[place" + "holder]", "<" + "your-")
        for path in TEXT_FILES:
            if path == Path(__file__).resolve():
                continue  # this test names the markers it searches for
            text = path.read_text(encoding="utf-8", errors="replace")
            self.assertIsNone(upper.search(text), f"placeholder marker in {path.relative_to(ROOT)}")
            for marker in other:
                self.assertNotIn(marker, text.lower(), f"{marker} in {path.relative_to(ROOT)}")

    def test_relative_markdown_links_resolve(self):
        for path in TEXT_FILES:
            if path.suffix != ".md":
                continue
            for target in relative_links(path.read_text(encoding="utf-8")):
                if "://" in target or target.startswith("mailto:"):
                    continue
                self.assertTrue((path.parent / target).exists(), f"{path.relative_to(ROOT)} -> {target}")

    def test_license_and_changelog(self):
        license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", license_text)
        self.assertIn("Permission is hereby granted", license_text)
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"## [{GB.VERSION}]", changelog)
        self.assertIn("grantblast", README.read_text(encoding="utf-8"))

    def test_readme_test_count_matches_the_suite(self):
        readme = README.read_text(encoding="utf-8")
        claimed = int(re.search(r"tests-(\d+)%20passing", readme).group(1))
        suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT / "tests"))
        self.assertEqual(claimed, suite.countTestCases())

    def test_ci_runs_the_real_suite(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("python3 -m unittest discover", workflow)
        self.assertIn("python3 grantblast.py --version", workflow)


if __name__ == "__main__":
    unittest.main()
