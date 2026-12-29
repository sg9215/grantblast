"""Engine internals: parsing, classification and recipe resolution."""
import unittest

from util import (GB, JUSTFILE, MAKEFILE, PACKAGE, codes, for_rule, repo_with, rule_codes,
                  run_report, write_settings)

REPO = {"Makefile": MAKEFILE, "package.json": PACKAGE, "justfile": JUSTFILE,
        "scripts/release.sh": "#!/usr/bin/env bash\nset -e\nssh deploy@prod.example.io restart\n",
        "scripts/tool.py": "print('hi')\n"}


def audit(rules, files=REPO, ask=(), deny=(), extra=None, more=()):
    """Audit `rules` against a repository tree; returns (report, exit code)."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        settings = write_settings(rules, ask=ask, deny=deny, extra=extra, directory=tmp)
        repo = repo_with(files, directory=tmp)
        return run_report(["-s", settings, "-r", repo, "--suggest", *more])[0]


class SplitShellTests(unittest.TestCase):
    def test_separators(self):
        self.assertEqual(GB.split_shell("a && b || c; d | e & f"), ["a", "b", "c", "d", "e", "f"])
        self.assertEqual(GB.split_shell("a\nb"), ["a", "b"])
        self.assertEqual(GB.split_shell("  "), [])

    def test_quotes_are_respected(self):
        self.assertEqual(GB.split_shell('echo "a;rm -rf /"'), ['echo "a;rm -rf /"'])
        self.assertEqual(GB.split_shell("git commit -m 'fix && ship'"), ["git commit -m 'fix && ship'"])
        self.assertEqual(GB.split_shell('echo "a\\"b;c"'), ['echo "a\\"b;c"'])

    def test_escaped_separator(self):
        self.assertEqual(GB.split_shell(r"echo a\;b && c"), [r"echo a\;b", "c"])


class ParseRuleTests(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(GB.parse_rule("Bash"), {"tool": "Bash", "spec": "", "bare": True, "legacy": False})
        self.assertEqual(GB.parse_rule("Bash(npm run test:*)"),
                         {"tool": "Bash", "spec": "npm run test:*", "bare": False, "legacy": False})
        self.assertEqual(GB.parse_rule("WebFetch(domain:example.com)")["spec"], "domain:example.com")
        self.assertEqual(GB.parse_rule("mcp__github__create_pull_request(repo:acme*)")["tool"],
                         "mcp__github__create_pull_request")
        self.assertEqual(GB.parse_rule("mcp__filesystem__*")["tool"], "mcp__filesystem__*")
        self.assertEqual(GB.parse_rule("Bash(echo (hi))")["spec"], "echo (hi)")
        self.assertEqual(GB.parse_rule("Bash()")["spec"], "")

    def test_legacy(self):
        parsed = GB.parse_rule("Bash#npm run test*")
        self.assertEqual((parsed["tool"], parsed["spec"], parsed["legacy"]), ("Bash", "npm run test*", True))

    def test_malformed(self):
        for bad in ("Bash (ls)", "Bash(ls", ")", "(x)", "Bash#"):
            with self.subTest(bad=bad):
                self.assertIsNone(GB.parse_rule(bad))


class PrefixTests(unittest.TestCase):
    def test_shapes(self):
        self.assertEqual(GB.parse_prefix("ls:*"), ("ls", "prefix_colon"))
        self.assertEqual(GB.parse_prefix("ls *"), ("ls", "prefix_space"))
        self.assertEqual(GB.parse_prefix("ls*"), ("ls", "prefix_tight"))
        self.assertEqual(GB.parse_prefix("ls"), ("ls", "exact"))
        self.assertEqual(GB.parse_prefix("*"), ("", "bare"))
        self.assertEqual(GB.parse_prefix("git * main"), ("git", "embedded"))
        self.assertEqual(GB.parse_prefix("git:* push"), ("git:", "embedded"))


class PathRuleTests(unittest.TestCase):
    def test_secret_paths(self):
        for spec in ("./.env", ".env.local", "~/.ssh/**", "/home/u/.aws/credentials", "**/*.pem",
                     "config/id_rsa", "~/.netrc", "build/service-account.json", "**", ""):
            with self.subTest(spec=spec):
                self.assertTrue(GB.is_secret_path(spec), spec)

    def test_non_secret_paths(self):
        for spec in ("./.env.example", "docs/**", "./src/**", "~/.zshrc", "README.md", ".env.sample"):
            with self.subTest(spec=spec):
                self.assertFalse(GB.is_secret_path(spec), spec)

    def test_wildcards_not_counted_for_writes(self):
        self.assertFalse(GB.is_secret_path("*", wildcards=False))
        self.assertFalse(GB.is_secret_path("**", wildcards=False))
        self.assertTrue(GB.is_secret_path("./.env", wildcards=False))

    def test_wide_write(self):
        self.assertTrue(GB.is_wide_write("~/**"))
        self.assertTrue(GB.is_wide_write("/etc/**"))
        self.assertTrue(GB.is_wide_write("/usr/local/bin/x"))
        self.assertFalse(GB.is_wide_write("*"))
        self.assertFalse(GB.is_wide_write("src/**"))


class SanitizeTests(unittest.TestCase):
    def test_control_and_invisible(self):
        self.assertEqual(GB.sanitize("ls\u202e -la"), "ls\\u202e -la")
        self.assertEqual(GB.sanitize("a\x1b[31mb"), "a\\u001b[31mb")
        self.assertEqual(GB.sanitize("x\u200by"), "x\\u200by")
        self.assertEqual(GB.sanitize("plain"), "plain")

    def test_truncation(self):
        self.assertEqual(len(GB.sanitize("x" * 1000)), GB.MAX_TEXT)
        self.assertEqual(len(GB.sanitize("\u202e" * 1000)), GB.MAX_TEXT)


class ClassTests(unittest.TestCase):
    def test_tables_have_no_overlap(self):
        seen = {}
        for cls, names in GB._SETS.items():
            for name in names:
                self.assertNotIn(name, seen, f"{name} in {seen.get(name)} and {cls}")
                seen[name] = cls

    def test_versioned_names(self):
        self.assertEqual(GB.program_class("python3.12"), "interpreter")
        self.assertEqual(GB.program_class("pip3.10"), "package")
        self.assertEqual(GB.program_class("mkfs.ext4"), "destructive")
        self.assertIsNone(GB.program_class("eslint"))


class DirectFindingTests(unittest.TestCase):
    def test_each_class_yields_its_code(self):
        cases = {
            "Bash(python3:*)": "GB-101", "Bash(node *)": "GB-101", "Bash(bash:*)": "GB-101",
            "Bash(pip install:*)": "GB-102", "Bash(npx:*)": "GB-102",
            "Bash(curl:*)": "GB-104", "Bash(wget *)": "GB-104",
            "Bash(sudo:*)": "GB-106", "Bash(rm:*)": "GB-107", "Bash(dd *)": "GB-107",
            "Bash(terraform:*)": "GB-112", "Bash(docker run *)": "GB-112",
            "Bash(vault:*)": "GB-114", "Bash(claude -p *)": "GB-115",
            "Bash(find . -delete)": "GB-105", "Bash(xargs:*)": "GB-105",
            "Bash(vim *)": "GB-122",
        }
        for rule, code in cases.items():
            with self.subTest(rule=rule):
                report = audit([rule])
                self.assertIn(code, rule_codes(report, rule), rule)
                if code != "GB-122":   # the shell escape is informational only
                    self.assertEqual(report["verdict"] in ("REVIEW", "CRITICAL"), True)

    def test_severity_and_capability(self):
        report = audit(["Bash(python3:*)"])
        finding = for_rule(report, "Bash(python3:*)")[0]
        self.assertEqual((finding["severity"], finding["capability"]), ("CRITICAL", "arbitrary_code"))
        self.assertEqual(report["blast_radius"]["capabilities"]["arbitrary_code"], ["Bash(python3:*)"])

    def test_unassessed_is_listed_not_finding(self):
        report = audit(["Bash(ls:*)", "Bash(echo *)"])
        self.assertEqual(rule_codes(report, "Bash(ls:*)"), [])
        self.assertEqual(report["unassessed"]["rule_programs"],
                         [{"name": "echo", "count": 1}, {"name": "ls", "count": 1}])
        self.assertEqual(report["verdict"], "CLEAN")

    def test_wrappers_stripped_by_claude_code(self):
        for rule in ("Bash(time:*)", "Bash(nice *)", "Bash(command *)"):
            with self.subTest(rule=rule):
                self.assertIn("GB-105", rule_codes(audit([rule]), rule))

    def test_find_wildcard_relies_on_always_prompt(self):
        self.assertIn("GB-123", rule_codes(audit(["Bash(find *)"]), "Bash(find *)"))

    def test_shapes(self):
        self.assertIn("GB-307", rule_codes(audit(["Bash(git * main)"]), "Bash(git * main)"))
        self.assertIn("GB-308", rule_codes(audit(["Bash(git*)"]), "Bash(git*)"))
        self.assertIn("GB-309", rule_codes(audit(["Bash(git:* push)"]), "Bash(git:* push)"))
        self.assertIn("GB-306", rule_codes(audit(["Bash#npm run test*"]), "Bash#npm run test*"))

    def test_compound_rule_is_split(self):
        report = audit(["Bash(git status && rm -rf /)"])
        findings = for_rule(report, "Bash(git status && rm -rf /)")
        self.assertEqual(sorted(f["code"] for f in findings), ["GB-107"])
        self.assertEqual(findings[0]["part"], "rm -rf /")


class GitRuleTests(unittest.TestCase):
    def test_codes(self):
        cases = {
            "Bash(git:*)": "GB-108", "Bash(git *)": "GB-108",
            "Bash(git config:*)": "GB-109", "Bash(git -c core.x=1 push)": "GB-109",
            "Bash(git push:*)": "GB-110", "Bash(git reset --hard:*)": "GB-110",
            "Bash(git commit:*)": "GB-111", "Bash(git add:*)": "GB-111",
        }
        for rule, code in cases.items():
            with self.subTest(rule=rule):
                self.assertIn(code, rule_codes(audit([rule]), rule))

    def test_force_push_is_critical(self):
        report = audit(["Bash(git push --force:*)"])
        self.assertEqual(for_rule(report, "Bash(git push --force:*)")[0]["severity"], "CRITICAL")

    def test_read_only_subcommands_are_clean(self):
        for rule in ("Bash(git status:*)", "Bash(git diff:*)", "Bash(git log --oneline:*)"):
            with self.subTest(rule=rule):
                self.assertEqual(rule_codes(audit([rule]), rule), [])

    def test_capability_is_vcs_mutation(self):
        report = audit(["Bash(git push:*)"])
        self.assertEqual(report["blast_radius"]["capabilities"], {"vcs_mutation": ["Bash(git push:*)"]})


class FileRuleTests(unittest.TestCase):
    def test_read(self):
        self.assertIn("GB-113", rule_codes(audit(["Read(~/.ssh/**)"]), "Read(~/.ssh/**)"))
        self.assertIn("GB-113", rule_codes(audit(["Read(./.env)"]), "Read(./.env)"))
        self.assertIn("GB-117", rule_codes(audit(["Read"]), "Read"))
        self.assertEqual(rule_codes(audit(["Read(./docs/**)"]), "Read(./docs/**)"), [])

    def test_write(self):
        self.assertIn("GB-116", rule_codes(audit(["Edit"]), "Edit"))
        self.assertIn("GB-116", rule_codes(audit(["Write(~/**)"]), "Write(~/**)"))
        self.assertIn("GB-113", rule_codes(audit(["Edit(./.env)"]), "Edit(./.env)"))
        self.assertEqual(rule_codes(audit(["Edit(*)", "Write(src/**)"]), "Edit(*)"), [])

    def test_web_and_mcp(self):
        self.assertIn("GB-118", rule_codes(audit(["WebFetch"]), "WebFetch"))
        self.assertIn("GB-118", rule_codes(audit(["WebFetch(domain:*)"]), "WebFetch(domain:*)"))
        self.assertEqual(rule_codes(audit(["WebFetch(domain:example.com)"]), "WebFetch(domain:example.com)"), [])
        self.assertIn("GB-119", rule_codes(audit(["mcp__filesystem__*"]), "mcp__filesystem__*"))
        self.assertIn("GB-119", rule_codes(audit(["mcp__filesystem"]), "mcp__filesystem"))
        self.assertEqual(rule_codes(audit(["mcp__github__get_*"]), "mcp__github__get_*"), [])

    def test_ineffective_rules(self):
        for rule in ("Bash(command:rm *)", "Read(file_path:./x)", "WebFetch(url:https://x.example)", "*"):
            with self.subTest(rule=rule):
                self.assertIn("GB-120", codes(audit([rule])))


class MakefileTests(unittest.TestCase):
    def test_wholesale_resolves_every_target_with_evidence(self):
        report = audit(["Bash(make:*)"])
        findings = {f["code"]: f for f in for_rule(report, "Bash(make:*)")}
        self.assertIn("GB-103", findings)
        evidence = {(e["file"], e["line"]) for f in findings.values() for e in f["evidence"]}
        self.assertIn(("make:clean", 8), evidence)   # rm -rf dist
        self.assertIn(("make:deploy", 12), evidence)  # terraform apply
        codes_seen = set(findings)
        self.assertIn("GB-201", codes_seen)
        self.assertIn("GB-205", codes_seen)   # curl | bash
        self.assertIn("GB-211", codes_seen)
        self.assertEqual(report["verdict"], "CRITICAL")

    def test_single_target(self):
        report = audit(["Bash(make deploy)"])
        files = {e["file"] for f in for_rule(report, "Bash(make deploy)") for e in f["evidence"]}
        self.assertEqual(files, {"make:deploy"})
        self.assertIn("GB-211", rule_codes(report, "Bash(make deploy)"))

    def test_clean_target(self):
        report = audit(["Bash(make build)"])
        codes_seen = rule_codes(report, "Bash(make build)")
        self.assertIn("GB-218", codes_seen)
        self.assertNotIn("GB-103", codes_seen)

    def test_prerequisites_are_followed(self):
        files = {"Makefile": "all: clean\n\techo hi\n\nclean:\n\trm -rf out\n"}
        report = audit(["Bash(make all)"], files)
        self.assertIn("GB-201", rule_codes(report, "Bash(make all)"))

    def test_dependency_cycle_terminates(self):
        report = audit(["Bash(make self)"])
        self.assertIn("GB-218", rule_codes(report, "Bash(make self)"))

    def test_missing_target_and_missing_makefile(self):
        self.assertIn("GB-207", rule_codes(audit(["Bash(make nope)"]), "Bash(make nope)"))
        self.assertIn("GB-207", rule_codes(audit(["Bash(make:*)"], files={}), "Bash(make:*)"))

    def test_redirected_make_is_not_resolved(self):
        self.assertIn("GB-209", rule_codes(audit(["Bash(make -C other:*)"]), "Bash(make -C other:*)"))

    def test_include_is_reported(self):
        files = {"Makefile": "include other.mk\nall:\n\techo hi\n"}
        self.assertIn("GB-209", rule_codes(audit(["Bash(make)"], files), "Bash(make)"))

    def test_parser_ignores_variables_and_conditionals(self):
        files = {"Makefile": "CC = gcc\nFLAGS := -Wall\nifeq ($(OS),Windows)\nX = 1\nendif\n"
                            "define tpl\n\techo $(1)\nendef\nout.o: in.c\n\t$(CC) $(FLAGS) -c in.c\n"}
        recipes = GB.Recipes(GB.Path(repo_with(files))).make_targets()
        self.assertEqual(list(recipes), ["out.o"])
        self.assertEqual([text for _, text in recipes["out.o"]["lines"]], ["$(CC) $(FLAGS) -c in.c"])


class NpmScriptTests(unittest.TestCase):
    def test_wholesale(self):
        report = audit(["Bash(npm run:*)"])
        codes_seen = rule_codes(report, "Bash(npm run:*)")
        self.assertIn("GB-103", codes_seen)
        self.assertIn("GB-212", codes_seen)   # git push --force in release
        self.assertIn("GB-210", codes_seen)   # npm publish -> package verb

    def test_pre_and_post_hooks_are_included(self):
        package = '{"scripts": {"test": "jest && rm -rf coverage", "pretest": "node scripts/seed.js",'
        package += ' "posttest": "echo done", "predeploy": "rm -rf /"}}'
        report = audit(["Bash(npm run test)"], {"package.json": package})
        files = {e["file"] for f in for_rule(report, "Bash(npm run test)") for e in f["evidence"]}
        self.assertEqual(files, {"npm:pretest", "npm:test"})

    def test_bun_does_not_get_lifecycle_hooks(self):
        self.assertIn("GB-103", rule_codes(audit(["Bash(bun run:*)"]), "Bash(bun run:*)"))

    def test_install(self):
        report = audit(["Bash(npm install)"])
        codes_seen = rule_codes(report, "Bash(npm install)")
        self.assertEqual(sorted(codes_seen), ["GB-102", "GB-217"])
        entry = next(x for x in report["suggestions"] if x["replace"] == "Bash(npm install)")
        self.assertEqual(entry["with"], [])

    def test_lifecycle_verb(self):
        self.assertIn("GB-217", rule_codes(audit(["Bash(npm test)"]), "Bash(npm test)"))

    def test_on_demand_runners(self):
        for rule in ("Bash(npx cowsay:*)", "Bash(uvx:*)", "Bash(bunx *)"):
            with self.subTest(rule=rule):
                self.assertIn("GB-102", rule_codes(audit([rule]), rule))

    def test_missing_script(self):
        self.assertIn("GB-207", rule_codes(audit(["Bash(npm run nope)"]), "Bash(npm run nope)"))

    def test_clean_script(self):
        report = audit(["Bash(npm run lint)"])
        self.assertEqual(rule_codes(report, "Bash(npm run lint)"), ["GB-218"])


class JustfileTests(unittest.TestCase):
    def test_wholesale(self):
        report = audit(["Bash(just:*)"])
        codes_seen = rule_codes(report, "Bash(just:*)")
        self.assertIn("GB-103", codes_seen)
        self.assertIn("GB-211", codes_seen)   # aws s3 sync
        self.assertIn("GB-209", codes_seen)   # ./scripts/release.sh pointer

    def test_single_recipe_and_quiet_attribute(self):
        report = audit(["Bash(just deploy)"])
        findings = for_rule(report, "Bash(just deploy)")
        self.assertTrue(findings and all(e["file"] == "just:deploy" for f in findings for e in f["evidence"]))
        report = audit(["Bash(just build)"])
        self.assertEqual(rule_codes(report, "Bash(just build)"), ["GB-218"])


class LocalScriptTests(unittest.TestCase):
    def test_shell_script_is_scanned(self):
        report = audit(["Bash(./scripts/release.sh:*)"])
        codes_seen = rule_codes(report, "Bash(./scripts/release.sh:*)")
        self.assertIn("GB-121", codes_seen)
        self.assertIn("GB-202", codes_seen)   # ssh
        self.assertNotIn("GB-208", codes_seen)
        self.assertNotIn("GB-209", codes_seen)  # the shebang line is a comment, not a command

    def test_non_shell_script(self):
        report = audit(["Bash(./scripts/tool.py:*)"])
        self.assertIn("GB-208", rule_codes(report, "Bash(./scripts/tool.py:*)"))

    def test_absolute_path_is_not_read(self):
        report = audit(["Bash(/usr/local/bin/deploy.sh:*)"])
        self.assertIn("GB-121", rule_codes(report, "Bash(/usr/local/bin/deploy.sh:*)"))
        self.assertNotIn("GB-202", codes(report))

    def test_missing_and_binary(self):
        self.assertIn("GB-208", rule_codes(audit(["Bash(./scripts/nope.sh:*)"]), "Bash(./scripts/nope.sh:*)"))
        files = {"bin/tool": "MZ\x00\x01\x02binary"}
        self.assertIn("GB-208", rule_codes(audit(["Bash(./bin/tool:*)"], files), "Bash(./bin/tool:*)"))

    def test_no_transitive_flag(self):
        report = audit(["Bash(make:*)"], more=("--no-transitive",))
        self.assertNotIn("GB-201", rule_codes(report, "Bash(make:*)"))


if __name__ == "__main__":
    unittest.main()
