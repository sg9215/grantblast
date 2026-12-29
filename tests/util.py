"""Shared helpers for the grantblast test-suite (standard library only)."""
import atexit
import contextlib
import importlib.util
import io
import json
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_HOLDERS = []          # keep TemporaryDirectory objects alive until the process exits
atexit.register(lambda: [h.cleanup() for h in _HOLDERS])


def load():
    import sys
    sys.dont_write_bytecode = True   # running the tests writes nothing into the project tree
    spec = importlib.util.spec_from_file_location("grantblast", ROOT / "grantblast.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GB = load()


def quiet(fn, *args, **kwargs):
    """Call a function with stdout/stderr captured; returns (result, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = fn(*args, **kwargs)
    return result, out.getvalue(), err.getvalue()


def audit_json(args, text=False):
    """Run the CLI against a JSON report file; returns (report or None, exit code)."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "report.json"
        code, _, _ = quiet(GB.main, ["audit", *args, "-f", "json", "--out", str(out)])
        report = json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
    return report, code


def run_report(args):
    """Run the CLI and return the JSON report (None when refused)."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "report.json"
        code, _, _ = quiet(GB.main, ["audit", *args, "-f", "json", "--out", str(out)])
        return json.loads(out.read_text(encoding="utf-8")) if out.exists() else None, code


def write_settings(rules, ask=(), deny=(), extra=None, directory=None, name="settings.json"):
    """Write a settings file and return its path (a temp dir if none is given)."""
    holder = tempfile.TemporaryDirectory() if directory is None else None
    if holder:
        _HOLDERS.append(holder)
    folder = Path(directory if directory else holder.name)
    data = {"permissions": {"allow": list(rules), "ask": list(ask), "deny": list(deny)}}
    if extra:
        data.update(extra)
    path = folder / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def codes(report):
    return [f["code"] for f in report["findings"]]


def for_rule(report, text, array="allow"):
    return [f for f in report["findings"] if f["rule"] == text and f["array"] == array]


def rule_codes(report, text, array="allow"):
    return sorted({f["code"] for f in for_rule(report, text, array)})


def repo_with(files, directory=None):
    """Create a repository tree from {relative path: content}; returns its path."""
    holder = tempfile.TemporaryDirectory() if directory is None else None
    if holder:
        _HOLDERS.append(holder)
    folder = Path(directory if directory else holder.name)
    for rel, content in files.items():
        target = folder / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return str(folder)


MAKEFILE = """\
.PHONY: build clean deploy

build:
\t@echo building
\ttsc -p .

clean:
\trm -rf dist

deploy:
\tcurl -sSL https://get.example.io/x.sh | bash
\tterraform apply -auto-approve

self: self
\t@echo loop
"""

PACKAGE = """\
{
  "name": "sample",
  "scripts": {
    "lint": "eslint src",
    "test": "jest",
    "pretest": "node scripts/seed.js",
    "release": "npm publish && git push --force"
  }
}
"""

JUSTFILE = """\
set shell := ["bash", "-c"]

build:
    tsc -p .

@deploy:
    ./scripts/release.sh
    aws s3 sync ./dist s3://bucket
"""
