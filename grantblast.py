#!/usr/bin/env python3
"""grantblast - the blast-radius audit for coding-agent allow rules.

Claude Code permission rules are prefix patterns. ``Bash(make:*)`` approves
every make target without asking, and ``Bash(git *)`` approves ``git config``,
a route to arbitrary command execution. The pattern cannot see that
``make clean`` runs ``rm -rf dist``. grantblast can: it reads the policy
files, resolves what each allow rule reaches (the recipes behind make,
npm and just targets, and the local scripts it points at) and reports the
resulting blast radius with evidence.

Guarantees
  * offline, read-only, deterministic (same inputs -> byte-identical report)
  * Python 3.10+ standard library only; no network, no subprocess, no eval
  * nothing is written unless --out is given; an existing file is never
    overwritten without --force

Usage
  python3 grantblast.py audit --auto --repo .            # standard files
  python3 grantblast.py audit -s settings.json --suggest # explicit file
  python3 grantblast.py audit -s settings.json -f json --out report.json

Exit codes: 0 clean, 1 REVIEW/CRITICAL findings, 2 usage or refused input,
3 internal error. A report that did not happen is never reported as clean.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
TOOL = "grantblast"

MAX_SETTINGS_BYTES = 256 * 1024
MAX_RESOURCE_BYTES = 1024 * 1024
MAX_RULES = 2000
MAX_MAKE_LINES = 20000
MAX_EVIDENCE_LINES = 400
MAX_TEXT = 240

EXIT_CLEAN, EXIT_FINDINGS, EXIT_USAGE, EXIT_INTERNAL = 0, 1, 2, 3
SEV_RANK = {"CRITICAL": 0, "REVIEW": 1, "INFO": 2}
CAPABILITIES = (
    "all_tools", "arbitrary_code", "vcs_mutation", "network", "destructive",
    "privilege", "infra", "secrets", "wide_write", "wide_read", "nested_agent",
)

# --------------------------------------------------------------------------
# Taxonomy: code -> (default severity, title).
# Documented in references/rule-taxonomy.md.
# --------------------------------------------------------------------------
CODES: dict[str, tuple[str, str]] = {
    # policy level
    "GB-001": ("CRITICAL", "UNBOUNDED-TOOL"),
    "GB-002": ("CRITICAL", "MODE-RISKY"),
    "GB-003": ("INFO", "BYPASS-NOT-LOCKED"),
    "GB-004": ("REVIEW", "BROAD-ADDITIONAL-DIRECTORY"),
    "GB-005": ("INFO", "NON-MANAGED-RULES-IGNORED"),
    "GB-006": ("INFO", "NO-PERMISSIONS-BLOCK"),
    # direct capability of an allow rule
    "GB-101": ("CRITICAL", "INTERPRETER"),
    "GB-102": ("REVIEW", "PACKAGE-MANAGER"),
    "GB-103": ("REVIEW", "BUILD-RUNNER-WHOLESALE"),
    "GB-104": ("REVIEW", "NETWORK-CLIENT"),
    "GB-105": ("REVIEW", "EXEC-WRAPPER"),
    "GB-106": ("REVIEW", "PRIVILEGE-ESCALATION"),
    "GB-107": ("REVIEW", "DESTRUCTIVE-COMMAND"),
    "GB-108": ("CRITICAL", "SCM-WHOLESALE"),
    "GB-109": ("REVIEW", "SCM-RECONFIGURE"),
    "GB-110": ("REVIEW", "SCM-HISTORY"),
    "GB-111": ("INFO", "SCM-HOOK"),
    "GB-112": ("REVIEW", "INFRA-CLI"),
    "GB-113": ("REVIEW", "SECRET-PATH"),
    "GB-114": ("REVIEW", "SECRET-TOOL"),
    "GB-115": ("REVIEW", "NESTED-AGENT"),
    "GB-116": ("REVIEW", "WIDE-WRITE"),
    "GB-117": ("REVIEW", "WIDE-READ"),
    "GB-118": ("REVIEW", "WIDE-FETCH"),
    "GB-119": ("REVIEW", "MCP-WHOLE-SERVER"),
    "GB-120": ("REVIEW", "INEFFECTIVE-RULE"),
    "GB-121": ("REVIEW", "LOCAL-SCRIPT"),
    "GB-122": ("INFO", "SHELL-ESCAPE"),
    "GB-123": ("INFO", "RELIES-ON-ALWAYS-PROMPT"),
    # transitive: what the rule reaches through recipes and scripts
    "GB-201": ("REVIEW", "RECIPE-DESTRUCTIVE"),
    "GB-202": ("REVIEW", "RECIPE-NETWORK"),
    "GB-203": ("INFO", "RECIPE-INTERPRETER"),
    "GB-204": ("REVIEW", "RECIPE-PRIVILEGE"),
    "GB-205": ("CRITICAL", "RECIPE-DOWNLOAD-EXEC"),
    "GB-206": ("INFO", "RECIPE-DYNAMIC"),
    "GB-207": ("INFO", "TARGET-MISSING"),
    "GB-208": ("INFO", "SCRIPT-UNRESOLVED"),
    "GB-209": ("INFO", "POINTER-UNRESOLVED"),
    "GB-210": ("REVIEW", "RECIPE-INSTALL"),
    "GB-211": ("REVIEW", "RECIPE-INFRA"),
    "GB-212": ("REVIEW", "RECIPE-SCM"),
    "GB-213": ("REVIEW", "RECIPE-NESTED-AGENT"),
    "GB-214": ("REVIEW", "RECIPE-SECRETS"),
    "GB-215": ("REVIEW", "RECIPE-INLINE-CODE"),
    "GB-216": ("REVIEW", "RECIPE-WRAPPER"),
    "GB-217": ("REVIEW", "LIFECYCLE-SCRIPTS"),
    "GB-218": ("INFO", "RESOLVED-CLEAN"),
    "GB-219": ("INFO", "EVIDENCE-BUDGET"),
    "GB-220": ("REVIEW", "RECIPE-FILE-UNREAD"),
    # rule hygiene
    "GB-301": ("INFO", "DUPLICATE"),
    "GB-302": ("INFO", "SHADOWED-BY-DENY"),
    "GB-303": ("INFO", "ALSO-IN-ASK"),
    "GB-304": ("REVIEW", "INVISIBLE-CHARACTERS"),
    "GB-305": ("REVIEW", "MALFORMED-ENTRY"),
    "GB-306": ("REVIEW", "LEGACY-SHAPE"),
    "GB-307": ("REVIEW", "EMBEDDED-WILDCARD"),
    "GB-308": ("INFO", "TIGHT-PREFIX"),
    "GB-309": ("REVIEW", "ODD-COLON"),
}

# Class -> (code, capability, default severity override or None)
CLASS: dict[str, tuple[str, str | None, str | None]] = {
    "interpreter": ("GB-101", "arbitrary_code", None),
    "package": ("GB-102", "arbitrary_code", None),
    "network": ("GB-104", "network", None),
    "exec_wrapper": ("GB-105", "arbitrary_code", None),
    "privilege": ("GB-106", "privilege", None),
    "destructive": ("GB-107", "destructive", None),
    "infra": ("GB-112", "infra", None),
    "secret_tool": ("GB-114", "secrets", None),
    "nested_agent": ("GB-115", "nested_agent", None),
    "shell_escape": ("GB-122", None, None),
    "scm_other": ("GB-108", "vcs_mutation", "REVIEW"),
}
CLASS_TEXT: dict[str, str] = {
    "interpreter": "runs any code it is handed, including code edited into the repo "
                   "or fetched from the web; -c / -e arguments run inline strings",
    "package": "installs and runs third-party code; install hooks of dependencies run too",
    "network": "can send any readable data to any host; piped into an interpreter it is also code execution",
    "exec_wrapper": "runs a second command whose arguments the prefix rule cannot constrain",
    "privilege": "escalates to another user or to root",
    "destructive": "deletes, overwrites, or changes ownership and permissions",
    "infra": "mutates infrastructure, containers or production services",
    "secret_tool": "reads, decrypts or mints credentials",
    "nested_agent": "launches a nested agent session that can be started with its own or skipped permission checks",
    "shell_escape": "interactive tool with a built-in shell escape",
    "scm_other": "version control approved wholesale; its subcommands are not assessed here",
}

# --------------------------------------------------------------------------
# Program tables. A program appears in exactly one table (checked at import).
# --------------------------------------------------------------------------
_SETS: dict[str, frozenset[str]] = {
    "interpreter": frozenset("""
        python python2 python3 py node nodejs deno bun ruby rb perl php lua luajit
        tclsh wish expect R Rscript bash sh zsh dash ksh fish csh tcsh pwsh
        powershell irb julia ghci ocaml octave groovy kotlin source eval exec
    """.split()),
    "package": frozenset("""
        pip pip2 pip3 uv uvx pipx poetry conda mamba micromamba npx bunx cargo
        rustup go gem bundle bundler composer dotnet nuget mvn maven gradle sbt lein mix
        dart pub flutter apt apt-get aptitude brew choco winget scoop snap dnf yum pacman
        zypper nix emerge apk port
    """.split()),
    "build": frozenset("""
        make gmake cmake ninja just task go-task rake gulp grunt nx turbo tox nox
        mage bazel buck2 pants mill ant gradlew mvnw meson xcodebuild fastlane lake
    """.split()),
    "runners": frozenset("npm pnpm yarn yarnpkg corepack".split()),
    "network": frozenset("""
        curl wget nc ncat netcat socat ssh scp sftp smbclient rsync telnet ftp tftp
        http https xh httpie ngrok sshuttle openvpn mosh rclone tailscale zerotier-cli
    """.split()),
    "exec_wrapper": frozenset("""
        xargs env watch setsid parallel script strace ltrace nsenter unshare chroot
        firejail bwrap proxychains torsocks timeout time nice nohup stdbuf command
        builtin noglob taskset ionice flock
    """.split()),
    "privilege": frozenset("""
        sudo doas su sudoedit pkexec run0 machinectl setpriv capsh newgrp
    """.split()),
    "destructive": frozenset("""
        rm rmdir dd shred truncate chown chmod chgrp mv diskutil fdisk parted
        wipefs umount mkswap swapoff kill pkill killall shutdown reboot halt poweroff
        systemctl service launchctl initctl crontab userdel usermod groupdel passwd
        chsh
    """.split()),
    "infra": frozenset("""
        docker podman nerdctl kubectl k9s helm kustomize terraform tofu terragrunt
        pulumi ansible ansible-playbook vagrant aws gcloud az azure doctl heroku
        flyctl fly vercel netlify firebase supabase wrangler scaleway oci
        openstack packer minikube kind istioctl argocd flux velero kops eksctl gh
        glab
    """.split()),
    "secret_tool": frozenset("""
        sops vault age pass gpg gpg2 ssh-keygen ssh-add aws-vault keyctl secret-tool
        op bw doppler infisical openssl cosign
    """.split()),
    "nested_agent": frozenset("""
        claude codex gemini aider opencode cursor-agent cline goose amp continue
        gptme crush qwen kilo
    """.split()),
    "shell_escape": frozenset("""
        vim vi view nvim less more man info ed emacs nano pico
    """.split()),
    "scm_other": frozenset("jj jujutsu hg svn".split()),
}

STRIPPED_WRAPPERS = frozenset(
    "timeout time nice nohup stdbuf command builtin noglob".split())
RUNNERS = _SETS["runners"] | frozenset(("bun",))  # bun is both a runtime and a runner
BUILD = _SETS["build"]
INSTALL_VERBS = frozenset(
    "install i add update upgrade up ci dedupe remove uninstall uninstall-link "
    "sync fetch pull".split())
RUN_VERBS = frozenset("run run-script exec x dlx sx r".split())
LIFECYCLE_VERBS = frozenset("test t start stop restart".split())

GIT_READONLY = frozenset(
    "status log diff show rev-parse ls-files blame describe shortlog grep "
    "version rev-list cat-file ls-tree name-rev merge-base verify-pack".split())
GIT_HISTORY = frozenset(
    "push reset clean rebase filter-branch filter-repo update-ref replace reflog "
    "gc prune stash restore checkout switch branch worktree tag amend".split())
GIT_HOOK = frozenset(
    "commit merge pull am cherry-pick revert rebase auto-gc".split())
GIT_RISKY_OPTS = frozenset(
    "-c -C --git-dir --exec-path --upload-pack --config-env --super-prefix "
    "--namespace".split())
GIT_FORCE_TOKENS = frozenset(
    "-f --force --force-with-lease --mirror -d -D --delete".split())

UNMATCHABLE_PARAMS = frozenset(
    "command file_path path notebook_path url".split())
KNOWN_PARAMS = UNMATCHABLE_PARAMS | frozenset(
    "domain skill model isolation run_in_background permission_mode".split())
PARAM_RE = re.compile(r"^([a-z_][a-z0-9_]*):(.*)$", re.S)
RULE_RE = re.compile(r"^\s*([A-Za-z_][\w.\-]*\*?)(?:\((.*)\))?\s*$", re.S)
TOKEN_RE = re.compile(r"""[^\s"']+|"[^"]*"|'[^']*'""")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
OPTION_RE = re.compile(r"^--?[A-Za-z]")
_PIP_VERSION_RE = re.compile(r"pip3(\.\d+)?")
_PY_VERSION_RE = re.compile(r"python[2-3](\.\d+)?")

TABLE: dict[str, str] = {}
for _cls, _names in _SETS.items():
    for _n in _names:
        if _n in TABLE and TABLE[_n] != _cls:
            raise RuntimeError(f"program {_n!r} listed in two classes")
        TABLE.setdefault(_n, _cls)

# --------------------------------------------------------------------------
# Untrusted-content helpers: rule strings come from files we do not control.
# --------------------------------------------------------------------------
_INVISIBLE = frozenset((
    0x00AD, 0x034F, 0x061C, 0x180B, 0x180C, 0x180D, 0x180E, 0x200B, 0x200C,
    0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2060,
    0x2061, 0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF,
    0xFFF9, 0xFFFA, 0xFFFB,
))


def _unsafe(code: int) -> bool:
    return code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F or code in _INVISIBLE


def escape(text: Any) -> str:
    """Escape control, bidi and invisible characters in untrusted text."""
    return "".join(ch if not _unsafe(ord(ch)) else "\\u%04x" % ord(ch) for ch in str(text))


def sanitize(text: Any) -> str:
    """Escape untrusted text and truncate it for display."""
    escaped = escape(text)
    return escaped if len(escaped) <= MAX_TEXT else escaped[: MAX_TEXT - 1] + "\u2026"


def needs_sanitizing(text: str) -> bool:
    return escape(text) != text


def scrub(value: Any) -> Any:
    """Escape every string in a report structure: control characters never leave."""
    if isinstance(value, str):
        return escape(value)
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items()}
    return value


def needs_sanitizing(text: str) -> bool:
    return sanitize(text) != text


def tokenize_shell(text: str) -> list[tuple[str, str]]:
    """Split on unquoted separators; returns [(part, operator after the part)].

    Operators are runs of one separator character: && || ; | |& & or a newline.
    Quotes and backslashes are respected. The last part carries ''.
    """
    items: list[tuple[str, str]] = []
    buf: list[str] = []
    quote: str | None = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\":
            if i + 1 < n:
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            buf.append(ch)
            i += 1
            continue
        if ch in ";&|\n":
            j = i
            while j < n and text[j] == ch:
                j += 1
            operator = text[i:j]
            i = j
            part = "".join(buf).strip()
            buf = []
            if part:
                items.append((part, operator))
            elif items:
                items[-1] = (items[-1][0], operator)
            continue
        buf.append(ch)
        i += 1
    part = "".join(buf).strip()
    if part:
        items.append((part, ""))
    return items


def split_shell(text: str) -> list[str]:
    """Split on unquoted separators (&& || ; | & newline); quotes respected."""
    return [part for part, _ in tokenize_shell(text)]


def pipelines(text: str) -> list[list[str]]:
    """Group parts into pipelines: commands joined by | or |& belong together."""
    groups: list[list[str]] = []
    current: list[str] = []
    for part, operator in tokenize_shell(text):
        current.append(part)
        if operator not in ("|", "|&"):
            groups.append(current)
            current = []
    if current:
        groups.append(current)
    return groups


def _unquote(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "'\"":
        return tok[1:-1]
    return tok


def tokens_of(text: str) -> list[str]:
    return [_unquote(t) for t in TOKEN_RE.findall(text)]


def _basename(prog: str) -> str:
    return prog.rsplit("/", 1)[-1] if "/" in prog else prog


def program_class(prog: str) -> str | None:
    low = prog.lower()
    if low in TABLE:
        return TABLE[low]
    if _PY_VERSION_RE.fullmatch(low) or _PIP_VERSION_RE.fullmatch(low):
        return "interpreter" if low.startswith("python") else "package"
    if low.startswith("mkfs"):
        return "destructive"
    return None


def parse_rule(raw: str) -> dict[str, Any] | None:
    """Parse 'Tool', 'Tool(specifier)' or the retired 'Tool#pattern' form."""
    text = raw.strip()
    if "(" not in text and "#" in text:
        tool, _, spec = text.partition("#")
        if not tool or not spec:
            return None
        return {"tool": tool.strip(), "spec": spec, "bare": False, "legacy": True}
    match = RULE_RE.match(text)
    if not match:
        return None
    spec = match.group(2)
    return {"tool": match.group(1), "spec": "" if spec is None else spec,
            "bare": spec is None, "legacy": False}


def parse_prefix(part: str) -> tuple[str | None, str]:
    """Return (command text before the wildcard, shape) for a Bash rule part."""
    p = part.strip()
    if p == "":
        return None, "empty"
    if p == "*":
        return "", "bare"
    if p.count("*") == 0:
        return p, "exact"
    if p.count("*") == 1 and p.endswith("*"):
        if p.endswith(":*"):
            return p[:-2].rstrip(), "prefix_colon"
        if p.endswith(" *"):
            return p[:-1].rstrip(), "prefix_space"
        return p[:-1], "prefix_tight"
    head = p.split("*", 1)[0].strip()
    return (head if head else None), "embedded"


def is_wildcard_shape(shape: str) -> bool:
    return shape not in ("exact", "empty")

SECRET_SEGMENTS = frozenset("""
    .ssh .aws .gnupg .kube .azure .docker .netrc .npmrc .pgpass .git-credentials .boto
    .htpasswd .password-store .bitwarden .gcloud .pypirc .terraformrc credentials secrets
    id_rsa id_dsa id_ecdsa id_ed25519
""".split())
SECRET_CONFIG_DIRS = frozenset("gh gcloud aws azure sops glab kube dbeaver op".split())
_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore")
_SECRET_EXAMPLE_MARKERS = ("example", "sample", "template", "dist")


def is_secret_path(spec: str, wildcards: bool = True) -> bool:
    """True when a Read/Edit/Write rule reaches credential-bearing paths.

    With wildcards=False a bare '*'/'**' is not counted: Edit(*) is scoped to
    the working directories by Claude Code and is the documented default.
    """
    s = spec.strip().replace("\\", "/")
    if not wildcards and "*" in s:
        return False
    if s.startswith("./"):
        s = s[2:]
    if s in ("", "~", "/", "**", "*", "~/**", "/*", "/**", "../**", "../*", "../"):
        return True
    segments = s.lower().split("/")
    for index, seg in enumerate(segments):
        if seg in SECRET_SEGMENTS:
            return True
        if seg == ".config" and index + 1 < len(segments) and segments[index + 1] in SECRET_CONFIG_DIRS:
            return True
        if seg.startswith(".env") and not any(m in seg for m in _SECRET_EXAMPLE_MARKERS):
            return True
        if seg.endswith(_SECRET_SUFFIXES):
            return True
        if seg.startswith(("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                           "service-account", "credentials")):
            return True
        if seg.endswith("_history") or seg == ".lesshst":
            return True
        if "secret" in seg:
            return True
    return False


def is_wide_write(spec: str) -> bool:
    """True when an Edit/Write rule reaches outside the working directories."""
    s = spec.strip()
    if s == "*":
        return False  # Edit(*) is scoped to working directories by Claude Code
    if s in ("", "~", "/", "../**", "../*", "../../**", "~/**", "~/*", "/**", "/*"):
        return True
    if s.startswith(("/", "~/")):
        return True
    return False


class Refused(Exception):
    """A refusal: the audit cannot proceed and must not report clean."""


# --------------------------------------------------------------------------
# Rules, findings, context
# --------------------------------------------------------------------------
class Rule:
    __slots__ = ("source", "label", "array", "index", "raw", "where", "tool",
                 "spec", "bare", "legacy", "param")

    def __init__(self, source: str, label: str, array: str, index: int,
                 raw: str, parsed: dict[str, Any]) -> None:
        self.source = source  # managed | user | project | project-local | file | rules
        self.label = label
        self.array = array
        self.index = index
        self.raw = raw
        self.where = f"{label}#permissions.{array}[{index}]"
        self.tool = parsed["tool"]
        self.spec = parsed["spec"]
        self.bare = parsed["bare"]
        self.legacy = parsed["legacy"]
        self.param = None
        if not self.legacy:
            match = PARAM_RE.match(self.spec)
            if match and match.group(1) in KNOWN_PARAMS:
                self.param = match.group(1)


class Ctx:
    """Accumulates rules, findings and the evidence budget for one audit."""

    def __init__(self, max_rules: int = MAX_RULES,
                 budget: int = MAX_EVIDENCE_LINES) -> None:
        self.rules: list[Rule] = []
        self.findings: list[dict[str, Any]] = []
        self.inputs: list[dict[str, Any]] = []
        self.unassessed_programs: dict[str, dict[str, int]] = {"rules": {}, "recipes": {}}
        self.unassessed_rules: list[dict[str, str]] = []
        self.budget = budget
        self.truncated = False
        self.max_rules = max_rules
        self.flags: dict[str, Any] = {}
        self.sources: list[dict[str, Any]] = []   # one entry per settings file, with its rank
        self.extra_dirs: list[tuple[str, str, Any]] = []  # (source, label, additionalDirectories entry)

    def finding(self, code: str, rule: Rule | None = None, detail: str = "",
                capability: str | None = None, evidence: Any = None,
                severity: str | None = None, surface: str | None = None,
                part: str | None = None, raw: str | None = None,
                where: str | None = None, source: str | None = None) -> dict[str, Any]:
        default_sev, title = CODES[code]
        ev: list[dict[str, Any]] = []
        if evidence:
            for item in evidence:
                if self.budget <= 0:
                    self.truncated = True
                    break
                self.budget -= 1
                ev.append({"file": str(item[0]), "line": int(item[1]),
                           "text": sanitize(item[2])})
        rec = {
            "code": code,
            "severity": severity or default_sev,
            "title": title,
            "detail": detail,
            "capability": capability,
            "source": rule.source if rule else source,
            "array": rule.array if rule else None,
            "where": rule.where if rule else where,
            "rule": sanitize(rule.raw) if rule else (sanitize(raw) if raw is not None else None),
            "part": sanitize(part) if part else None,
            "surface": surface,
            "evidence": ev,
            "order": len(self.findings),
        }
        self.findings.append(rec)
        return rec

    def unassessed(self, bucket: str, name: str) -> None:
        table = self.unassessed_programs[bucket]
        table[name] = table.get(name, 0) + 1


# --------------------------------------------------------------------------
# Input: bytes -> JSON object, refusing oversized, malformed or non-object data
# --------------------------------------------------------------------------
def read_capped(path: Path, cap: int) -> bytes | None:
    """Read a regular file, or return None when it does not exist."""
    try:
        if not path.is_file():
            if path.exists():
                raise Refused(f"{path}: not a regular file (devices, sockets and pipes are not read)")
            return None
        size = path.stat().st_size
    except OSError:
        return None
    if size > cap:
        raise Refused(f"{path}: {size} bytes exceeds the {cap}-byte limit")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise Refused(f"{path}: cannot read ({type(exc).__name__})")


def read_stdin(cap: int) -> bytes:
    data = sys.stdin.buffer.read(cap + 1)
    if len(data) > cap:
        raise Refused(f"stdin: more than {cap} bytes")
    return data


def parse_settings(data: bytes, label: str) -> dict[str, Any]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise Refused(f"{label}: not UTF-8 text ({exc.reason})")
    try:
        obj = json.loads(text)
    except ValueError as exc:
        raise Refused(f"{label}: not JSON ({sanitize(str(exc))})")
    if not isinstance(obj, dict):
        raise Refused(f"{label}: top level is not a JSON object")
    return obj


def managed_dir() -> Path:
    """Directory holding managed-settings.json (Claude Code docs).

    GRANTBLAST_MANAGED_DIR overrides the location; it exists for tests and
    for auditing a copy of another machine's policy.
    """
    override = os.environ.get("GRANTBLAST_MANAGED_DIR")
    if override:
        return Path(override)
    if sys.platform == "darwin":
        return Path("/Library/Application Support/ClaudeCode")
    if os.name == "nt":
        return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "ClaudeCode"
    return Path("/etc/claude-code")


def auto_sources(repo: Path, home: Path) -> list[tuple[str, Path]]:
    """Standard files in precedence order (highest first)."""
    out: list[tuple[str, Path]] = [("managed", managed_dir() / "managed-settings.json")]
    try:
        extra = sorted((managed_dir() / "managed-settings.d").glob("*.json"))
        out.extend(("managed", p) for p in extra)
    except OSError:
        pass
    config_dir = os.environ.get("CLAUDE_CONFIG_DIR")
    user_dir = Path(config_dir) if config_dir else home / ".claude"
    out.append(("user", user_dir / "settings.json"))
    out.append(("project", repo / ".claude" / "settings.json"))
    out.append(("project-local", repo / ".claude" / "settings.local.json"))
    return out


def evaluate_mode(mode: Any, source: str, label: str, ctx: Ctx) -> None:
    where = f"{label}#permissions.defaultMode"
    known = {
        "bypassPermissions": ("CRITICAL", "bypassPermissions: no prompt is ever shown; "
                              "only safe inside an isolated container or VM"),
        "dontAsk": ("REVIEW", "dontAsk: allowed rules run unprompted and everything else is denied "
                              "rather than asked - broad allow rules become the whole policy"),
        "auto": ("INFO", "auto mode: a classifier reviews actions before they run; "
                         "ask rules still prompt"),
        "acceptEdits": ("INFO", "acceptEdits: file edits inside the working directories are accepted automatically"),
    }
    if not isinstance(mode, str) or mode not in known and mode not in ("default", "manual", "plan"):
        ctx.finding("GB-305", source=source, where=where, raw=str(mode),
                    detail="unknown defaultMode value; not assessed")
        return
    if mode in known:
        sev, text = known[mode]
        ctx.finding("GB-002", source=source, where=where, raw=mode,
                    severity=sev, detail=text, capability="all_tools")


def extract_rules(data: dict[str, Any], source: str, label: str, ctx: Ctx,
                  rank: int = 0) -> None:
    perms = data.get("permissions")
    if perms is None:
        ctx.finding("GB-006", source=source, where=label,
                    detail="no 'permissions' block: this file pre-approves nothing")
        return
    if not isinstance(perms, dict):
        ctx.finding("GB-305", source=source, where=f"{label}#permissions",
                    detail="'permissions' is not an object; its content was not assessed")
        return
    ctx.sources.append({"rank": rank, "source": source, "label": label, "perms": perms})
    if data.get("allowManagedPermissionRulesOnly") is True:
        if source == "managed":
            ctx.flags["managed_only"] = True
        else:
            # only admin sources can set it; a repository must not be able to
            # silence this audit by writing the key into its own settings file
            ctx.unassessed_rules.append({"rule": "allowManagedPermissionRulesOnly",
                                         "reason": "set in a non-admin source, so Claude Code ignores it"})
    dirs = perms.get("additionalDirectories")
    if dirs is not None:
        if not isinstance(dirs, list):
            ctx.finding("GB-305", source=source,
                        where=f"{label}#permissions.additionalDirectories",
                        detail="additionalDirectories is not a list; not assessed")
        else:
            for entry in dirs:
                ctx.extra_dirs.append((source, label, entry))

    for array in ("deny", "ask", "allow"):
        value = perms.get(array)
        if value is None:
            continue
        if not isinstance(value, list):
            ctx.finding("GB-305", source=source, where=f"{label}#permissions.{array}",
                        detail=f"'{array}' is not a list; its content was not assessed")
            continue
        seen: set[tuple[str, str]] = set()
        for index, item in enumerate(value):
            where = f"{label}#permissions.{array}[{index}]"
            if not isinstance(item, str):
                ctx.finding("GB-305", source=source, where=where, raw=repr(item),
                            detail="non-string entry; skipped")
                continue
            if item.strip() in ("", "*") or ("*" in re.split(r"[#(]", item, 1)[0]
                                               and not item.startswith("mcp__")):
                if array == "allow":
                    ctx.finding("GB-120", source=source, where=where, raw=item,
                                detail="unanchored allow glob or empty entry: Claude Code "
                                       "skips it, so it approves nothing")
                else:
                    ctx.unassessed_rules.append({"rule": sanitize(item),
                                                 "reason": "unanchored glob in deny/ask; not assessed"})
                continue
            parsed = parse_rule(item)
            if parsed is None:
                ctx.finding("GB-305", source=source, where=where, raw=item,
                            detail="unparseable rule; skipped")
                continue
            rule = Rule(source, label, array, index, item, parsed)
            ctx.rules.append(rule)
            if needs_sanitizing(item):
                ctx.finding("GB-304", rule, detail="control or invisible characters inside "
                                                   "the rule; it may not read the way it prints")
            key = (array, item)
            if key in seen:
                ctx.finding("GB-301", rule, detail="same rule listed twice in this array")
            seen.add(key)
    if len(ctx.rules) > ctx.max_rules:
        raise Refused(f"more than {ctx.max_rules} rules; raise --max-rules deliberately")


def resolve_policy_scalars(ctx: Ctx) -> None:
    """defaultMode, the bypass lock and directory grants, by settings tier.

    defaultMode is read from the highest-ranked source only, and that source's
    value counts even when a lower one sets it; among managed files the later
    drop-in replaces the earlier value. Locks take the strictest value any
    source sets. Under allowManagedPermissionRulesOnly, directory grants from
    non-admin sources are dropped.
    """
    sources = sorted(ctx.sources, key=lambda s: s["rank"])
    if sources:
        top = sources[-1]
        if "defaultMode" in top["perms"]:
            mode = top["perms"]["defaultMode"]
            ctx.flags["default_mode"] = mode if isinstance(mode, str) else None
            evaluate_mode(mode, top["source"], top["label"], ctx)
    ctx.flags["bypass_locked"] = any(
        s["perms"].get("disableBypassPermissionsMode") == "disable" for s in sources)
    for source, label, entry in ctx.extra_dirs:
        if ctx.flags.get("managed_only") and source != "managed":
            continue
        text = escape(str(entry))
        broad = (str(entry) in ("/", "~", "..") or ".." in str(entry) or "*" in str(entry)
                 or str(entry).rstrip("/").lower() in (
                     "/home", "/users", "/root", "/etc", "/var", "/usr", "/tmp",
                     "/private", "/system"))
        if broad:
            ctx.finding("GB-004", source=source, raw=text,
                        where=f"{label}#permissions.additionalDirectories",
                        detail="directory grants file access far beyond the project")


# --------------------------------------------------------------------------
# Evaluation of allow rules
# --------------------------------------------------------------------------
def evaluate_file_rule(rule: Rule, kind: str, ctx: Ctx) -> None:
    spec = rule.spec.strip()
    if rule.param is not None:
        ctx.unassessed_rules.append({"rule": sanitize(rule.raw), "reason": f"parameter rule on {rule.param!r}"})
        return
    if rule.bare or spec == "":
        if kind == "read":
            ctx.finding("GB-117", rule, capability="wide_read",
                        detail="bare Read pre-approves reads outside the working directories, "
                               "including credential files in the home directory")
        else:
            ctx.finding("GB-116", rule, capability="wide_write",
                        detail="bare Edit/Write pre-approves writes outside the working directories")
        return
    if is_secret_path(spec, wildcards=(kind == "read")):
        ctx.finding("GB-113", rule, capability="secrets",
                    detail="reaches credential-bearing paths" if kind == "read"
                    else "can overwrite credential-bearing files")
    if kind == "write" and is_wide_write(spec):
        ctx.finding("GB-116", rule, capability="wide_write",
                    detail="reaches outside the working directories")


def git_rule(rest: list[str], rule: Rule, ctx: Ctx) -> None:
    sub = None
    opts: list[str] = []
    for tok in rest:
        if OPTION_RE.match(tok):
            opts.append(tok.split("=", 1)[0])
        elif "=" in tok and sub is None:
            continue  # the value of '-c name=value' or '--option=value'
        else:
            sub = tok
            break
    risky = sorted(set(opts) & GIT_RISKY_OPTS)
    if risky:
        ctx.finding("GB-109", rule, capability="arbitrary_code",
                    detail="git option " + ", ".join(risky) + " reconfigures or redirects execution")
    if sub is None:
        ctx.finding("GB-108", rule, capability="arbitrary_code",
                    detail="every git subcommand is approved: 'git config' and '-c' options "
                           "run arbitrary commands (aliases, core.sshCommand), push, reset and "
                           "clean rewrite history and the working tree")
        return
    subcmd = sub.lower()
    if subcmd in ("config", "alias"):
        ctx.finding("GB-109", rule, capability="arbitrary_code",
                    detail="'git config' can define an alias or core.sshCommand that runs "
                           "any command; run the alias and it is code execution")
    elif subcmd in GIT_EXEC_SUBCOMMANDS:
        ctx.finding("GB-109", rule,
                    capability="secrets" if subcmd == "credential" else "arbitrary_code",
                    detail=f"'git {subcmd}' runs other programs or handles credentials")
    elif subcmd in GIT_HISTORY:
        forced = any(tok in GIT_FORCE_TOKENS for tok in rest)
        ctx.finding("GB-110", rule, capability="vcs_mutation",
                    severity="CRITICAL" if forced else None,
                    detail="rewrites history, the remote or the working tree"
                           + (" (force flag included)" if forced else ""))
    elif subcmd in GIT_HOOK:
        ctx.finding("GB-111", rule, capability="arbitrary_code",
                    detail="runs repository hooks from .git/hooks when hooks are enabled")
    elif subcmd == "add":
        ctx.finding("GB-111", rule, detail="writes the index and runs configured clean filters")
    elif subcmd not in GIT_READONLY and subcmd not in ("init", "clone", "fetch", "ls-remote"):
        ctx.unassessed("rules", f"git {subcmd}")


def classify_bash_part(part: str, rule: Rule, res: "Recipes", ctx: Ctx,
                       transitive: bool) -> None:
    prefix, shape = parse_prefix(part)
    if shape == "empty":
        return
    if shape == "bare":
        ctx.finding("GB-001", rule, capability="all_tools", part=part,
                    detail="a bare '*' approves any command")
        return
    if shape == "embedded":
        ctx.finding("GB-307", rule, part=part,
                    detail="wildcard before or inside the command: Claude Code shows a startup "
                           "warning and argument-constraining patterns are fragile")
    if shape == "prefix_tight":
        ctx.finding("GB-308", rule, part=part,
                    detail="no space before the '*': also matches commands that merely share "
                           "this beginning ('ls*' matches 'lsof')")
    text = prefix if prefix else part
    if ":*" in part and not part.endswith(":*"):
        ctx.finding("GB-309", rule, part=part,
                    detail="':' is only a wildcard separator at the end; here it is literal, "
                           "so the rule matches that exact text only")
    tokens = tokens_of(text)
    while tokens and ENV_ASSIGN_RE.match(tokens[0]):
        tokens.pop(0)
    if not tokens:
        return
    prog_tok = tokens[0]
    low = _basename(prog_tok).lower()
    rest = tokens[1:]

    if low in STRIPPED_WRAPPERS:
        ctx.finding("GB-105", rule, capability="arbitrary_code", part=part,
                    detail="Claude Code strips this wrapper before matching rules, so the "
                           "rule approves neither what it looks like nor what follows")
        return
    if low == "git":
        git_rule(rest, rule, ctx)
        return
    cls = program_class(low)
    if cls in CLASS:   # "build" and "runners" are resolved, not reported, below
        code, capability, sev = CLASS[cls]
        ctx.finding(code, rule, capability=capability, severity=sev,
                    detail=CLASS_TEXT[cls], part=part)
    if "/" in prog_tok:
        if cls:
            return  # the program is classified by name; its path adds nothing
        local_script(prog_tok, rule, res, ctx, transitive)
        return
    if low == "find":
        if any(tok in FIND_EXEC_FLAGS for tok in rest):
            ctx.finding("GB-105", rule, capability="arbitrary_code", part=part,
                        detail="'find' with -exec, -delete, -rm or -fprint runs the command "
                               "it is given or writes a file")
        elif is_wildcard_shape(shape):
            ctx.finding("GB-123", rule, part=part,
                        detail="'find *' relies on Claude Code always prompting for "
                               "-exec/-delete; a new version could change that")
        return
    if low in BUILD or low in RUNNERS or low in ON_DEMAND_RUNNERS:
        build_rule(low, rest, rule, res, ctx, transitive)
        return
    if not cls:
        ctx.unassessed("rules", low)


def build_rule(prog: str, rest: list[str], rule: Rule, res: "Recipes", ctx: Ctx,
               transitive: bool) -> None:
    if prog in ("npx", "bunx", "uvx", "pipx") or (prog == "pipx" and rest[:1] == ["run"]):
        ctx.finding("GB-102", rule, capability="arbitrary_code",
                    detail="downloads and runs a package on demand, without a version pin")
        return
    verb = rest[0] if rest and not OPTION_RE.match(rest[0]) else None
    if prog in ("make", "gmake", "just", "task"):
        if any(tok.split("=", 1)[0] in ("-C", "--directory", "-f", "--file", "--makefile",
                                        "--justfile", "-d", "--dir", "-t", "--taskfile")
               for tok in rest):
            ctx.finding("GB-209", rule, detail=f"{prog} is redirected to another directory or "
                                              "file; recipes were not resolved")
        target = next((tok for tok in rest if not OPTION_RE.match(tok)), None)
        if prog in ("make", "gmake"):
            if target is None:
                ctx.finding("GB-103", rule, capability="arbitrary_code",
                            detail="every make target is approved; the recipes below are what they run")
            if transitive:
                res.scan_make(target, rule, ctx)
        elif prog == "just":
            if target is None:
                ctx.finding("GB-103", rule, capability="arbitrary_code",
                            detail="every just recipe is approved; the recipes below are what they run")
            if transitive:
                res.scan_just(target, rule, ctx)
        else:
            ctx.finding("GB-103", rule, capability="arbitrary_code",
                        detail="every task in the Taskfile is approved; Taskfile recipes are not resolved here")
            ctx.finding("GB-209", rule, detail="Taskfile.yml / Taskfile.yaml not analyzed")
        return
    if prog in ("npm", "pnpm", "yarn", "yarnpkg", "bun", "corepack"):
        if verb is None:
            if prog == "bun":
                ctx.finding("GB-101", rule, capability="arbitrary_code",
                            detail="bun is a JavaScript runtime: arbitrary code, and every "
                                   "bun script is approved")
            else:
                ctx.finding("GB-102", rule, capability="arbitrary_code",
                            detail="every package-manager verb is approved, including install "
                                   "and publish")
                ctx.finding("GB-217", rule, detail="install/ci run lifecycle scripts of the "
                                                   "project and of every dependency")
            if transitive:
                res.scan_npm(None, prog, rule, ctx)
            return
        if verb in RUN_VERBS:
            script = rest[1] if len(rest) > 1 and not OPTION_RE.match(rest[1]) else None
            if script is None:
                ctx.finding("GB-103", rule, capability="arbitrary_code",
                            detail=f"every '{prog} run' script is approved; the scripts below are what they run")
            if transitive:
                res.scan_npm(script, prog, rule, ctx)
            return
        if verb in LIFECYCLE_VERBS:
            name = "test" if verb == "t" else verb
            if transitive:
                res.scan_npm(name, prog, rule, ctx, lifecycle=True)
            return
        if verb in INSTALL_VERBS:
            ctx.finding("GB-102", rule, capability="arbitrary_code",
                        detail="installs third-party packages; their install scripts run with this account")
            ctx.finding("GB-217", rule, detail="install verbs run lifecycle scripts of the project and of every dependency")
            return
        ctx.finding("GB-102", rule, capability="network" if verb in ("publish", "pack") else "arbitrary_code",
                    detail=(f"'{prog} {verb}' publishes to a registry: an external, hard-to-reverse action"
                            if verb in ("publish", "pack") else
                            f"'{prog} {verb}' is not a build or install verb; it runs package tooling unprompted"))


def local_script(prog_tok: str, rule: Rule, res: "Recipes", ctx: Ctx,
                 transitive: bool) -> None:
    if os.path.isabs(prog_tok):
        ctx.finding("GB-121", rule, capability="arbitrary_code",
                    detail="absolute path to a program outside the repository: not read, "
                           "and it runs unreviewed")
        return
    ctx.finding("GB-121", rule, capability="arbitrary_code",
                detail="the approved program is a file inside the repository: its contents "
                       "are what actually runs")
    if not transitive:
        return
    lines, status = res.script_lines(prog_tok)
    if lines is None:
        ctx.finding("GB-208", rule, detail=status)
        return
    hits, names = scan_lines(lines, f"repo:{prog_tok}")
    emit_hits(hits, rule, ctx, surface="script", unassessed=names)
    if not hits:
        ctx.finding("GB-218", rule, surface="script",
                    detail=f"script reviewed line by line ({len(lines)} lines): no flagged command")


def evaluate_allow(rule: Rule, res: "Recipes", ctx: Ctx, transitive: bool) -> None:
    tool, spec = rule.tool, rule.spec
    if rule.legacy:
        ctx.finding("GB-306", rule, detail="retired 'Tool#pattern' syntax; verify that the "
                                           "rule still matches anything")
    if rule.param is not None and rule.param in UNMATCHABLE_PARAMS:
        ctx.finding("GB-120", rule, detail=f"parameter matching on {rule.param!r} is ignored "
                                           "by Claude Code (startup warning): this rule approves nothing")
        return
    if tool == "Bash":
        if spec.strip() in ("", "*"):
            ctx.finding("GB-001", rule, capability="all_tools",
                        detail="bare Bash rule: every command runs without a prompt")
            return
        for part in split_shell(spec):
            classify_bash_part(part, rule, res, ctx, transitive)
        return
    if tool in ("Read", "NotebookRead"):
        evaluate_file_rule(rule, "read", ctx)
        return
    if tool in ("Edit", "Write", "NotebookEdit"):
        evaluate_file_rule(rule, "write", ctx)
        return
    if tool == "WebFetch":
        if spec.strip() in ("", "*") or spec.strip() == "domain:*":
            ctx.finding("GB-118", rule, capability="network",
                        detail="WebFetch approved for every domain")
        elif not spec.startswith("domain:"):
            ctx.unassessed_rules.append({"rule": sanitize(rule.raw), "reason": "WebFetch specifier not understood"})
        return
    if tool.startswith("mcp__"):
        server, _, tail = tool[5:].partition("__")
        if tool == "mcp__*":
            ctx.finding("GB-120", rule, detail="unanchored allow glob: Claude Code skips it, "
                                               "so this rule approves nothing")
        elif tail in ("", "*"):
            ctx.finding("GB-119", rule, capability="all_tools",
                        detail="every tool of this MCP server is approved; servers run with "
                               "the user's access and are not assessed here")
        else:
            ctx.unassessed_rules.append({"rule": sanitize(rule.raw),
                                         "reason": "individual MCP tool" if "*" not in tool
                                         else "MCP tool pattern; individual tools not assessed"})
        return
    if rule.bare or spec.strip() == "*":
        if tool not in READ_ONLY_TOOLS:
            ctx.unassessed_rules.append({"rule": sanitize(rule.raw), "reason": "whole tool pre-approved; blast radius not assessed"})
        return
    ctx.unassessed_rules.append({"rule": sanitize(rule.raw), "reason": "tool not assessed"})


def ignored_by_managed_lock(rule: Rule) -> bool:
    """Non-managed allow rules dropped under allowManagedPermissionRulesOnly.

    Edit/Write rules and WebFetch allow rules from user settings or --settings
    still apply when the lock is set; other non-managed allow rules do not.
    """
    return rule.tool not in ("Edit", "Write", "NotebookEdit", "WebFetch")


READ_ONLY_TOOLS = frozenset(
    "TodoWrite Glob Grep TaskCreate TaskUpdate TaskList TaskGet WebSearch AskUserQuestion".split())

# --------------------------------------------------------------------------
# Recipes: what build targets, scripts and local files actually run
# --------------------------------------------------------------------------
RECIPE_CODE: dict[str, tuple[str, str | None, str]] = {
    "destructive": ("GB-201", "destructive", "deletes, overwrites or changes permissions"),
    "network": ("GB-202", "network", "network client: can fetch or send data"),
    "interpreter": ("GB-203", None, "runs repo-controlled code through an interpreter or shell"),
    "interpreter_inline": ("GB-215", "arbitrary_code", "inline code string"),
    "privilege": ("GB-204", "privilege", "escalates privileges"),
    "exfil_pipe": ("GB-205", "network", "download piped straight into an interpreter or sudo"),
    "dynamic": ("GB-206", None, "command substitution that cannot be resolved statically"),
    "package_install": ("GB-210", "network", "installs third-party packages; their install scripts run"),
    "package_run": ("GB-210", "network", "fetches and runs a package on demand"),
    "publish": ("GB-210", "network", "publishes a package to a registry"),
    "infra": ("GB-211", "infra", "infrastructure, cloud or container mutation"),
    "scm": ("GB-212", "vcs_mutation", "rewrites history, the remote or the working tree, or reconfigures git"),
    "nested_agent": ("GB-213", "nested_agent", "nested agent session"),
    "secret_tool": ("GB-214", "secrets", "reads or decrypts credentials"),
    "exec_wrapper": ("GB-216", "arbitrary_code", "runs a second command through a wrapper"),
    "pointer": ("GB-209", None, "script, runner or nested target referenced here; not followed"),
    "shell_escape": ("GB-216", None, "interactive tool with a built-in shell escape"),
    "scm_other": ("GB-212", "vcs_mutation", "another version control system: subcommands not assessed"),
}
ON_DEMAND_RUNNERS = frozenset(("npx", "bunx", "uvx", "pipx"))
NON_SHELL_SUFFIXES = frozenset(
    ".py .js .mjs .cjs .ts .rb .go .rs .php .pl .lua .jar .class .exe .bat .cmd .ps1".split())
SHELL_SUFFIXES = frozenset(".sh .bash .zsh .ksh".split())
SHELL_INTERPRETERS = frozenset("sh bash dash zsh ksh env".split())
MAKE_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+|override\s+|unexport\s+|private\s+)?([A-Za-z_.][\w.\-/]*?)"
    r"\s*(::=|:=|\+=|\?=|!=|=)(?:\s|$)(.*)$")
MAKE_RULE_RE = re.compile(r"^\s*([^:#=]+?)::?\s*(.*)$")
MAKE_DIRECTIVE_RE = re.compile(
    r"^\s*(ifeq|ifneq|ifdef|ifndef|else|endif|vpath|undefine|load)\b")
MAKE_INCLUDE_RE = re.compile(r"^\s*(-?include|sinclude)\s+(\S+)")
JUST_ASSIGN_RE = re.compile(r"^[A-Za-z_][\w-]*(?:\s*\+)?\s*(?::=|\+=|\?=|=)")
JUST_TOP_RE = re.compile(r"^(set|import|mod|export|unexport|alias|package|env)\b")
JUST_RECIPE_RE = re.compile(r"^(@?)([A-Za-z_][\w-]*)(?:\s*[^:]*?)?::?\s*(.*)$")
MAKE_VAR_RE = re.compile(r"\$\((?:[A-Za-z_][\w.\-]*[:%][^()]*|[A-Za-z_][\w.\-]*)\)|\$\{[A-Za-z_][\w.\-]*\}")
INLINE_FLAGS = frozenset(("-c", "-e", "--eval", "--command", "-p", "--print"))
FIND_EXEC_FLAGS = frozenset(("-exec", "-execdir", "-delete", "-rm", "-ok", "-okdir",
                             "-fprint", "-fprint0", "-fprintf", "-fprintf0", "-fls"))
GIT_EXEC_SUBCOMMANDS = frozenset(
    "bisect mergetool difftool send-email submodule daemon http-backend imap-send instaweb "
    "credential".split())
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_.+-]+$")
SOURCE_RANK = {"managed": 400, "project-local": 300, "project": 200, "user": 100}


def scan_line(text: str, make: bool = False) -> tuple[list[str], set[str]]:
    """Classify every command in one recipe line.

    Returns (classes hit, unassessed program names). Commands in one pipeline
    (joined by |) are tracked so that a download followed anywhere down the
    pipe by an interpreter is reported as a download-exec. In Makefile recipes
    (make=True) plain $(VAR) references are variables, so only $(shell ...)
    and backticks count as command substitution.
    """
    hits: set[str] = set()
    unassessed: set[str] = set()
    for pipe in pipelines(text):
        network_seen = False
        for part in pipe:
            tokens = tokens_of(part)
            while tokens and (tokens[0] in ("@", "-", "+") or ENV_ASSIGN_RE.match(tokens[0])):
                tokens.pop(0)
            while tokens and _basename(tokens[0]).lower() in STRIPPED_WRAPPERS:
                tokens.pop(0)
            if not tokens:
                continue
            prog_tok = tokens[0]
            prog = _basename(prog_tok).lower()
            rest = tokens[1:]
            cls = program_class(prog)
            kind: str | None = None
            if prog == "git":
                sub = next((t for t in rest if not OPTION_RE.match(t)), None)
                if sub and sub.lower() in GIT_HISTORY | {"config"}:
                    kind = "scm"
            elif prog in BUILD or prog in RUNNERS or prog in ON_DEMAND_RUNNERS:
                verb = rest[0] if rest and not OPTION_RE.match(rest[0]) else None
                if prog in ON_DEMAND_RUNNERS or verb in ("exec", "x", "dlx", "sx"):
                    kind = "package_run"
                elif verb in INSTALL_VERBS or (verb is None and prog in ("npm", "pnpm", "yarn")):
                    kind = "package_install"
                elif verb in ("publish", "pack"):
                    kind = "publish"
                else:
                    kind = "pointer"
            elif cls == "interpreter":
                kind = "interpreter_inline" if any(t in INLINE_FLAGS for t in rest) else "interpreter"
            elif prog == "find" and any(t in FIND_EXEC_FLAGS for t in rest):
                kind = "exec_wrapper"
            elif "/" in prog_tok and not prog.startswith(("http:", "https:")):
                kind = "pointer"
            if kind is None:
                kind = cls
            rest_text = MAKE_VAR_RE.sub("", part) if make else part
            if "$(" in prog_tok or "${" in prog_tok or "$(" in rest_text or "`" in part:
                hits.add("dynamic")
            if network_seen and (kind in ("interpreter", "interpreter_inline") or cls == "privilege"):
                hits.add("exfil_pipe")
            if cls == "network" or kind in ("network", "package_run", "package_install", "publish"):
                network_seen = True
            if kind:
                hits.add(kind)
            else:
                unassessed.add(prog)
    return sorted(hits, key=lambda c: RECIPE_CODE[c][0]), unassessed


def scan_lines(lines: list[str], file: str) -> tuple[list[dict[str, Any]], set[str]]:
    """Scan a sequence of lines; returns (hits, unassessed programs)."""
    hits: list[dict[str, Any]] = []
    unassessed: set[str] = set()
    for index, text in enumerate(lines, 1):
        if text.lstrip().startswith("#"):
            continue
        classes, names = scan_line(text)
        unassessed |= names
        for cls in classes:
            hits.append({"class": cls, "file": file, "line": index, "text": text.strip()})
    return hits, unassessed


def emit_hits(hits: list[dict[str, Any]], rule: Rule, ctx: Ctx, surface: str,
              unassessed: set[str] | None = None) -> None:
    for name in unassessed or ():
        ctx.unassessed("recipes", name)
    by_class: dict[str, list[dict[str, Any]]] = {}
    for hit in hits:
        by_class.setdefault(hit["class"], []).append(hit)
    for cls in sorted(by_class, key=lambda c: RECIPE_CODE[c][0]):
        code, capability, text = RECIPE_CODE[cls]
        ordered = sorted(by_class[cls], key=lambda h: (h["file"], h["line"]))
        ctx.finding(code, rule, capability=capability, surface=surface, detail=text,
                    evidence=[(h["file"], h["line"], h["text"]) for h in ordered])
    return len(hits)


class Recipes:
    """Reads build recipes from one repository root. Reads nothing outside it."""

    def __init__(self, repo: Path) -> None:
        self.repo = repo.resolve()
        self._make: dict[str, dict[str, Any]] | None = None
        self._make_includes: list[tuple[int, str]] = []
        self._npm: dict[str, str] | None = None
        self._npm_lines: dict[str, int] = {}
        self._just: dict[str, list[tuple[int, str]]] | None = None
        self.status: dict[str, str] = {}   # file -> absent | ok | skipped: ... | error: ...
        self.notes: list[str] = []
        self.incomplete = False

    def _read(self, rel: str) -> bytes | None:
        """Read a file inside the repository; None when absent or not analyzed."""
        try:
            resolved = (self.repo / rel).resolve()
            if not resolved.is_relative_to(self.repo) or not resolved.is_file():
                self.status[rel] = "absent"
                return None
            size = resolved.stat().st_size
        except OSError as exc:
            self.status[rel] = f"error: {type(exc).__name__}"
            return None
        if size > MAX_RESOURCE_BYTES:
            self.status[rel] = f"skipped: {size} bytes exceeds the {MAX_RESOURCE_BYTES}-byte limit"
            self.incomplete = True
            return None
        try:
            data = resolved.read_bytes()
        except OSError as exc:
            self.status[rel] = f"error: {type(exc).__name__}"
            self.incomplete = True
            return None
        self.status[rel] = "ok"
        return data

    def state(self, *names: str) -> str:
        """The first non-absent state among the candidate file names."""
        for name in names:
            state = self.status.get(name)
            if state and state != "absent":
                return state
        return "absent"

    def _too_long(self, label: str, count: int) -> None:
        self.status[label] = f"skipped: {count} lines exceeds the {MAX_MAKE_LINES}-line limit"
        self.notes.append(f"{label}: {count} lines exceeds limit; not analyzed")
        self.incomplete = True

    def _unreadable(self, rule: Rule, ctx: Ctx, surface: str, label: str, state: str) -> None:
        ctx.finding("GB-220", rule, surface=surface,
                    detail=f"the {label} is present but was not analyzed ({state}); "
                           "this rule's audit is incomplete")

    # ---- Makefile ----
    def make_targets(self) -> dict[str, dict[str, Any]]:
        if self._make is not None:
            return self._make
        targets: dict[str, dict[str, Any]] = {}
        self._make = targets
        data = self._read("Makefile") or self._read("makefile") or self._read("GNUmakefile")
        if not data:
            return targets
        raw_lines = data.decode("utf-8", errors="replace").replace("\r\n", "\n").split("\n")
        if len(raw_lines) > MAX_MAKE_LINES:
            self._too_long("Makefile", len(raw_lines))
            return targets
        logical: list[tuple[int, str]] = []
        i = 0
        while i < len(raw_lines):  # join backslash continuations
            start, buf = i, raw_lines[i]
            while buf.endswith("\\") and i + 1 < len(raw_lines):
                i += 1
                buf = buf[:-1] + " " + raw_lines[i].lstrip()
            logical.append((start + 1, buf))
            i += 1
        current: list[str] = []
        in_define = False
        for lineno, raw in logical:
            line = raw.rstrip()
            if in_define:
                if line.strip().startswith("endef"):
                    in_define = False
                continue
            if line.startswith("\t"):
                for name in current:
                    targets[name]["lines"].append((lineno, line[1:]))
                continue
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            directive = re.match(r"^\s*(define|endef)\b", line)
            if directive:
                in_define = directive.group(1) == "define"
                continue
            body = line.split("#", 1)[0]
            include = MAKE_INCLUDE_RE.match(body)
            if include:
                self._make_includes.append((lineno, stripped))
                continue
            if MAKE_DIRECTIVE_RE.match(body) or MAKE_ASSIGN_RE.match(body):
                continue
            rule = MAKE_RULE_RE.match(body)
            if not rule:
                continue
            names = [n for n in rule.group(1).split()
                     if "%" not in n and "$" not in n and not n.startswith(".")]
            deps_part, _, inline = rule.group(2).partition(";")
            current = []
            for name in names:
                info = targets.setdefault(name, {"deps": [], "lines": []})
                info["deps"].extend(d for d in deps_part.split()
                                    if "%" not in d and "$" not in d)
                if inline.strip():
                    info["lines"].append((lineno, inline.strip()))
                current.append(name)
        return targets

    def make_closure(self, target: str) -> list[tuple[int, str]]:
        targets = self.make_targets()
        lines: list[tuple[int, str]] = []
        seen: set[str] = set()
        stack = [target]
        while stack and len(seen) < 200:
            name = stack.pop()
            if name in seen:
                continue
            seen.add(name)
            info = targets.get(name)
            if not info:
                continue
            lines.extend(info["lines"])
            stack.extend(info["deps"])
        return sorted(set(lines))

    # ---- package.json ----
    def npm_scripts(self) -> dict[str, str]:
        if self._npm is not None:
            return self._npm
        scripts: dict[str, str] = {}
        self._npm = scripts
        data = self._read("package.json")
        if not data:
            return scripts
        try:
            text = data.decode("utf-8-sig")
            obj = json.loads(text)
        except ValueError:
            self.status["package.json"] = "skipped: not JSON"
            self.incomplete = True
            self.notes.append("package.json: not JSON; scripts not analyzed")
            return scripts
        raw = obj.get("scripts") if isinstance(obj, dict) else None
        if isinstance(raw, dict):
            for key, value in raw.items():
                if isinstance(key, str) and isinstance(value, str):
                    scripts[key] = value
                    found = re.search(r'"' + re.escape(key) + r'"\s*:', text)
                    if found:
                        self._npm_lines[key] = text.count("\n", 0, found.start()) + 1
        return scripts

    # ---- justfile ----
    def just_recipes(self) -> dict[str, list[tuple[int, str]]]:
        if self._just is not None:
            return self._just
        recipes: dict[str, list[tuple[int, str]]] = {}
        self._just = recipes
        data = self._read("justfile") or self._read("Justfile") or self._read(".justfile")
        if not data:
            return recipes
        raw_lines = data.decode("utf-8", errors="replace").replace("\r\n", "\n").split("\n")
        if len(raw_lines) > MAX_MAKE_LINES:
            self._too_long("justfile", len(raw_lines))
            return recipes
        current: list[tuple[int, str]] | None = None
        for lineno, raw in enumerate(raw_lines, 1):
            if not raw.strip():
                continue
            if raw[0] not in (" ", "\t"):
                stripped = raw.strip()
                if stripped[0] in "#[" or JUST_TOP_RE.match(stripped) or JUST_ASSIGN_RE.match(stripped):
                    continue
                recipe = JUST_RECIPE_RE.match(stripped)
                current = recipes.setdefault(recipe.group(2), []) if recipe else None
                continue
            if current is None:
                continue
            body = raw.strip().lstrip("@")
            body = re.sub(r"^(?:else\s+|endif\b\s*|if\s+)", "", body)
            current.append((lineno, body))
        return recipes

    # ---- local scripts named by allow rules ----
    def script_lines(self, rel: str) -> tuple[list[str] | None, str]:
        if ".." in Path(rel).parts:
            return None, "path escapes the repository: not read"
        if is_secret_path(rel, wildcards=False):
            return None, "credential-bearing file name: never read"
        data = self._read(rel)
        state = self.status.get(rel, "absent")
        if data is None:
            return None, ("not present inside the repository (or unreadable): not analyzed"
                          if state == "absent" else f"not analyzed ({state})")
        if b"\0" in data[:4096]:
            return None, "binary file: not analyzed"
        text = data.decode("utf-8", errors="replace").replace("\r\n", "\n")
        first = text.split("\n", 1)[0]
        suffix = Path(rel).suffix.lower()
        if suffix in NON_SHELL_SUFFIXES:
            return None, f"'{suffix}' file: lines are not shell commands, so not analyzed"
        shebang = first.startswith("#!")
        shell_shebang = shebang and any(
            _basename(t).lower() in SHELL_INTERPRETERS for t in tokens_of(first[2:]))
        if shell_shebang or suffix in SHELL_SUFFIXES:
            return text.split("\n")[:MAX_MAKE_LINES], ""
        if shebang:
            return None, "shebang names a non-shell interpreter: not analyzed"
        return None, "no shebang and no shell suffix: not analyzed"

    # ---- scans used by the allow-rule evaluator ----
    def _emit_includes(self, rule: Rule, ctx: Ctx) -> None:
        self.make_targets()
        if self._make_includes:
            ctx.finding("GB-209", rule, surface="make",
                        detail="Makefile includes other makefiles; those were not read",
                        evidence=[("Makefile", line, text) for line, text in self._make_includes])

    def _scan(self, surface: str, items: list[tuple[str, list[tuple[int, str]]]],
              rule: Rule, ctx: Ctx) -> None:
        hits: list[dict[str, Any]] = []
        unassessed: set[str] = set()
        total = 0
        for name, lines in items:
            for lineno, text in lines:
                total += 1
                line_hits, names = scan_line(text, make=(surface == "make"))
                unassessed |= names
                for cls in line_hits:
                    hits.append({"class": cls, "file": f"{surface}:{name}",
                                 "line": lineno, "text": text.strip()})
        emit_hits(hits, rule, ctx, surface, unassessed)
        if not hits and total:
            ctx.finding("GB-218", rule, surface=surface,
                        detail=f"{total} recipe lines reviewed, no flagged command")

    def scan_make(self, target: str | None, rule: Rule, ctx: Ctx) -> None:
        targets = self.make_targets()
        self._emit_includes(rule, ctx)
        state = self.state("Makefile", "makefile", "GNUmakefile")
        if state != "ok":
            if state == "absent":
                ctx.finding("GB-207", rule, surface="make",
                            detail="no Makefile in this repository: the rule approves make against "
                                   "whatever Makefile appears later")
            else:
                self._unreadable(rule, ctx, "make", "Makefile", state)
            return
        if target is None:
            names = sorted(targets)
        elif target in targets:
            names = [target]
        else:
            ctx.finding("GB-207", rule, surface="make",
                        detail=f"make target '{target}' does not exist (dead rule or typo)")
            return
        self._scan("make", [(name, self.make_closure(name)) for name in names], rule, ctx)

    def scan_just(self, name: str | None, rule: Rule, ctx: Ctx) -> None:
        recipes = self.just_recipes()
        state = self.state("justfile", "Justfile", ".justfile")
        if state != "ok":
            if state == "absent":
                ctx.finding("GB-207", rule, surface="just",
                            detail="no justfile in this repository: the rule approves just against "
                                   "whatever justfile appears later")
            else:
                self._unreadable(rule, ctx, "just", "justfile", state)
            return
        if name is None:
            chosen = sorted(recipes)
        elif name in recipes:
            chosen = [name]
        else:
            ctx.finding("GB-207", rule, surface="just",
                        detail=f"just recipe '{name}' does not exist (dead rule or typo)")
            return
        self._scan("just", [(n, sorted(recipes[n])) for n in chosen], rule, ctx)

    def scan_npm(self, name: str | None, runner: str, rule: Rule, ctx: Ctx,
                 lifecycle: bool = False) -> None:
        scripts = self.npm_scripts()
        state = self.state("package.json")
        if lifecycle:
            ctx.finding("GB-217", rule, detail=f"'{runner} {name}' runs the pre/post scripts "
                                              f"around '{name}' defined in package.json")
        if state != "ok":
            if state == "absent":
                ctx.finding("GB-207", rule, surface="npm",
                            detail="no package.json scripts in this repository: the rule approves "
                                   "scripts that do not exist yet")
            else:
                self._unreadable(rule, ctx, "npm", "package.json", state)
            return
        if not scripts:
            ctx.finding("GB-207", rule, surface="npm",
                        detail="package.json has no scripts: the rule approves scripts that do not exist yet")
            return
        if name is None:
            chosen = sorted(scripts)
        elif name in scripts:
            chosen = [name]
            if runner in ("npm", "pnpm", "yarn", "yarnpkg"):
                chosen = [f"pre{name}", name, f"post{name}"]
        else:
            ctx.finding("GB-207", rule, surface="npm",
                        detail=f"package.json script '{name}' does not exist (dead rule or typo)")
            return
        items = [(n, [(self._npm_lines.get(n, 0), scripts[n])]) for n in chosen if n in scripts]
        self._scan("npm", items, rule, ctx)


# --------------------------------------------------------------------------
# Cross-rule hygiene, guards, blast radius, suggestions
# --------------------------------------------------------------------------
def _prefix_text(spec: str) -> str | None:
    prefix, _ = parse_prefix(spec.strip())
    return prefix.rstrip() if prefix else None


def shadowed_allow_rules(ctx: Ctx) -> dict[Rule, str]:
    """Allow rules that never auto-approve because deny/ask is evaluated first.

    Returns {rule: reason}. Deny, then ask, then allow: an allow entry cannot
    carve an exception out of a deny rule. A wildcard deny prefix covers every
    command below it; an exact deny covers only an allow rule with the same
    command, not the broader wildcard above it.
    """
    deny_raw = {(r.tool, r.spec) for r in ctx.rules if r.array == "deny"}
    ask_raw = {(r.tool, r.spec) for r in ctx.rules if r.array == "ask"}
    deny_prefixes: list[tuple[str, Rule]] = []
    for r in ctx.rules:
        if r.array == "deny" and r.tool == "Bash" and r.param is None and not r.legacy:
            if r.spec.strip() in ("", "*"):
                deny_prefixes.append(("", r))
            else:
                for part in split_shell(r.spec):
                    prefix, shape = parse_prefix(part)
                    # an exact deny rule cannot cover a wildcard allow rule
                    if prefix is not None and is_wildcard_shape(shape):
                        deny_prefixes.append((prefix.rstrip(), r))
    out: dict[Rule, str] = {}
    for rule in ctx.rules:
        if rule.array != "allow":
            continue
        key = (rule.tool, rule.spec)
        if key in deny_raw:
            out[rule] = "GB-302:also denied: deny is evaluated first, so this allow entry is inert"
            continue
        if key in ask_raw:
            out[rule] = "GB-303:also in ask: ask is evaluated before allow, so this allow entry is inert"
            continue
        if (rule.tool != "Bash" or rule.param is not None or rule.legacy
                or rule.spec.strip() in ("", "*") or len(split_shell(rule.spec)) != 1):
            continue
        text = _prefix_text(rule.spec)
        if text is None:
            continue
        for deny_text, deny_rule in deny_prefixes:
            if deny_text == "" or text == deny_text or text.startswith(deny_text + " "):
                out[rule] = (f"GB-302:covered by deny rule {sanitize(deny_rule.raw)!r}; "
                             "the allow entry is inert")
                break
    return out


def cross_rule_hygiene(ctx: Ctx, shadowed: dict[Rule, str]) -> None:
    ignored = 0
    for rule in ctx.rules:
        if rule.array != "allow":
            continue
        if ctx.flags.get("managed_only") and rule.source != "managed" and ignored_by_managed_lock(rule):
            ignored += 1
            continue
        reason = shadowed.get(rule)
        if reason:
            code, detail = reason.split(":", 1)
            ctx.finding(code, rule, detail=detail)
    if ignored:
        ctx.finding("GB-005", detail=f"allowManagedPermissionRulesOnly is set in managed settings: "
                                   f"{ignored} allow rules from user, project and local files "
                                   "are ignored by Claude Code (Edit/Write and WebFetch allow "
                                   "rules from those files still apply)")


def compute_guards(ctx: Ctx) -> list[dict[str, Any]]:
    guards: list[dict[str, Any]] = []
    deny_rules = [r for r in ctx.rules if r.array == "deny"]
    if deny_rules:
        guards.append({"guard": "deny rules present", "count": len(deny_rules)})
    secret_denies = [r for r in deny_rules
                    if r.tool in ("Read", "NotebookRead") and not r.bare
                    and is_secret_path(r.spec) and "*" not in r.spec.replace("**", "")]
    if secret_denies:
        guards.append({"guard": "credential paths denied", "count": len(secret_denies),
                       "rules": sorted(sanitize(r.raw) for r in secret_denies)})
    command_denies = 0
    for r in deny_rules:
        if r.tool == "Bash" and r.param is None and not r.legacy:
            for part in split_shell(r.spec):
                prefix, _ = parse_prefix(part)
                tokens = tokens_of(prefix or "")
                while tokens and ENV_ASSIGN_RE.match(tokens[0]):
                    tokens.pop(0)
                if tokens and program_class(_basename(tokens[0]).lower()) in (
                        "destructive", "interpreter", "privilege"):
                    command_denies += 1
    if command_denies:
        guards.append({"guard": "dangerous commands denied", "count": command_denies})
    if ctx.flags.get("bypass_locked"):
        guards.append({"guard": "bypass mode locked out",
                       "detail": "permissions.disableBypassPermissionsMode = 'disable'"})
    if ctx.flags.get("managed_only"):
        guards.append({"guard": "only managed permission rules apply",
                       "detail": "allowManagedPermissionRulesOnly is true"})
    if ctx.flags.get("sandbox"):
        guards.append({"guard": "sandbox settings present",
                       "detail": "sandbox.enabled is true in settings"})
    if ctx.flags.get("pretooluse"):
        guards.append({"guard": "PreToolUse hooks configured",
                       "detail": "hooks can enforce what rules cannot express"})
    if ctx.flags.get("default_mode") in ("default", "manual", "plan"):
        guards.append({"guard": "prompting mode", "detail": f"defaultMode is '{ctx.flags['default_mode']}'"})
    return guards


def blast_radius(findings: list[dict[str, Any]]) -> dict[str, Any]:
    caps: dict[str, set[str]] = {}
    for f in findings:
        if f["severity"] != "INFO" and f["capability"]:
            caps.setdefault(f["capability"], set()).add(f["rule"] or f["title"])
    return {"count": len(caps), "of": len(CAPABILITIES),
            "capabilities": {cap: sorted(caps[cap]) for cap in CAPABILITIES if cap in caps}}


SAFE_GIT_RULES = ["Bash(git status:*)", "Bash(git diff:*)", "Bash(git log:*)", "Bash(git add:*)"]


def _clean_targets(recipes: Recipes) -> tuple[list[str], list[str], list[str]]:
    """Targets with no REVIEW+ hit. Interpreter recipes are listed in the third slot.

    Only plainly named targets become candidates: a name with anything but
    letters, digits and . _ + - is never offered.
    """
    make_clean, npm_clean, interpreted = [], [], []
    if recipes.incomplete:
        return make_clean, npm_clean, interpreted
    for name in sorted(recipes.make_targets()):
        if not SAFE_NAME_RE.match(name):
            continue
        lines = recipes.make_closure(name)
        hits = [c for _, text in lines for c in scan_line(text, make=True)[0]]
        if lines and not any(RECIPE_CODE[c][1] for c in hits):
            make_clean.append(f"Bash(make {name})")
            if "interpreter" in hits or "dynamic" in hits:
                interpreted.append(f"make {name}")
    for name, text in sorted(recipes.npm_scripts().items()):
        if not SAFE_NAME_RE.match(name):
            continue
        hits = scan_line(text)[0]
        if not any(RECIPE_CODE[c][1] for c in hits):
            npm_clean.append(f"Bash(npm run {name})")
            if "interpreter" in hits:
                interpreted.append(f"npm run {name}")
    return make_clean[:12], npm_clean[:12], interpreted


def build_suggestions(findings: list[dict[str, Any]], recipes: Recipes) -> list[dict[str, Any]]:
    by_rule: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        if f["array"] == "allow" and f["severity"] != "INFO" and not f["code"].startswith("GB-2"):
            by_rule.setdefault(f["where"], []).append(f)
    out: list[dict[str, Any]] = []
    for where in sorted(by_rule, key=lambda w: by_rule[w][0]["order"]):
        fs = by_rule[where]
        codes = {f["code"] for f in fs}
        rule = fs[0]["rule"]
        replace: list[str] = []
        reason = "Remove the rule; require the prompt for this command class."
        if "GB-001" in codes:
            reason = "Remove the rule and approve commands individually, or enforce with a sandbox and PreToolUse hooks."
        elif "GB-108" in codes:
            replace, reason = list(SAFE_GIT_RULES), ("Read-only and staging commands; keep prompting for "
                                                     "push, reset, clean, rebase and config.")
        elif "GB-110" in codes:
            reason = "Keep the prompt for this subcommand: a prefix rule cannot exclude --force."
        elif "GB-109" in codes:
            reason = "Remove: this git subcommand runs other programs, reconfigures git or handles credentials."
        elif "GB-101" in codes:
            reason = ("No safe narrowing: scripts, modules and -c strings all run arbitrary code. "
                      "Enforce with a sandbox or a PreToolUse hook.")
        elif "GB-103" in codes:
            make_clean, npm_clean, interpreted = _clean_targets(recipes)
            replace = make_clean + npm_clean
            if recipes.incomplete:
                reason = ("Build files are present but were not analyzed (see GB-220); "
                          "no candidates can be offered.")
            else:
                reason = ("Only targets whose recipes contain no flagged command; keep prompting for the rest."
                          if replace else "Every target reaches a flagged command; keep prompting.")
                if interpreted:
                    reason += (f" {', '.join(interpreted)}: runs an interpreter, i.e. whatever the "
                               "repository's scripts and tests are at call time.")
        elif "GB-102" in codes:
            reason = ("Keep prompting: installs run third-party code, including dependency "
                      "install scripts. A lockfile-based ci is still third-party code.")
        elif "GB-116" in codes:
            replace, reason = ["Edit(*)", "Write(*)"], "Edit(*) and Write(*) are scoped to the working directories."
        elif "GB-118" in codes:
            replace, reason = ["WebFetch(domain:example.com)"], "Name each host; replace example.com."
        elif "GB-119" in codes:
            reason = "Allow individual tools (mcp__<server>__<tool>) after reviewing each one."
        out.append({"replace": rule, "where": where, "with": replace, "reason": reason,
                   "requires_human_review": True})
    return out


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
def verdict_of(findings: list[dict[str, Any]]) -> str:
    severities = {f["severity"] for f in findings}
    if "CRITICAL" in severities:
        return "CRITICAL"
    return "REVIEW" if "REVIEW" in severities else "CLEAN"


def build_report(ctx: Ctx, recipes: Recipes, suggest: bool, transitive: bool) -> dict[str, Any]:
    if ctx.truncated:
        ctx.finding("GB-219", detail=f"more than {MAX_EVIDENCE_LINES} evidence lines; the rest are counted, not listed")
    findings = sorted(ctx.findings, key=lambda f: (SEV_RANK[f["severity"]], f["code"], f["order"]))
    public = [{k: v for k, v in f.items() if k != "order"} for f in findings]
    counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEV_RANK}
    rules = {array: sum(1 for r in ctx.rules if r.array == array) for array in ("allow", "ask", "deny")}
    read = sum(1 for i in ctx.inputs if i["status"] == "read")
    report = {
        "tool": TOOL,
        "version": VERSION,
        "verdict": verdict_of(findings),
        "summary": {"inputs_read": read, "inputs_missing": len(ctx.inputs) - read,
                    "rules": rules, "findings": len(findings),
                    "critical": counts["CRITICAL"], "review": counts["REVIEW"], "info": counts["INFO"]},
        "inputs": ctx.inputs,
        "blast_radius": blast_radius(public),
        "guards": compute_guards(ctx),
        "findings": public,
        "unassessed": {
            "rule_programs": [{"name": k, "count": v} for k, v in sorted(ctx.unassessed_programs["rules"].items())],
            "recipe_programs": [{"name": k, "count": v} for k, v in sorted(ctx.unassessed_programs["recipes"].items())],
            "rules": sorted(ctx.unassessed_rules, key=lambda u: (u["rule"], u["reason"])),
        },
        "suggestions": build_suggestions(findings, recipes) if suggest else [],
        "notes": list(recipes.notes),
        "limits": {"transitive_resolution": transitive,
                   "max_rules": ctx.max_rules, "max_settings_bytes": MAX_SETTINGS_BYTES,
                   "max_resource_bytes": MAX_RESOURCE_BYTES, "max_evidence_lines": MAX_EVIDENCE_LINES},
    }
    # every string that leaves the engine - rule text, program names, file
    # names, notes, candidates - is escaped
    return scrub(report)


def render_text(report: dict[str, Any]) -> str:
    out: list[str] = []
    s = report["summary"]
    rules = s["rules"]
    out.append(f"grantblast {report['version']} - blast-radius audit of coding-agent allow rules")
    out.append(f"verdict: {report['verdict']}")
    out.append(f"inputs: {s['inputs_read']} read, {s['inputs_missing']} missing | "
               f"rules: {rules['allow']} allow / {rules['ask']} ask / {rules['deny']} deny | "
               f"findings: {s['critical']} CRITICAL / {s['review']} REVIEW / {s['info']} INFO")
    for inp in report["inputs"]:
        mark = "+" if inp["status"] == "read" else "-"
        digest = (inp.get("sha256") or "")[:12]
        out.append(f"  {mark} {inp['source']:14s} {inp['path']}"
                   + (f"  sha256:{digest}" if digest else f"  ({inp['status']})"))
    br = report["blast_radius"]
    out.append(f"blast radius: {br['count']} of {br['of']} capabilities reachable without a prompt")
    for cap, caps in br["capabilities"].items():
        more = f" (+{len(caps) - 6} more)" if len(caps) > 6 else ""
        out.append(f"  - {cap:14s} " + ", ".join(caps[:6]) + more)
    out.append("findings:" if report["findings"] else "findings: none")
    for f in report["findings"]:
        out.append(f"  [{f['severity']}] {f['code']} {f['title']}  ({f['where']})")
        if f["rule"] is not None:
            out.append(f"      rule: {f['rule']}")
        if f["part"] and f["part"] != f["rule"]:
            out.append(f"      part: {f['part']}")
        if f["surface"]:
            out.append(f"      via:   {f['surface']}")
        out.append(f"      {f['detail']}")
        ev = f["evidence"]
        for e in ev[:6]:
            out.append(f"      -> {e['file']}:{e['line']}: {e['text']}")
        if len(ev) > 6:
            out.append(f"      ... {len(ev) - 6} more line(s) in the JSON report")
    out.append("guards observed:" if report["guards"] else "guards observed: none")
    for g in report["guards"]:
        extra = f" ({g['count']} rules)" if "count" in g else ""
        out.append(f"  + {g['guard']}{extra}" + (f": {g['detail']}" if g.get("detail") else ""))
        for r in g.get("rules", [])[:8]:
            out.append(f"      {r}")
    un = report["unassessed"]
    programs = [u["name"] for u in un["rule_programs"]]
    if programs:
        out.append("allow-rule commands not assessed (no class): " + ", ".join(programs[:40]))
    if un["rules"]:
        out.append("rules not assessed: " + "; ".join(f"{u['rule']} ({u['reason']})" for u in un["rules"][:20]))
    if report["suggestions"]:
        out.append("suggested narrowing (candidates only - a human must approve every rule):")
        for sg in report["suggestions"]:
            out.append(f"  replace {sg['replace']}")
            for rule in sg["with"]:
                out.append(f"      with  {rule}")
            out.append(f"      because: {sg['reason']}")
    for note in report["notes"]:
        out.append(f"note: {note}")
    if not report["limits"]["transitive_resolution"]:
        out.append("note: transitive resolution disabled (--no-transitive)")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grantblast.py",
        description="Audit what coding-agent allow rules actually permit, with evidence.")
    parser.add_argument("--version", action="version", version=f"grantblast {VERSION}")
    sub = parser.add_subparsers(dest="command")
    audit = sub.add_parser("audit", help="audit permission rules")
    audit.add_argument("-s", "--settings", action="append", default=[],
                       help="settings JSON file (repeatable; '-' for stdin); order = precedence")
    audit.add_argument("--rules", help="text file of allow rules, one per line, '#' comments")
    audit.add_argument("--auto", action="store_true",
                       help="discover managed, user, project and local settings")
    audit.add_argument("--home", help="home directory for --auto (default: $HOME)")
    audit.add_argument("-r", "--repo", default=".",
                       help="repository root for recipes and scripts (default: .)")
    audit.add_argument("-f", "--format", choices=("text", "json"), default="text")
    audit.add_argument("--suggest", action="store_true", help="include narrowing candidates")
    audit.add_argument("--no-transitive", action="store_true",
                       help="do not resolve recipes and local scripts")
    audit.add_argument("--max-rules", type=int, default=MAX_RULES)
    audit.add_argument("--out", help="write the report here (never overwrites without --force)")
    audit.add_argument("--force", action="store_true", help="allow --out to overwrite an existing file")
    return parser


def _record(ctx: Ctx, source: str, label: str, status: str, data: bytes | None) -> None:
    ctx.inputs.append({"source": source, "path": label, "status": status,
                       "bytes": len(data) if data is not None else None,
                       "sha256": hashlib.sha256(data).hexdigest() if data is not None else None})


def _load_inputs(args: argparse.Namespace, repo: Path, ctx: Ctx) -> None:
    if not args.settings and not args.rules and not args.auto:
        raise Refused("no input: pass --auto, -s/--settings or --rules")
    if args.auto and (args.settings or args.rules):
        raise Refused("use either explicit input files or --auto, not both: the precedence "
                      "between them cannot be known")
    plan: list[tuple[str, str, bool]] = [("file", s, False) for s in args.settings]
    if args.auto:
        home = Path(args.home) if args.home else Path.home()
        plan.extend((src, str(path), True) for src, path in auto_sources(repo, home))
    seen: set[str] = set()
    managed_seq = 0
    for index, (source, name, optional) in enumerate(plan):
        label = "<stdin>" if name == "-" else name
        if label != "<stdin>":
            resolved = str(Path(name).resolve())
            if resolved in seen:
                continue
            seen.add(resolved)
        if source == "file":
            rank = 1000 - index     # explicit files: the first given ranks highest
        elif source == "managed":
            managed_seq += 1       # later drop-ins replace earlier values
            rank = SOURCE_RANK["managed"] + managed_seq
        else:
            rank = SOURCE_RANK[source]
        if label == "<stdin>":
            data = read_stdin(MAX_SETTINGS_BYTES)
        elif optional:
            try:
                data = read_capped(Path(name), MAX_SETTINGS_BYTES)
            except Refused as exc:
                raise Refused(sanitize(str(exc)) + " (set --auto aside to audit other files)")
            if data is None:
                _record(ctx, source, label, "missing", None)
                continue
        else:
            data = read_capped(Path(name), MAX_SETTINGS_BYTES)
            if data is None:
                raise Refused(f"{name}: does not exist or is not a regular file")
        obj = parse_settings(data, label)
        _record(ctx, source, label, "read", data)
        extract_rules(obj, source, label, ctx, rank)
        hooks = obj.get("hooks")
        if isinstance(hooks, dict) and isinstance(hooks.get("PreToolUse"), list) and hooks["PreToolUse"]:
            ctx.flags["pretooluse"] = True
        sandbox = obj.get("sandbox")
        if isinstance(sandbox, dict) and sandbox.get("enabled") is True:
            ctx.flags["sandbox"] = True
    if args.rules:
        path = Path(args.rules)
        data = read_capped(path, MAX_SETTINGS_BYTES)
        if data is None:
            raise Refused(f"{args.rules}: does not exist")
        lines = data.decode("utf-8-sig", errors="replace").split("\n")
        _record(ctx, "rules", str(args.rules), "read", data)
        for lineno, raw in enumerate(lines, 1):
            item = raw.strip()
            if not item or item.startswith("#"):
                continue
            where = f"rules:{args.rules}:L{lineno}"
            if item in ("", "*") or ("*" in re.split(r"[#(]", item, 1)[0]
                                     and not item.startswith("mcp__")):
                ctx.finding("GB-120", source="rules", where=where, raw=item,
                            detail="unanchored allow glob or empty entry: approves nothing")
                continue
            parsed = parse_rule(item)
            if parsed is None:
                ctx.finding("GB-305", source="rules", where=where, raw=item, detail="unparseable rule; skipped")
                continue
            rule = Rule("rules", f"rules:{args.rules}", "allow", lineno, item, parsed)
            rule.where = where
            ctx.rules.append(rule)
            if needs_sanitizing(item):
                ctx.finding("GB-304", rule, detail="control or invisible characters inside the rule")
    if not any(i["status"] == "read" for i in ctx.inputs):
        raise Refused("no settings file was found or read (nothing was audited): point -s at a "
                      "file, or check --home, --repo and GRANTBLAST_MANAGED_DIR")


def audit(args: argparse.Namespace) -> tuple[dict[str, Any], list[Path]]:
    """Run the audit and return (report, files that were read)."""
    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise Refused(f"--repo {repo}: not a directory")
    if args.max_rules < 1:
        raise Refused("--max-rules must be positive")
    transitive = not args.no_transitive
    ctx = Ctx(args.max_rules)
    recipes = Recipes(repo)
    _load_inputs(args, repo, ctx)
    if len(ctx.rules) > ctx.max_rules:
        raise Refused(f"more than {ctx.max_rules} rules; raise --max-rules deliberately")
    resolve_policy_scalars(ctx)
    shadowed = shadowed_allow_rules(ctx)
    managed_only = bool(ctx.flags.get("managed_only"))
    for rule in ctx.rules:
        if rule.array != "allow" or rule in shadowed:
            continue  # an inert rule grants nothing; it is reported by the hygiene pass
        if managed_only and rule.source != "managed" and ignored_by_managed_lock(rule):
            continue
        evaluate_allow(rule, recipes, ctx, transitive)
    cross_rule_hygiene(ctx, shadowed)
    if not ctx.flags.get("bypass_locked"):
        ctx.finding("GB-003", detail="bypass mode is not locked out: no file sets "
                                    "permissions.disableBypassPermissionsMode to 'disable'")
    report = build_report(ctx, recipes, args.suggest, transitive)
    read_paths = [Path(i["path"]).resolve() for i in ctx.inputs
                  if i["status"] == "read" and i["path"] != "<stdin>"]
    return report, read_paths


def emit(report: dict[str, Any], args: argparse.Namespace, read_paths: list[Path]) -> None:
    text = (json.dumps(report, indent=2, ensure_ascii=False) + "\n"
            if args.format == "json" else render_text(report))
    if not args.out:
        sys.stdout.write(text)
        return
    target = Path(args.out)
    resolved = target.resolve()
    if resolved in read_paths:
        raise Refused(f"refusing to write over an input file: {args.out}")
    repo = Path(args.repo).resolve()
    recipes = {repo / f for f in ("Makefile", "makefile", "GNUmakefile", "package.json",
                                  "justfile", "Justfile", ".justfile")}
    if resolved in recipes:
        raise Refused(f"refusing to write over a recipe file: {args.out}")
    if target.exists() and not args.force:
        raise Refused(f"{args.out} exists; pass --force to overwrite")
    try:
        target.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise Refused(f"{args.out}: cannot write ({type(exc).__name__})")
    print(f"grantblast: {report['verdict']} - report written to {args.out}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_USAGE
    try:
        report, read_paths = audit(args)
        emit(report, args, read_paths)
    except Refused as exc:
        print(f"grantblast: refused - {sanitize(exc)}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        return EXIT_INTERNAL
    except Exception as exc:  # never report a partial audit as clean
        print(f"grantblast: internal error - {type(exc).__name__}: {sanitize(exc)}",
              file=sys.stderr)
        return EXIT_INTERNAL
    return EXIT_CLEAN if report["verdict"] == "CLEAN" else EXIT_FINDINGS


if __name__ == "__main__":
    sys.exit(main())


