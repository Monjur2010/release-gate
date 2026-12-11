#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 A M Monjur Hassan
"""release_gate.py: refuse to release a repo that still carries private detail.

A release passes only when every check below runs and finds nothing:
  mask      every term in a private mask list (names, hosts, address ranges, ids) is searched in file
            contents, file and folder names, every commit's added lines, commit messages and authors
  identity  every commit's author and committer is one of the repo's allowed identities
  ai        no AI attribution lines (Co-Authored-By trailers, "Generated with" footers) in files or commits
  secrets   gitleaks over the files and the full git history
  licence   a LICENSE file, and a licence line (SPDX) in every source file not listed as third-party
  wording   an external wording checker over the docs (skipped categories are configurable)

It fails closed: a missing or empty mask list, a scanner that is not installed or errors, or a checker
that is configured but missing stops the release with exit 2, never a pass. Files it cannot read as text
are listed and must be allowed by name.

Usage:
  release_gate.py check REPO [--mask FILE] [--wording-cmd CMD] [--wording-skip a,b] [--no-wording]
  release_gate.py scan-path FILE... --mask FILE        mask and ai checks on any files (no git)
  release_gate.py install-hooks REPO                     pre-commit and pre-push hooks (untracked)
Environment defaults: RELEASE_GATE_MASK, RELEASE_GATE_WORDING, RELEASE_GATE_WORDING_SKIP.
Allowed identities: git config --add releasegate.identity "Name <email>" (at least one is required).
Allow list: .release-gate-allow, one entry per line: <path glob> | <regex on the matched text> | <reason>.
Exit: 0 pass, 1 findings, 2 could not run.
"""
import argparse
import fnmatch
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SOURCE_EXT = {".py", ".sh", ".bash", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".rs", ".swift",
              ".c", ".h", ".cpp", ".rb", ".pl", ".ps1", ".css"}
DOC_EXT = {".md", ".txt", ".rst"}
AI_PATTERNS = [
    r"Co-Authored-By:\s*Claude", r"Co-Authored-By:.*noreply@anthropic\.com",
    r"Generated (?:with|by) \[?Claude", r"claude\.(?:ai|com)/(?:code|claude-code)",
    r"\U0001F916\s*Generated", r"Generated (?:with|by) (?:ChatGPT|GPT-\d|Copilot|Gemini)",
]
LICENSE_NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")


class GateError(Exception):
    """The gate could not run a check: exit 2, never a pass."""


# ---------------- loading ----------------
def load_mask(path):
    if not path:
        raise GateError("no mask list given (--mask or RELEASE_GATE_MASK)")
    p = Path(path).expanduser()
    if not p.is_file():
        raise GateError(f"mask list not found: {p}")
    words, regexes = [], []
    for n, raw in enumerate(p.read_text().splitlines(), 1):
        line = raw.split("    # ")[0].strip()
        if not line or line.startswith("#"):
            continue
        kind, _, val = line.partition(":")
        val = val.strip()
        if kind == "word" and val:
            words.append(val)
        elif kind == "re" and val:
            try:
                regexes.append(re.compile(val, re.I))
            except re.error as e:
                raise GateError(f"mask line {n} is not a valid regex: {e}")
        else:
            raise GateError(f"mask line {n} is not 'word:' or 're:'")
    if not words and not regexes:
        raise GateError(f"mask list is empty: {p}")
    if words:
        alt = "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))
        regexes.append(re.compile(r"(?<![\w])(?:" + alt + r")(?![\w])", re.I))
    return regexes, len(words)


def load_allow(repo):
    f = Path(repo) / ".release-gate-allow"
    rules = []
    if not f.exists():
        return rules
    for n, raw in enumerate(f.read_text().splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        parts = [x.strip() for x in raw.split("|")]
        if len(parts) != 3 or not all(parts):
            raise GateError(f".release-gate-allow line {n}: needs '<path glob> | <regex> | <reason>', reason required")
        rules.append((parts[0], re.compile(parts[1], re.I), parts[2]))
    return rules


# ---------------- helpers ----------------
def git(repo, *args, check=True):
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, errors="replace")
    if check and r.returncode != 0:
        raise GateError(f"git {' '.join(args)} failed: {r.stderr.strip()[:200]}")
    return r.stdout


def is_binary(path):
    try:
        with open(path, "rb") as fh:
            return b"\0" in fh.read(8192)
    except OSError as e:
        raise GateError(f"cannot read {path}: {e}")


def find_all(regexes, text):
    for rx in regexes:
        for m in rx.finditer(text):
            yield m.group(0)


class Report:
    def __init__(self, allow):
        self.allow, self.hits, self.allowed, self.notes = allow, [], [], []

    @staticmethod
    def file_of(where):
        """The file path inside a finding location: README.md:38 -> README.md, history:<sha>:a/b.md -> a/b.md."""
        if where.startswith("history:"):
            return where.split(":", 2)[2] if where.count(":") >= 2 else where
        head, sep, tail = where.rpartition(":")
        return head if sep and tail.isdigit() else where

    def hit(self, check, where, text):
        for glob, rx, reason in self.allow:
            if (fnmatch.fnmatch(where, glob) or fnmatch.fnmatch(self.file_of(where), glob)) and rx.search(text):
                self.allowed.append((check, where, text, reason))
                return
        self.hits.append((check, where, text))


# ---------------- checks ----------------
def scan_text(rep, regexes, ai, where, text):
    for line_no, line in enumerate(text.splitlines(), 1):
        for m in find_all(regexes, line):
            rep.hit("mask", f"{where}:{line_no}", m)
        for m in find_all(ai, line):
            rep.hit("ai", f"{where}:{line_no}", m)


def check_tree(rep, repo, regexes, ai):
    files = [f for f in git(repo, "ls-files", "-co", "--exclude-standard", "-z").split("\0") if f]
    scanned = binary = 0
    for rel in files:
        for m in find_all(regexes, rel):
            rep.hit("mask", f"path:{rel}", m)
        full = Path(repo) / rel
        if not full.is_file():
            continue
        if is_binary(full):
            binary += 1
            rep.hit("binary", rel, "BINARY")
            continue
        scan_text(rep, regexes, ai, rel, full.read_text(errors="replace"))
        scanned += 1
    return files, scanned, binary


def check_history(rep, repo, regexes, ai, identities):
    if not git(repo, "rev-parse", "--verify", "-q", "HEAD", check=False).strip():
        rep.notes.append("no commits yet: history checks have nothing to read")
        return 0
    meta = git(repo, "log", "--all", "--format=%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%B%x1e")
    commits = [c for c in meta.split("\x1e") if c.strip()]
    for c in commits:
        sha, author, committer, body = (c.strip("\n").split("\x1f") + ["", "", "", ""])[:4]
        short = sha[:10]
        for who in (author, committer):
            if who not in identities:
                rep.hit("identity", f"commit:{short}", who)
        for m in find_all(regexes, author + " " + committer + "\n" + body):
            rep.hit("mask", f"commit-msg:{short}", m)
        for m in find_all(ai, body):
            rep.hit("ai", f"commit-msg:{short}", m)
    diff = git(repo, "log", "--all", "-p", "--no-color", "--format=COMMIT %H", "--no-ext-diff")
    sha, path = "", ""
    for line in diff.splitlines():
        if line.startswith("COMMIT "):
            sha = line[7:17]
        elif line.startswith("+++ b/") or line.startswith("--- a/"):
            path = line[6:]
            for m in find_all(regexes, path):
                rep.hit("mask", f"history-path:{sha}", m)
        elif line.startswith("+") and not line.startswith("+++"):
            for m in find_all(regexes, line):
                rep.hit("mask", f"history:{sha}:{path}", m)
            for m in find_all(ai, line):
                rep.hit("ai", f"history:{sha}:{path}", m)
    return len(commits)


def check_secrets(rep, repo, has_commits):
    exe = shutil.which("gitleaks")
    if not exe:
        raise GateError("gitleaks is not installed; the secret scan cannot run")
    modes = (["git"] if has_commits else []) + ["dir"]
    for mode in modes:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "report.json"
            r = subprocess.run([exe, mode, "--no-banner", "--redact", "--exit-code", "1",
                                "--report-format", "json", "--report-path", str(out), str(repo)],
                               capture_output=True, text=True)
            if r.returncode not in (0, 1) or not out.exists():
                raise GateError(f"gitleaks {mode} failed (exit {r.returncode}): {r.stderr.strip()[:200]}")
            for f in json.loads(out.read_text() or "[]"):
                rep.hit("secrets", f"{mode}:{f.get('File')}:{f.get('StartLine')}", f.get("RuleID", "secret"))


def check_licence(rep, repo, files):
    if not any((Path(repo) / n).is_file() for n in LICENSE_NAMES):
        rep.hit("licence", "LICENSE", "no LICENSE file")
    tp = Path(repo) / "THIRD_PARTY_NOTICES.md"
    third = tp.read_text() if tp.exists() else ""
    for rel in files:
        full = Path(repo) / rel
        if full.suffix.lower() not in SOURCE_EXT or not full.is_file() or rel in third:
            continue
        head = "\n".join(full.read_text(errors="replace").splitlines()[:15])
        if "SPDX-License-Identifier:" not in head:
            rep.hit("licence", rel, "no SPDX-License-Identifier line in the first 15 lines")


def check_wording(rep, repo, files, cmd, skip):
    docs = [f for f in files if Path(f).suffix.lower() in DOC_EXT and (Path(repo) / f).is_file()]
    if not docs:
        return
    argv = shlex.split(cmd)
    if not shutil.which(argv[0]) and not Path(argv[0]).exists():
        raise GateError(f"wording checker not found: {argv[0]}")
    r = subprocess.run(argv + [str(Path(repo) / d) for d in docs], capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise GateError(f"wording checker failed (exit {r.returncode}): {(r.stderr or r.stdout).strip()[:200]}")
    parsed = 0
    for line in r.stdout.splitlines():
        m = re.match(r"(.+?):(\d+): (.+?): (.*)$", line)
        if not m:
            continue
        parsed += 1
        if m.group(3).strip().lower() in skip:
            continue
        rel = os.path.relpath(m.group(1), repo)
        rep.hit("wording", f"{rel}:{m.group(2)}", m.group(3))
    if r.returncode == 1 and parsed == 0:
        raise GateError("wording checker reported hits in a format the gate cannot read; refusing to pass")


# ---------------- commands ----------------
def summarise(rep, header):
    print(header)
    for n in rep.notes:
        print(f"note: {n}")
    for check, where, text, reason in rep.allowed:
        print(f"allowed  {check:9} {where} | {text} | {reason}")
    for check, where, text in rep.hits:
        print(f"FINDING  {check:9} {where} | {text}")
    print(f"result: {'PASS' if not rep.hits else 'FAIL'} ({len(rep.hits)} findings, {len(rep.allowed)} allowed)")
    return 0 if not rep.hits else 1


def cmd_check(a):
    repo = Path(a.repo).resolve()
    if not (repo / ".git").exists():
        raise GateError(f"not a git repo: {repo}")
    regexes, nwords = load_mask(a.mask)
    ai = [re.compile(p, re.I) for p in AI_PATTERNS]
    rep = Report(load_allow(repo))
    identities = [x.strip() for x in git(repo, "config", "--get-all", "releasegate.identity", check=False).splitlines() if x.strip()]
    if not identities:
        raise GateError("no allowed identity: git config --add releasegate.identity \"Name <email>\"")
    files, scanned, binary = check_tree(rep, repo, regexes, ai)
    commits = check_history(rep, repo, regexes, ai, identities)
    check_secrets(rep, repo, commits > 0)
    check_licence(rep, repo, files)
    if a.no_wording:
        rep.notes.append("wording check turned off with --no-wording")
    else:
        if not a.wording_cmd:
            raise GateError("no wording checker given (--wording-cmd or RELEASE_GATE_WORDING; --no-wording to turn off)")
        check_wording(rep, repo, files, a.wording_cmd, {s.strip().lower() for s in (a.wording_skip or "").split(",") if s.strip()})
    header = (f"release gate: {repo.name}\nmask: {len(regexes) - (1 if nwords else 0)} patterns + {nwords} words | "
              f"files: {len(files)} ({scanned} text scanned, {binary} binary) | commits: {commits} | "
              f"identities: {', '.join(identities)}")
    return summarise(rep, header)


def cmd_scan_path(a):
    regexes, nwords = load_mask(a.mask)
    ai = [re.compile(p, re.I) for p in AI_PATTERNS]
    rep = Report([])
    n = 0
    for f in a.paths:
        p = Path(f)
        if not p.is_file():
            raise GateError(f"not a file: {p}")
        if is_binary(p):
            rep.hit("binary", str(p), "BINARY")
            continue
        scan_text(rep, regexes, ai, p.name, p.read_text(errors="replace"))
        n += 1
    return summarise(rep, f"scan-path: {n} files | mask: {len(regexes) - (1 if nwords else 0)} patterns + {nwords} words")


def cmd_install_hooks(a):
    repo = Path(a.repo).resolve()
    hooks = repo / ".git" / "hooks"
    if not hooks.is_dir():
        raise GateError(f"not a git repo: {repo}")
    env = {k: os.environ[k] for k in ("RELEASE_GATE_MASK", "RELEASE_GATE_WORDING", "RELEASE_GATE_WORDING_SKIP") if os.environ.get(k)}
    if "RELEASE_GATE_MASK" not in env:
        raise GateError("set RELEASE_GATE_MASK before installing hooks, so the hook knows the list")
    exports = "".join(f"export {k}={json.dumps(v)}\n" for k, v in env.items())
    body = (f"#!/bin/bash\n# release gate hook (untracked; holds local paths)\n{exports}"
            f"exec {json.dumps(sys.executable)} {json.dumps(str(Path(__file__).resolve()))} check \"$(git rev-parse --show-toplevel)\"\n")
    for name in ("pre-commit", "pre-push"):
        h = hooks / name
        h.write_text(body)
        h.chmod(0o755)
    print(f"hooks installed in {hooks} (pre-commit, pre-push)")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Refuse a release that still carries private detail.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("repo")
    c.add_argument("--mask", default=os.environ.get("RELEASE_GATE_MASK"))
    c.add_argument("--wording-cmd", default=os.environ.get("RELEASE_GATE_WORDING"))
    c.add_argument("--wording-skip", default=os.environ.get("RELEASE_GATE_WORDING_SKIP", ""))
    c.add_argument("--no-wording", action="store_true")
    s = sub.add_parser("scan-path")
    s.add_argument("paths", nargs="+")
    s.add_argument("--mask", default=os.environ.get("RELEASE_GATE_MASK"))
    i = sub.add_parser("install-hooks")
    i.add_argument("repo")
    a = ap.parse_args(argv)
    try:
        return {"check": cmd_check, "scan-path": cmd_scan_path, "install-hooks": cmd_install_hooks}[a.cmd](a)
    except GateError as e:
        print(f"release gate could not run: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
