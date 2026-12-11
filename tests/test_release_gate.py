# SPDX-License-Identifier: MIT
# Copyright (c) 2026 A M Monjur Hassan
"""Tests for release_gate.py. Every private term here is made up (Acmecorp, Wile Coyote, acme-box1),
and the fake secret and AI trailer are built at run time, so this file passes its own gate."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release_gate as rg  # noqa: E402

ME = "Test Author <author@example.com>"
FAKE_SECRET = "gh" + "p_" + "Q8r2Lm4Xz7Vb1Nc5Kd9Fh3Jt6Wy0Pa2Se8Gu4"
AI_TRAILER = "Co-Authored" + "-By: Claude <noreply@" + "anthropic.com>"


def sh(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture
def mask(tmp_path):
    m = tmp_path / "mask.txt"
    m.write_text("# test mask\nword: Acmecorp\nword: Wile Coyote\nre: \\bacme-box\\d+\\b    # hosts\n")
    return m


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    sh(r, "init", "-q")
    sh(r, "config", "user.name", "Test Author")
    sh(r, "config", "user.email", "author@example.com")
    sh(r, "config", "--add", "releasegate.identity", ME)
    (r / "LICENSE").write_text("MIT License\n")
    (r / "tool.py").write_text("# SPDX-License-Identifier: MIT\nprint('hello')\n")
    (r / "README.md").write_text("A clean tool. Example host: 192.0.2.10.\n")
    sh(r, "add", "-A")
    sh(r, "commit", "-q", "-m", "Start")
    return r


def run(*argv):
    return rg.main([str(a) for a in argv])


def test_clean_repo_passes(repo, mask):
    assert run("check", repo, "--mask", mask, "--no-wording") == 0


def test_term_in_file_fails(repo, mask, capsys):
    (repo / "notes.md").write_text("Built for Acmecorp.\n")
    assert run("check", repo, "--mask", mask, "--no-wording") == 1
    assert "Acmecorp" in capsys.readouterr().out


def test_regex_term_and_file_name_fail(repo, mask, capsys):
    (repo / "acme-box1.cfg").write_text("nothing\n")
    assert run("check", repo, "--mask", mask, "--no-wording") == 1
    assert "path:acme-box1.cfg" in capsys.readouterr().out


def test_term_removed_but_still_in_history_fails(repo, mask, capsys):
    (repo / "notes.md").write_text("Call Wile Coyote.\n")
    sh(repo, "add", "-A")
    sh(repo, "commit", "-q", "-m", "notes")
    (repo / "notes.md").write_text("Clean now.\n")
    sh(repo, "commit", "-qam", "clean")
    assert run("check", repo, "--mask", mask, "--no-wording") == 1
    assert "history:" in capsys.readouterr().out


def test_term_in_commit_message_fails(repo, mask):
    sh(repo, "commit", "-q", "--allow-empty", "-m", "fix for Acmecorp")
    assert run("check", repo, "--mask", mask, "--no-wording") == 1


def test_unknown_author_fails(repo, mask, capsys):
    sh(repo, "-c", "user.email=work@corp.example", "commit", "-q", "--allow-empty", "-m", "x")
    assert run("check", repo, "--mask", mask, "--no-wording") == 1
    assert "identity" in capsys.readouterr().out


def test_ai_trailer_in_commit_fails(repo, mask, capsys):
    sh(repo, "commit", "-q", "--allow-empty", "-m", "change\n\n" + AI_TRAILER)
    assert run("check", repo, "--mask", mask, "--no-wording") == 1
    assert " ai " in capsys.readouterr().out


def test_secret_fails(repo, mask, capsys):
    (repo / "config.py").write_text("# SPDX-License-Identifier: MIT\ntoken = '" + FAKE_SECRET + "'\n")
    assert run("check", repo, "--mask", mask, "--no-wording") == 1
    assert "secrets" in capsys.readouterr().out


def test_missing_licence_and_spdx_fail(repo, mask, capsys):
    (repo / "LICENSE").unlink()
    (repo / "extra.py").write_text("print('no licence line')\n")
    assert run("check", repo, "--mask", mask, "--no-wording") == 1
    out = capsys.readouterr().out
    assert "no LICENSE file" in out and "extra.py" in out


def test_third_party_file_listed_passes_licence(repo, mask):
    (repo / "vendor.js").write_text("console.log(1)\n")
    (repo / "THIRD_PARTY_NOTICES.md").write_text("vendor.js: MIT, from example project\n")
    assert run("check", repo, "--mask", mask, "--no-wording") == 0


def test_binary_must_be_allowed(repo, mask):
    (repo / "shot.png").write_bytes(b"\x89PNG\x00\x00data")
    assert run("check", repo, "--mask", mask, "--no-wording") == 1
    (repo / ".release-gate-allow").write_text("shot.png | BINARY | made-up demo image, checked by eye\n")
    assert run("check", repo, "--mask", mask, "--no-wording") == 0


def test_allow_entry_without_reason_cannot_run(repo, mask):
    (repo / ".release-gate-allow").write_text("notes.md | Acmecorp |\n")
    assert run("check", repo, "--mask", mask, "--no-wording") == 2


def test_missing_or_empty_mask_cannot_run(repo, tmp_path):
    assert run("check", repo, "--mask", tmp_path / "nope.txt", "--no-wording") == 2
    empty = tmp_path / "empty.txt"
    empty.write_text("# only a comment\n")
    assert run("check", repo, "--mask", empty, "--no-wording") == 2


def test_no_identity_cannot_run(repo, mask):
    sh(repo, "config", "--unset-all", "releasegate.identity")
    assert run("check", repo, "--mask", mask, "--no-wording") == 2


def test_gitleaks_missing_cannot_run(repo, mask, monkeypatch):
    monkeypatch.setattr(rg.shutil, "which", lambda name: None)
    assert run("check", repo, "--mask", mask, "--no-wording") == 2


def test_wording_unset_cannot_run(repo, mask, monkeypatch):
    monkeypatch.delenv("RELEASE_GATE_WORDING", raising=False)
    assert run("check", repo, "--mask", mask) == 2


def test_wording_hits_and_skips(repo, mask, tmp_path, capsys):
    checker = tmp_path / "wording.py"
    checker.write_text(
        "import sys\n"
        "for f in sys.argv[1:]:\n"
        "    for n, line in enumerate(open(f), 1):\n"
        "        if 'BADWORD' in line: print(f'{f}:{n}: banned: {line.strip()}')\n"
        "        if 'script' in line: print(f'{f}:{n}: script: {line.strip()}')\n"
        "sys.exit(0)\n")
    cmd = f"{sys.executable} {checker}"
    (repo / "README.md").write_text("Run the script.\n")
    assert run("check", repo, "--mask", mask, "--wording-cmd", cmd, "--wording-skip", "script") == 0
    (repo / "README.md").write_text("This is a BADWORD.\n")
    assert run("check", repo, "--mask", mask, "--wording-cmd", cmd, "--wording-skip", "script") == 1


def test_scan_path_finds_terms(tmp_path, mask, capsys):
    f = tmp_path / "x.txt"
    f.write_text("acme-box2 sent to Wile Coyote\n")
    assert run("scan-path", f, "--mask", mask) == 1
    out = capsys.readouterr().out
    assert "acme-box2" in out and "Wile Coyote" in out


def test_install_hooks_writes_untracked_hooks(repo, mask, monkeypatch):
    monkeypatch.setenv("RELEASE_GATE_MASK", str(mask))
    assert run("install-hooks", repo) == 0
    hook = repo / ".git" / "hooks" / "pre-commit"
    assert hook.exists() and os.access(hook, os.X_OK)


def test_substring_pattern_catches_identifiers_and_subdomains(tmp_path):
    m = tmp_path / "mask.txt"
    m.write_text("re: acmecorp    # company as a substring\nword: Wile Coyote\n")
    f = tmp_path / "code.py"
    f.write_text("import acmecorp_env\nURL = 'https://mail.acmecorp.example'\nACMECORP_RAW_DIR = 1\nclass AcmeCorpClient: pass\n")
    assert run("scan-path", f, "--mask", m) == 1


def test_word_after_a_dot_is_caught(tmp_path):
    m = tmp_path / "mask.txt"
    m.write_text("word: Coyote\n")
    f = tmp_path / "x.txt"
    f.write_text("see wile.Coyote for details\n")
    assert run("scan-path", f, "--mask", m) == 1


def test_wording_hits_in_unknown_format_cannot_pass(repo, mask, tmp_path):
    checker = tmp_path / "odd.py"
    checker.write_text("import sys\nprint('something went wrong somehow')\nsys.exit(1)\n")
    assert run("check", repo, "--mask", mask, "--wording-cmd", f"{sys.executable} {checker}") == 2


def test_allow_entry_naming_a_root_file_covers_its_lines_and_its_history(repo, mask):
    """An entry for README.md must cover README.md:3 now and history:<sha>:README.md later."""
    (repo / "README.md").write_text("A tool for teams.\nIt reads files.\nBuilt for Acmecorp desks.\n")
    (repo / ".release-gate-allow").write_text("README.md | ^Acmec[o]rp$ | the customer the tool is named for\n")
    sh(repo, "add", "-A")
    sh(repo, "commit", "-q", "-m", "Name the customer")
    assert run("check", repo, "--mask", mask, "--no-wording") == 0


def test_file_of_strips_line_numbers_and_history_prefix():
    assert rg.Report.file_of("README.md:38") == "README.md"
    assert rg.Report.file_of("history:abc123:docs/a.md") == "docs/a.md"
    assert rg.Report.file_of("path:docs/a.md") == "path:docs/a.md"
    assert rg.Report.file_of("commit-msg:abc123") == "commit-msg:abc123"
