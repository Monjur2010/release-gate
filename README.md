# release-gate

Refuse to release a repository that still carries private detail.

Before code leaves your machine, `release_gate.py` checks the files and the whole git history and passes only when every check runs and finds nothing:

| Check | What it looks for |
|---|---|
| mask | every term in your private mask list (names, host names, address ranges, account and ticket ids) in file contents, file and folder names, every commit's added lines, commit messages and authors |
| identity | a commit whose author or committer is not one of the identities you allow |
| attribution | generator trailers and footers (for example a Co-Authored-By line naming an assistant) in files or commit messages |
| secrets | gitleaks over the files and the full history |
| licence | a LICENSE file, and an SPDX licence line in every source file not listed in THIRD_PARTY_NOTICES.md |
| wording | an external wording checker over the docs, with categories you choose to skip |

It fails closed. A missing or empty mask list, gitleaks not installed or erroring, or a wording checker that is configured but missing stops the release with exit 2, never a pass. Files it cannot read as text (images, archives) are listed and must be allowed by name.

## Use

```bash
python3 release_gate.py check path/to/repo --mask ~/private/mask.txt --wording-cmd "python3 my_wording_check.py"
python3 release_gate.py scan-path notes.txt config.csv --mask ~/private/mask.txt
python3 release_gate.py install-hooks path/to/repo
```

Exit codes: 0 pass, 1 findings, 2 could not run.

Environment defaults: `RELEASE_GATE_MASK`, `RELEASE_GATE_WORDING`, `RELEASE_GATE_WORDING_SKIP` (comma separated).

## The mask list

Keep it outside every repository you release; it is private by nature. One entry per line:

```text
# comments start with a hash
word: Example Corp
word: Jane Example
re: \bexample-db\d+\b
re: \b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b
```

`word:` matches the whole word in any case. `re:` is a regular expression, case-insensitive unless you write `(?-i:...)`. Write examples in your docs with the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 233.252.0.0/24 for multicast, example.com) so they never collide with a real range in the list.

## Allowed identities

```bash
git config --add releasegate.identity "Your Name <you@example.com>"
```

At least one is required; a commit by anyone else is a finding.

## Allow list

`.release-gate-allow` in the repository root, one entry per line, a reason required:

```text
docs/diagram.png | BINARY | drawn from made-up data, checked by eye
README.md:* | ^example-db\d$ | documents the mask format
```

A path glob matches the file a finding is in, so `README.md` covers every line of README.md and the same file in older commits. Write the regex so the allow file does not spell out the term itself (for example `^Acmec[o]rp$`), or the allow file becomes a finding of its own.

## Hooks

`install-hooks` writes pre-commit and pre-push hooks into `.git/hooks`. They stay untracked because they hold local paths.

## Tests

```bash
python3 -m pytest tests
```

Every private term in the tests is made up, and the fake secret and trailer are built at run time, so the repository passes its own gate.

## Licence

MIT. See LICENSE.
