# Precision dry run

Measures how often the scanner is right on real code, before a release. It is
**not** part of PR CI: it needs the network and takes minutes. The PR-CI check
is `tests/codescan/coverage_test.go`.

## Run it

```bash
bash tests/codescan/precision/run.sh [SCRATCH_DIR] [REPO_NAME ...]
```

- `SCRATCH_DIR` defaults to `${TMPDIR:-/tmp}/kk-precision` and must be outside
  the repository. Fetched sources, scan output and the sheets all live there.
  Never commit any of it.
- Naming repositories from `repos.txt` limits the run (`run.sh "$SCRATCH" flask`).
- `KK_SCAN=/path/to/kryptkeeper-scan` skips the build step.
- Needs `git`, `jq` and Go (to build the scanner).

For each pinned repository it shallow-fetches the exact commit, runs
`kryptkeeper-scan code <dir> --format json --fail-on none --allow-partial`, and
writes:

- `triage.csv`: one row per finding with `repo,commit,rule,code,severity,confidence,path,line,verdict,note`
- `summary.txt`: findings per rule per repository, and totals per rule
- `out/<repo>/`: the raw JSON result and the scanner's stderr

## Fill in verdicts

Open `triage.csv` and set `verdict` on each row to one of:

- `tp`: a real weakness, or a real inventory item the rule is meant to report
- `fp`: the rule fired on code that is not what it describes (put the reason in `note`)
- `unsure`: needs the owner's context

Read the code at `path:line` in `src/<repo>` at the pinned commit. Private
keys under test or fixture paths are real findings by design (`tp`), but note
`test fixture` so the severity policy can be judged separately. A rule's
precision is `tp / (tp + fp)`; sample at most 50 rows per rule when a rule
fires more often than that, and say so in `note`.

## How W42-18 uses it

W42-18 runs this sheet, triages every row of each rule that fired, and fixes
or tunes rules whose precision falls short of the release bar. A fix must add
a negative sample to the rule's corpus (`tests/codescan/corpus/` or the syntax
testdata) so the coverage harness keeps the false positive from returning. When
a repository's content changes the picture, bump its commit in `repos.txt`
deliberately: the pin is what makes two runs comparable.

`repos.txt` is `name|url|commit|licence|languages|kind`, mixing crypto
libraries and ordinary applications across Go, Java, Python, JavaScript,
TypeScript and C#.
