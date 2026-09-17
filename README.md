# cvediff

Compare the known CVEs in two container images, side by side, in the terminal.

Built for answering one question quickly: *what actually changes if we swap this
base image for a Chainguard one?* It works for any two images, but the defaults
(pane labels, the baseline → candidate framing) assume that shape.

```
cvediff python:3.13-slim cgr.dev/chainguard/python:latest
```

```
 ╭─ upstream ───────────────────────────╮  ╭─ chainguard ─────────────────────────╮
 │  python:3.13-slim                    │  │  cgr.dev/chainguard/python:latest    │
 │    █     ████   ████                 │  │  █   █                               │
 │    █        █      █                 │  │  █   █                               │
 │    █       █      █                  │  │   ████                               │
 │    █      █      █                   │  │      █                               │
 │    █     █      █                    │  │      █                               │
 │  known CVEs                          │  │  known CVEs                          │
 │   Crit 7   High 62   Medi 56  …      │  │   Crit 0   High 0   Medi 3   Low 1   │
 │  151MB compressed  ·  debian 13.6    │  │  68MB compressed  ·  wolfi 20230201  │
 ╰──────────────────────────────────────╯  ╰──────────────────────────────────────╯

  upstream → chainguard   87 of 91 unique CVEs gone   ·   4 still present   ·   0 new

  image      CVE             severity  package    version          fix               diff
  upstream   CVE-2026-5450   Critical  libc-bin   2.41-12+deb13u3  2.41-12+deb13u4   only
  upstream   CVE-2026-12087  Critical  perl-base  5.40.1-6         5.40.1-6+deb13u1  only
  …
```

## Install

`cvediff` does not ship a vulnerability database — it shells out to a scanner
you already have. Install [grype] (preferred) or [trivy] first:

```sh
brew install grype
```

Then, from a clone of this repo:

```sh
uv sync
uv run cvediff --help

# or install it on your PATH
uv tool install .
```

## Keys

| key | what it does |
| --- | --- |
| `tab` / `shift+tab` | move between the two image panes and the CVE list |
| `space` | **on a pane:** scope the list to that image (again to go back)<br>**in the list:** show every severity, not just critical+high |
| `↑` / `↓` | move through CVEs |
| `enter` | full record for the selected CVE — package, fix, description |
| `o` | open the selected CVE in a browser |
| `d` | cycle the diff filter: all / unique to one image / shared by both |
| `s` | cycle sort: severity, CVE id, package |
| `/` | filter by CVE id or package name (`esc` clears) |
| `e` | export the visible rows to CSV |
| `?` | key help |
| `q` | quit |

## Non-interactive use

Piping output, or passing `--plain`, prints a static report instead of opening
the interactive view, so it works in CI logs and in screenshots:

```sh
cvediff node:22 cgr.dev/chainguard/node:latest --plain --all-severities --limit 0
cvediff redis:7 cgr.dev/chainguard/redis:latest --json report.json
cvediff app:candidate cgr.dev/chainguard/python --fail-on high   # exit 1 if the
                                                                 # candidate has
                                                                 # high or worse
```

Useful flags:

| flag | |
| --- | --- |
| `--labels base,candidate` | override the pane titles (guessed from the refs otherwise) |
| `--scanner grype\|trivy` | pick the backend explicitly (default: auto, prefers grype) |
| `--json PATH` | write the full comparison, including every finding, as JSON |
| `--no-cache` | re-scan instead of reusing a result from the last 24 hours |
| `--fail-on SEVERITY` | exit 1 if the **candidate** image has a finding at or above it |

## The scan cache

Scans are cached for 24 hours so that re-running a comparison during a demo is
instant. Results live in the platform cache directory:

| | |
| --- | --- |
| macOS | `~/Library/Caches/cvediff/` |
| Linux | `$XDG_CACHE_HOME/cvediff/`, or `~/.cache/cvediff/` |
| Windows | `%LOCALAPPDATA%\cvediff\Cache\` |

One file per image per backend, named `{backend}-{sha256(backend:ref)[:16]}.json`.
It holds the scanner's **raw JSON, verbatim** — not the parsed model — so
changing how `cvediff` reads a scan never requires invalidating anything. The
cost is size: those files are mostly CVE description prose, so a `node:22` scan
with ~2,000 matches is around 23MB while a Chainguard image is a few kilobytes.

The cache is keyed per image, not per comparison, so one `cgr.dev/chainguard/python`
scan is reused no matter what you compare it against. Failed scans are never
cached, and a cache the process cannot read or write is ignored rather than
treated as an error.

Two things to be aware of:

* **The key is the image reference, not the resolved digest.** A mutable tag
  like `:latest` will keep serving the previous scan for up to 24 hours after
  the tag has moved. Use `--no-cache` when you need to be certain you are
  looking at what the registry serves right now.
* **`--no-cache` bypasses the cache in both directions.** It skips the read
  *and* the write, so it does not refresh the stored entry — it is a bypass
  flag, not a refresh flag.

Expired entries are ignored but not deleted; they are only overwritten when you
scan that reference again. To reclaim the space, delete the directory:

```sh
rm -rf ~/Library/Caches/cvediff
```

This is unrelated to grype's own vulnerability database in `~/.cache/grype`,
which `cvediff` never touches.

## How the numbers are counted

* The big number on each card is **findings** — one CVE matched against one
  package. The same CVE often matches several packages in one image, so this is
  always ≥ the number of distinct CVE ids.
* The verdict line under the cards is counted in **unique CVE ids**, because
  "how many distinct vulnerabilities did we get rid of" is the question that
  matters when comparing bases.
* `diff` on each row compares CVE ids only, not package versions. A row is
  `shared` when the other image has the same CVE against any package.
* Sizes come from the scanner's view of the image manifest, so for a registry
  image it is the **compressed** layer total — smaller than what `docker images`
  reports for the same image.
* Severity is whatever the scanner says. grype and trivy disagree on some CVEs,
  so don't compare a grype run against a trivy run.

## Development

```sh
uv run pytest
```

The tests build their fixtures by hand and never shell out to a scanner, so the
suite runs offline in a couple of seconds. The interactive view is tested
headlessly through Textual's `run_test` pilot.

[grype]: https://github.com/anchore/grype
[trivy]: https://github.com/aquasecurity/trivy
