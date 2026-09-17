"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console

from .model import SEVERITIES, Comparison
from .render import render_comparison, to_dict
from .scanner import ScanError, available_backends, scan_pair

EPILOG = """\
examples:
  cvediff python:3.13-slim cgr.dev/chainguard/python:latest
  cvediff node:22 cgr.dev/chainguard/node:latest --labels upstream,chainguard
  cvediff nginx:latest cgr.dev/chainguard/nginx:latest --plain --all-severities
  cvediff redis:7 cgr.dev/chainguard/redis:latest --json report.json --plain

keys in the interactive view:
  tab      move between the two image panes and the CVE list
  space    on a pane: scope the list to that image
           in the list: show every severity, not just critical+high
  enter    full record for the selected CVE     d  cycle diff filter
  /        filter by CVE or package             s  cycle sort
  ?        all keys                             q  quit
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cvediff",
        description="Compare the known CVEs in two container images, side by side.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "baseline", help="image to compare against, e.g. python:3.13-slim"
    )
    parser.add_argument(
        "candidate", help="image to compare, e.g. cgr.dev/chainguard/python"
    )
    parser.add_argument(
        "--labels",
        help="comma-separated pane titles, e.g. 'upstream,chainguard' "
        "(default: guessed from the image references)",
    )
    parser.add_argument(
        "--scanner",
        choices=("auto", "grype", "trivy"),
        default="auto",
        help="which scanner to shell out to (default: auto, prefers grype)",
    )
    parser.add_argument(
        "--plain",
        action="store_true",
        help="print a static report instead of opening the interactive view",
    )
    parser.add_argument(
        "--all-severities",
        action="store_true",
        help="with --plain, list every severity rather than critical+high",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="with --plain, rows to print; 0 means all (default: 20)",
    )
    parser.add_argument(
        "--json", metavar="PATH", help="also write the full comparison as JSON"
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="always re-scan instead of reusing a result from the last 24 hours",
    )
    parser.add_argument(
        "--fail-on",
        choices=tuple(s.lower() for s in SEVERITIES),
        help="exit non-zero if the candidate image has a CVE at or above this severity",
    )
    return parser


def _labels(raw: str | None) -> tuple[str | None, str | None]:
    if not raw:
        return (None, None)
    parts = [p.strip() or None for p in raw.split(",")]
    parts += [None, None]
    return (parts[0], parts[1])


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(stderr=True)

    try:
        with console.status(
            f"scanning {args.baseline} and {args.candidate}…", spinner="dots"
        ):
            left, right = scan_pair(
                args.baseline,
                args.candidate,
                labels=_labels(args.labels),
                backend=args.scanner,
                use_cache=not args.no_cache,
            )
    except ScanError as exc:
        console.print(f"[bold #ff6b6b]cvediff:[/] {exc}")
        if not available_backends():
            console.print(
                "[#8b93a7]cvediff shells out to an existing scanner; "
                "it does not ship its own vulnerability database.[/]"
            )
        return 2
    except KeyboardInterrupt:
        return 130

    comparison = Comparison(left, right)

    if args.json:
        Path(args.json).write_text(json.dumps(to_dict(comparison), indent=2))
        console.print(f"[#8b93a7]wrote {args.json}[/]")

    if args.plain or not sys.stdout.isatty():
        render_comparison(
            comparison,
            Console(),
            limit=None if args.limit == 0 else args.limit,
            all_severities=args.all_severities,
        )
    else:
        from .app import CveDiffApp  # imported late: --plain should not need textual

        CveDiffApp(comparison).run()

    if args.fail_on:
        threshold = [s.lower() for s in SEVERITIES].index(args.fail_on)
        worst = min((f.rank for f in right.findings), default=len(SEVERITIES))
        if worst <= threshold:
            console.print(
                f"[bold #ff6b6b]cvediff:[/] {right.ref} has findings at or above "
                f"{args.fail_on}"
            )
            return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
