"""Static, non-interactive rendering — for CI logs, pipes and screenshots."""

from __future__ import annotations

from dataclasses import asdict

from rich.align import Align
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .model import SEVERITY_SHORT, Comparison, ImageReport
from .theme import DELTA_COLORS, SEVERITY_COLORS

# Digit art for the headline CVE count, matching the TUI's big numbers.
BIG_DIGITS = {
    "0": (" ███ ", "█   █", "█   █", "█   █", " ███ "),
    "1": ("  █  ", "  █  ", "  █  ", "  █  ", "  █  "),
    "2": (" ███ ", "    █", " ███ ", "█    ", " ████"),
    "3": (" ███ ", "    █", " ███ ", "    █", " ███ "),
    "4": ("█   █", "█   █", " ████", "    █", "    █"),
    "5": (" ████", "█    ", " ███ ", "    █", " ███ "),
    "6": (" ███ ", "█    ", "████ ", "█   █", " ███ "),
    "7": (" ████", "    █", "   █ ", "  █  ", " █   "),
    "8": (" ███ ", "█   █", " ███ ", "█   █", " ███ "),
    "9": (" ███ ", "█   █", " ████", "    █", " ███ "),
}


def big_number(value: int) -> Text:
    digits = [BIG_DIGITS[d] for d in str(value)]
    lines = ["  ".join(d[row] for d in digits) for row in range(5)]
    return Text("\n".join(lines), style="bold white")


def _chips(report: ImageReport, names: tuple[str, ...]) -> Text:
    """One line of `critical 7   high 62` pairs, kept short enough not to wrap."""
    counts = report.counts()
    out = Text(no_wrap=True, overflow="ellipsis")
    for name in names:
        count = counts[name]
        if name in ("Negligible", "Unknown") and count == 0:
            continue
        style = SEVERITY_COLORS[name] if count else "#565d70"
        out.append(f"{SEVERITY_SHORT[name]} ", style="#8b93a7")
        out.append(f"{count}   ", style=f"bold {style}")
    return out


def _card(report: ImageReport, accent: str) -> Panel:
    body = Group(
        Text(report.ref, style="#8b93a7"),
        Text(""),
        big_number(report.total),
        Text("known CVEs", style="#8b93a7"),
        Text(""),
        _chips(report, ("Critical", "High")),
        _chips(report, ("Medium", "Low", "Negligible", "Unknown")),
        Text(
            "  ·  ".join(x for x in (report.size_human, report.distro) if x),
            style="#6d7590",
        ),
    )
    return Panel(
        body,
        title=Text(report.label, style="bold white"),
        title_align="left",
        border_style=accent,
        padding=(1, 2),
    )


def _accent(report: ImageReport) -> str:
    counts = report.counts()
    if counts["Critical"]:
        return "#ff6b6b"
    if counts["High"]:
        return "#f5a05a"
    return "#7ec97e"


def verdict_text(comparison: Comparison) -> Text:
    """One line of set arithmetic: what moving baseline → candidate buys you.

    Counted in *unique CVE ids*, not findings — a single CVE often matches
    several packages in the same image, so the card totals are always larger.
    """
    left, right = comparison.images
    gone = len(comparison.removed_cves)
    added = len(comparison.added_cves)
    shared = len(comparison.shared_cves)
    unique = len(left.cves)

    line = Text()
    line.append(f"{left.label} → {right.label}", style="bold")
    line.append("   ")
    line.append(f"{gone} of {unique} unique CVEs gone", style="#7ec97e")
    line.append("   ·   ", style="#3c4354")
    line.append(f"{shared} still present", style="#e8d44d" if shared else "#8b93a7")
    line.append("   ·   ", style="#3c4354")
    line.append(f"{added} new", style="#ff6b6b" if added else "#8b93a7")
    if left.size_bytes and right.size_bytes:
        delta = (right.size_bytes - left.size_bytes) / left.size_bytes * 100
        line.append("   ·   ", style="#3c4354")
        line.append(f"{delta:+.0f}% size", style="#8b93a7")
    return line


def render_comparison(
    comparison: Comparison,
    console: Console,
    *,
    limit: int | None = 20,
    all_severities: bool = False,
) -> None:
    """Print the two cards, the verdict line and a findings table."""
    left, right = comparison.images

    cards = Table.grid(expand=True, padding=(0, 1))
    cards.add_column(ratio=1)
    cards.add_column(ratio=1)
    cards.add_row(_card(left, _accent(left)), _card(right, _accent(right)))
    console.print(cards)

    console.print(Align.left(verdict_text(comparison)))
    console.print()

    table = Table(box=None, header_style="bold #8b93a7", pad_edge=False)
    table.add_column("image", no_wrap=True)
    table.add_column("CVE", no_wrap=True)
    table.add_column("severity", no_wrap=True)
    table.add_column("package", no_wrap=True, overflow="ellipsis", max_width=26)
    table.add_column("version", no_wrap=True, overflow="ellipsis", max_width=24)
    table.add_column("fix", no_wrap=True, overflow="ellipsis", max_width=20)
    table.add_column("diff", no_wrap=True)

    pairs = [(r, f) for r in comparison.images for f in r.findings]
    if not all_severities:
        pairs = [p for p in pairs if p[1].severity in ("Critical", "High")]
    pairs.sort(key=lambda p: (p[1].rank, p[0].label, p[1].package, p[1].cve))

    shown = pairs if limit is None else pairs[:limit]
    for report, finding in shown:
        delta = comparison.delta(report, finding)
        table.add_row(
            report.label,
            finding.cve,
            Text(finding.severity, style=SEVERITY_COLORS[finding.severity]),
            finding.package,
            Text(finding.version, style="#8b93a7"),
            Text(finding.fix, style="#8b93a7"),
            Text(delta, style=DELTA_COLORS[delta]),
        )
    console.print(table)

    hidden = len(pairs) - len(shown)
    notes = []
    if not all_severities:
        notes.append("critical+high only; --all-severities for the rest")
    if hidden > 0:
        notes.append(f"{hidden} more rows; --limit 0 for all")
    if notes:
        console.print(Text("  " + "  ·  ".join(notes), style="#6d7590"))


def to_dict(comparison: Comparison) -> dict:
    """Machine-readable form of the whole comparison."""
    return {
        "scanner": comparison.left.scanner,
        "images": [
            {
                "ref": report.ref,
                "label": report.label,
                "distro": report.distro,
                "size_bytes": report.size_bytes,
                "digest": report.digest,
                "total": report.total,
                "counts": report.counts(),
                "findings": [asdict(f) for f in report.findings],
            }
            for report in comparison.images
        ],
        "diff": {
            "gone": sorted(comparison.removed_cves),
            "shared": sorted(comparison.shared_cves),
            "new": sorted(comparison.added_cves),
        },
    }
