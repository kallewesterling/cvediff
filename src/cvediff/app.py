"""The cvediff terminal UI: two image cards over one findings table.

Navigation model
----------------
* ``tab`` / ``shift+tab`` move between the three panes (left card, right card,
  findings table).
* ``space`` acts on the focused pane. On a card it scopes the table to that
  image (press again to go back to both). In the table it expands the listing
  from critical+high only to every severity.
"""

from __future__ import annotations

import csv
import webbrowser
from datetime import datetime
from pathlib import Path

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Footer, Header, Input, Static

from .model import SEVERITIES, SEVERITY_ABBR, Comparison, Finding, ImageReport
from .render import big_number, verdict_text
from .theme import (
    DELTA_COLORS,
    EMPTY_CHIP_BG,
    EMPTY_CHIP_FG,
    SEVERITY_CHIP_BG,
    SEVERITY_COLORS,
)

# Severities shown before the table is expanded with `space`.
HEADLINE_SEVERITIES = ("Critical", "High")

SORTS = ("severity", "cve", "package")


def severity_chips(report: ImageReport) -> Text:
    """The `Crit 7  High 61  Medi 52 …` row under a big CVE count."""
    counts = report.counts()
    out = Text()
    for name in SEVERITIES:
        count = counts[name]
        if name in ("Negligible", "Unknown") and count == 0:
            continue  # only show these when they actually occur
        fg = SEVERITY_COLORS[name] if count else EMPTY_CHIP_FG
        bg = SEVERITY_CHIP_BG[name] if count else EMPTY_CHIP_BG
        out.append(f" {SEVERITY_ABBR[name]} {count} ", style=f"{fg} on {bg}")
        out.append(" ")
    return out


class ImageCard(Vertical):
    """One focusable summary pane for an image."""

    can_focus = True

    def __init__(self, report: ImageReport, side: str) -> None:
        super().__init__(id=f"card-{side}")
        self.report = report
        self.side = side

    def compose(self) -> ComposeResult:
        yield Static(self.report.label, classes="card-label")
        yield Static(self.report.ref, classes="card-ref")
        yield Static(big_number(self.report.total), classes="card-count")
        yield Static("known CVEs", classes="card-caption")
        yield Static(severity_chips(self.report), classes="card-chips")
        yield Static(self._meta(), classes="card-meta")

    def _meta(self) -> str:
        bits = [self.report.size_human]
        if self.report.distro:
            bits.append(self.report.distro)
        return "  ·  ".join(bits)

    def set_scoped(self, scoped: bool) -> None:
        self.set_class(scoped, "scoped")


class FindingsTable(DataTable):
    """The CVE list. Row keys encode which side each finding came from."""

    BINDINGS = [Binding("o", "open_url", "open CVE in browser", show=False)]

    def action_open_url(self) -> None:
        self.app.action_open_url()


class CveDetail(ModalScreen[None]):
    """Full record for one finding."""

    BINDINGS = [
        Binding("escape,enter,space,q", "dismiss", "close"),
        Binding("o", "open_url", "open in browser"),
    ]

    def __init__(self, finding: Finding, report: ImageReport) -> None:
        super().__init__()
        self.finding = finding
        self.report = report

    def compose(self) -> ComposeResult:
        f = self.finding
        with VerticalScroll(id="detail"):
            yield Static(Text(f.cve, style="bold"), classes="detail-title")
            yield Static(
                Text(f.severity, style=f"bold {SEVERITY_COLORS[f.severity]}"),
                classes="detail-severity",
            )
            rows = [
                ("image", f"{self.report.label}  ({self.report.ref})"),
                ("package", f"{f.package} {f.version}"),
                ("type", f.pkg_type or "-"),
                ("fix", f.fix),
                ("source", f.url or "-"),
            ]
            for name, value in rows:
                line = Text()
                line.append(f"{name:<9}", style="#8b93a7")
                line.append(value)
                yield Static(line, classes="detail-row")
            if f.description:
                yield Static(f.description, classes="detail-description")
            yield Static("esc close   ·   o open in browser", classes="detail-hint")

    def action_open_url(self) -> None:
        if self.finding.url:
            webbrowser.open(self.finding.url)


class HelpScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape,question_mark,q", "dismiss", "close")]

    HELP = [
        ("tab / shift+tab", "move between the two image panes and the CVE list"),
        ("space", "on a card: scope the list to that image only"),
        ("", "in the list: show every severity, not just critical+high"),
        ("up / down", "move through CVEs"),
        ("enter", "open the full record for the selected CVE"),
        ("o", "open the selected CVE in a browser"),
        ("d", "cycle: all CVEs / only in one image / shared by both"),
        ("s", "cycle sort: severity, CVE id, package"),
        ("/", "filter by CVE id or package name"),
        ("e", "export the visible rows to CSV"),
        ("q", "quit"),
    ]

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="help"):
            yield Static(Text("keys", style="bold"), classes="detail-title")
            for key, description in self.HELP:
                line = Text()
                line.append(f"{key:>16}", style="#7ec97e" if key else "")
                line.append("   ")
                line.append(description, style="#c8ccd8")
                yield Static(line, classes="detail-row")


class CveDiffApp(App[None]):
    CSS_PATH = "app.tcss"
    TITLE = "cvediff"

    BINDINGS = [
        Binding("space", "activate", "expand / scope"),
        Binding("enter", "show_detail", "detail", show=False),
        Binding("d", "cycle_delta", "diff"),
        Binding("s", "cycle_sort", "sort"),
        Binding("slash", "search", "find"),
        Binding("e", "export", "export"),
        Binding("question_mark", "help", "help"),
        Binding("q,ctrl+c", "quit", "quit"),
    ]

    def __init__(self, comparison: Comparison) -> None:
        super().__init__()
        self.comparison = comparison
        self.scope = "both"  # both | left | right
        self.expanded = False  # False = critical+high only
        self.delta = "all"  # all | only | shared
        self.sort = "severity"
        self.query = ""
        self._rows: list[tuple[ImageReport, Finding]] = []
        self.sub_title = (
            f"{comparison.left.ref}  vs  {comparison.right.ref}"
            f"   ·   {comparison.left.scanner}"
        )

    # ---------------------------------------------------------------- layout

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="cards"):
            yield ImageCard(self.comparison.left, "left")
            yield ImageCard(self.comparison.right, "right")
        yield Static(verdict_text(self.comparison), id="verdict")
        yield Static(id="status")
        yield FindingsTable(id="findings", cursor_type="row", zebra_stripes=True)
        yield Input(placeholder="filter by CVE or package…", id="search")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(FindingsTable)
        table.add_column("image", width=12)
        table.add_column("CVE", width=20)
        table.add_column("severity", width=9)
        table.add_column("package", width=22)
        table.add_column("version", width=22)
        table.add_column("fix", width=17)
        table.add_column("diff", width=8)
        self.refresh_rows()
        table.focus()

    # ------------------------------------------------------------ row model

    def visible_findings(self) -> list[tuple[ImageReport, Finding]]:
        """Apply scope, severity, delta and search filters, then sort."""
        reports: list[ImageReport] = []
        if self.scope in ("both", "left"):
            reports.append(self.comparison.left)
        if self.scope in ("both", "right"):
            reports.append(self.comparison.right)

        query = self.query.strip().lower()
        pairs: list[tuple[ImageReport, Finding]] = []
        for report in reports:
            for finding in report.findings:
                if not self.expanded and finding.severity not in HEADLINE_SEVERITIES:
                    continue
                if (
                    self.delta != "all"
                    and self.comparison.delta(report, finding) != self.delta
                ):
                    continue
                if query and query not in f"{finding.cve} {finding.package}".lower():
                    continue
                pairs.append((report, finding))

        if self.sort == "cve":
            pairs.sort(key=lambda p: (p[1].cve, p[0].label))
        elif self.sort == "package":
            pairs.sort(key=lambda p: (p[1].package, p[1].rank, p[1].cve))
        else:
            pairs.sort(key=lambda p: (p[1].rank, p[0].label, p[1].package, p[1].cve))
        return pairs

    def refresh_rows(self) -> None:
        table = self.query_one(FindingsTable)
        table.clear()
        self._rows.clear()

        self._rows = self.visible_findings()
        for report, finding in self._rows:
            delta = self.comparison.delta(report, finding)
            table.add_row(
                Text(report.label, style="#c8ccd8"),
                Text(finding.cve),
                Text(finding.severity, style=SEVERITY_COLORS[finding.severity]),
                Text(finding.package),
                Text(finding.version, style="#8b93a7"),
                Text(finding.fix, style="#8b93a7"),
                Text(delta, style=DELTA_COLORS[delta]),
            )

        self.query_one("#card-left", ImageCard).set_scoped(self.scope == "left")
        self.query_one("#card-right", ImageCard).set_scoped(self.scope == "right")
        self.query_one("#status", Static).update(self.status_text())

    def status_text(self) -> Text:
        """The `69 of 181 findings · scope … · severity …` line."""
        shown = len(self._rows)
        total = self.comparison.left.total + self.comparison.right.total
        scope = {
            "both": "both images",
            "left": self.comparison.left.label,
            "right": self.comparison.right.label,
        }[self.scope]
        severity = (
            "all severities" if self.expanded else "critical+high  (space for all)"
        )
        delta = {
            "all": "all",
            "only": "unique to one image",
            "shared": "shared by both",
        }[self.delta]

        line = Text()
        line.append(f"{shown}", style="bold")
        line.append(f" of {total} findings", style="#8b93a7")
        for name, value in (
            ("scope", scope),
            ("severity", severity),
            ("diff", delta),
            ("sort", self.sort),
        ):
            line.append("   ·   ", style="#3c4354")
            line.append(f"{name} ", style="#8b93a7")
            line.append(value)
        if self.query:
            line.append("   ·   ", style="#3c4354")
            line.append("filter ", style="#8b93a7")
            line.append(self.query, style="#7ec97e")
        return line

    # -------------------------------------------------------------- actions

    def action_activate(self) -> None:
        """`space`: meaning depends on which pane has focus."""
        focused = self.focused
        if isinstance(focused, ImageCard):
            self.scope = "both" if self.scope == focused.side else focused.side
        else:
            self.expanded = not self.expanded
        self.refresh_rows()

    def _selected(self) -> tuple[ImageReport, Finding] | None:
        """Rows are added in `self._rows` order, so the cursor index matches."""
        row = self.query_one(FindingsTable).cursor_row
        if 0 <= row < len(self._rows):
            return self._rows[row]
        return None

    def action_show_detail(self) -> None:
        if isinstance(self.focused, ImageCard):
            self.query_one(FindingsTable).focus()
            return
        selected = self._selected()
        if selected:
            report, finding = selected
            self.push_screen(CveDetail(finding, report))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()
        self.action_show_detail()

    def action_open_url(self) -> None:
        selected = self._selected()
        if selected and selected[1].url:
            webbrowser.open(selected[1].url)
            self.notify(f"opened {selected[1].cve}")

    def action_cycle_delta(self) -> None:
        order = ("all", "only", "shared")
        self.delta = order[(order.index(self.delta) + 1) % len(order)]
        self.refresh_rows()

    def action_cycle_sort(self) -> None:
        self.sort = SORTS[(SORTS.index(self.sort) + 1) % len(SORTS)]
        self.refresh_rows()

    def action_search(self) -> None:
        search = self.query_one("#search", Input)
        search.display = True
        search.focus()

    def action_help(self) -> None:
        self.push_screen(HelpScreen())

    def action_export(self) -> None:
        path = Path.cwd() / f"cvediff-{datetime.now():%Y%m%d-%H%M%S}.csv"
        with path.open("w", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                [
                    "image",
                    "ref",
                    "cve",
                    "severity",
                    "package",
                    "version",
                    "fix",
                    "delta",
                ]
            )
            for report, finding in self.visible_findings():
                writer.writerow(
                    [
                        report.label,
                        report.ref,
                        finding.cve,
                        finding.severity,
                        finding.package,
                        finding.version,
                        finding.fix,
                        self.comparison.delta(report, finding),
                    ]
                )
        self.notify(f"wrote {path.name}")

    # --------------------------------------------------------------- search

    def on_input_changed(self, event: Input.Changed) -> None:
        self.query = event.value
        self.refresh_rows()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.input.display = False
        self.query_one(FindingsTable).focus()

    def on_key(self, event) -> None:
        search = self.query_one("#search", Input)
        if event.key == "escape" and search.has_focus:
            search.value = ""
            search.display = False
            self.query_one(FindingsTable).focus()
            event.stop()
