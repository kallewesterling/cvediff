"""Drive the interactive view headlessly and assert on its visible state."""

from __future__ import annotations

import pytest

from cvediff.app import CveDiffApp, ImageCard

pytestmark = pytest.mark.asyncio


async def test_table_starts_on_critical_and_high_only(comparison):
    app = CveDiffApp(comparison)
    async with app.run_test(size=(140, 40)):
        # left: CVE-1 twice + CVE-2. right: nothing above medium.
        assert len(app._rows) == 3
        assert "critical+high" in app.status_text().plain


async def test_space_in_the_table_expands_to_every_severity(comparison):
    app = CveDiffApp(comparison)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("space")
        assert len(app._rows) == 7  # every finding from both images
        await pilot.press("space")
        assert len(app._rows) == 3


async def test_tab_reaches_the_cards_and_space_scopes_the_table(comparison):
    app = CveDiffApp(comparison)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("shift+tab", "shift+tab")
        assert isinstance(app.focused, ImageCard)
        assert app.focused.side == "left"

        await pilot.press("space")
        assert app.scope == "left"
        assert {report.label for report, _ in app._rows} == {"upstream"}
        assert app.query_one("#card-left", ImageCard).has_class("scoped")

        await pilot.press("space")  # pressing again goes back to both images
        assert app.scope == "both"

        await pilot.press("tab", "space")
        assert app.scope == "right"
        # the candidate has no critical or high findings at all
        assert app._rows == []


async def test_diff_filter_cycles_through_unique_and_shared(comparison):
    app = CveDiffApp(comparison)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("space")  # show every severity
        await pilot.press("d")
        assert app.delta == "only"
        assert all(f.cve != "CVE-3" for _, f in app._rows)

        await pilot.press("d")
        assert app.delta == "shared"
        assert {f.cve for _, f in app._rows} == {"CVE-3"}


async def test_search_filters_by_cve_or_package(comparison):
    app = CveDiffApp(comparison)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("space", "slash")
        app.query_one("#search").value = "perl"
        await pilot.pause()
        assert {f.package for _, f in app._rows} == {"perl-base"}


async def test_enter_opens_the_detail_screen_for_the_selected_row(comparison):
    app = CveDiffApp(comparison)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("enter")
        await pilot.pause()
        assert app.screen.finding.cve == "CVE-1"
        await pilot.press("escape")


async def test_sort_cycles_without_losing_rows(comparison):
    app = CveDiffApp(comparison)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("space")
        for expected in ("cve", "package", "severity"):
            await pilot.press("s")
            assert app.sort == expected
            assert len(app._rows) == 7


async def test_export_writes_the_visible_rows(comparison, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    app = CveDiffApp(comparison)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("e")
        written = list(tmp_path.glob("cvediff-*.csv"))
        assert len(written) == 1
        lines = written[0].read_text().splitlines()
        assert lines[0].startswith("image,ref,cve")
        assert len(lines) == 4  # header + the three critical/high rows


async def test_typing_in_search_is_not_stolen_by_bindings(comparison):
    app = CveDiffApp(comparison)
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("space", "slash")
        # 'e' and 's' and 'd' are all app bindings; they must reach the Input
        await pilot.press("p", "e", "r", "l")
        await pilot.pause()
        assert app.query_one("#search").value == "perl"
        assert app.query == "perl"
        assert {f.package for _, f in app._rows} == {"perl-base"}
        await pilot.press("escape")
        await pilot.pause()
        assert app.query == ""
        assert app.query_one("#search").display is False
