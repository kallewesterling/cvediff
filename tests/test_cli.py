from __future__ import annotations

import json

import pytest

from cvediff import cli, render
from cvediff.scanner import ScanError


@pytest.fixture
def stub_scan(monkeypatch, comparison):
    monkeypatch.setattr(
        cli, "scan_pair", lambda *a, **k: (comparison.left, comparison.right)
    )
    return comparison


def test_plain_report_prints_both_cards_and_the_verdict(stub_scan, capsys):
    assert cli.main(["python:3.13-slim", "cgr.dev/chainguard/python", "--plain"]) == 0
    out = capsys.readouterr().out
    assert "upstream" in out and "chainguard" in out
    assert "3 of 4 unique CVEs gone" in out
    assert "1 still present" in out


def test_all_severities_shows_rows_the_default_view_hides(stub_scan, capsys):
    cli.main(["a", "b", "--plain", "--limit", "0"])
    default = capsys.readouterr().out
    assert "CVE-4" not in default  # negligible

    cli.main(["a", "b", "--plain", "--limit", "0", "--all-severities"])
    assert "CVE-4" in capsys.readouterr().out


def test_json_output_carries_the_findings_and_the_diff(stub_scan, tmp_path, capsys):
    path = tmp_path / "report.json"
    cli.main(["a", "b", "--plain", "--json", str(path)])
    doc = json.loads(path.read_text())
    assert [image["label"] for image in doc["images"]] == ["upstream", "chainguard"]
    assert doc["diff"] == {
        "gone": ["CVE-1", "CVE-2", "CVE-4"],
        "shared": ["CVE-3"],
        "new": ["CVE-9"],
    }
    assert doc["images"][0]["findings"][0]["cve"] == "CVE-1"


def test_fail_on_compares_against_the_candidate_image(stub_scan, capsys):
    # the candidate's worst finding is Medium
    assert cli.main(["a", "b", "--plain", "--fail-on", "medium"]) == 1
    assert cli.main(["a", "b", "--plain", "--fail-on", "high"]) == 0


def test_a_scanner_failure_is_reported_without_a_traceback(monkeypatch, capsys):
    def boom(*args, **kwargs):
        raise ScanError("grype failed on a:\nno such image")

    monkeypatch.setattr(cli, "scan_pair", boom)
    assert cli.main(["a", "b", "--plain"]) == 2
    assert "no such image" in capsys.readouterr().err


def test_labels_override_the_guessed_pane_titles():
    assert cli._labels("base,candidate") == ("base", "candidate")
    assert cli._labels("only-one") == ("only-one", None)
    assert cli._labels(None) == (None, None)


def test_big_number_art_covers_every_digit():
    for value in (0, 4, 5, 178, 1234567890):
        art = render.big_number(value)
        assert len(art.plain.splitlines()) == 5
