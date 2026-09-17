from __future__ import annotations

from cvediff.model import Finding, ImageReport, normalise_severity


def test_counts_cover_every_severity(comparison):
    counts = comparison.left.counts()
    assert counts == {
        "Critical": 2,
        "High": 1,
        "Medium": 1,
        "Low": 0,
        "Negligible": 1,
        "Unknown": 0,
    }
    # the card total is findings, not unique CVE ids
    assert comparison.left.total == 5
    assert len(comparison.left.cves) == 4


def test_diff_is_computed_over_unique_cve_ids(comparison):
    assert comparison.shared_cves == {"CVE-3"}
    assert comparison.removed_cves == {"CVE-1", "CVE-2", "CVE-4"}
    assert comparison.added_cves == {"CVE-9"}


def test_delta_labels_each_side_against_the_other(comparison):
    left_shared = next(f for f in comparison.left.findings if f.cve == "CVE-3")
    left_only = next(f for f in comparison.left.findings if f.cve == "CVE-2")
    assert comparison.delta(comparison.left, left_shared) == "shared"
    assert comparison.delta(comparison.left, left_only) == "only"

    right_new = next(f for f in comparison.right.findings if f.cve == "CVE-9")
    assert comparison.delta(comparison.right, right_new) == "only"


def test_unknown_severities_do_not_crash_the_ranking():
    assert normalise_severity(None) == "Unknown"
    assert normalise_severity("CRITICAL") == "Critical"
    assert normalise_severity("something else") == "Unknown"
    assert Finding("CVE-X", normalise_severity("moderate"), "p", "1").rank >= 0


def test_fix_column_distinguishes_no_fix_from_an_available_one():
    available = Finding("CVE-X", "High", "p", "1", fix_versions=("2.0",))
    assert available.fix == "2.0"
    assert Finding("CVE-X", "High", "p", "1", fix_state="not-fixed").fix == "none"
    assert Finding("CVE-X", "High", "p", "1", fix_state="wont-fix").fix == "wont fix"


def test_size_is_labelled_as_compressed_when_it_comes_from_a_registry():
    report = ImageReport(ref="x", label="x", size_bytes=151_000_000)
    assert report.size_human == "151MB compressed"
    assert ImageReport(ref="x", label="x").size_human == "unknown size"
