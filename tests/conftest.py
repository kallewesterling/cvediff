"""Fixtures built by hand so the test suite never shells out to a scanner."""

from __future__ import annotations

import pytest

from cvediff.model import Comparison, Finding, ImageReport


def finding(cve: str, severity: str, package: str, version: str = "1.0") -> Finding:
    return Finding(
        cve=cve,
        severity=severity,
        package=package,
        version=version,
        pkg_type="deb",
        fix_state="fixed",
        fix_versions=("1.1",),
        url=f"https://nvd.nist.gov/vuln/detail/{cve}",
        description=f"description for {cve}",
    )


@pytest.fixture
def comparison() -> Comparison:
    """upstream has 5 findings over 4 CVEs; candidate keeps one of them."""
    left = ImageReport(
        ref="python:3.13-slim",
        label="upstream",
        findings=[
            finding("CVE-1", "Critical", "libc6"),
            finding("CVE-1", "Critical", "libc-bin"),  # same CVE, second package
            finding("CVE-2", "High", "perl-base"),
            finding("CVE-3", "Medium", "zlib1g"),
            finding("CVE-4", "Negligible", "gzip"),
        ],
        size_bytes=151_000_000,
        distro="debian 13.6",
        scanner="grype",
    )
    right = ImageReport(
        ref="cgr.dev/chainguard/python:latest",
        label="chainguard",
        findings=[
            finding("CVE-3", "Medium", "zlib"),
            finding("CVE-9", "Low", "python-3.14"),
        ],
        size_bytes=68_000_000,
        distro="wolfi 20230201",
        scanner="grype",
    )
    return Comparison(left, right)
