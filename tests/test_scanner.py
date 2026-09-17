from __future__ import annotations

import pytest

from cvediff import scanner

GRYPE_DOC = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2026-5450",
                "severity": "Critical",
                "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2026-5450",
                "description": "  a description  ",
                "fix": {"versions": ["2.41-12+deb13u4"], "state": "fixed"},
            },
            "artifact": {
                "name": "libc6",
                "version": "2.41-12+deb13u3",
                "type": "deb",
            },
        },
        # exact duplicate: grype can report the same match twice
        {
            "vulnerability": {"id": "CVE-2026-5450", "severity": "Critical"},
            "artifact": {"name": "libc6", "version": "2.41-12+deb13u3"},
        },
    ],
    "source": {
        "target": {
            "imageSize": 151_318_817,
            "manifestDigest": "sha256:abc",
        }
    },
    "distro": {"name": "debian", "version": "13.6"},
}

TRIVY_DOC = {
    "Results": [
        {
            "Type": "debian",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2026-5450",
                    "PkgName": "libc6",
                    "InstalledVersion": "2.41-12+deb13u3",
                    "FixedVersion": "2.41-12+deb13u4",
                    "Severity": "CRITICAL",
                    "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2026-5450",
                    "Description": "a description",
                },
                {
                    "VulnerabilityID": "CVE-2026-1",
                    "PkgName": "zlib1g",
                    "InstalledVersion": "1.3",
                    "Severity": "LOW",
                },
            ],
        }
    ],
    "Metadata": {"OS": {"Family": "debian", "Name": "13.6"}, "Size": 151_318_817},
}


def test_grype_output_is_normalised_and_de_duplicated():
    report = scanner._grype_parse(GRYPE_DOC, "python:3.13-slim", "upstream")
    assert report.total == 1
    finding = report.findings[0]
    assert finding.cve == "CVE-2026-5450"
    assert finding.severity == "Critical"
    assert finding.fix == "2.41-12+deb13u4"
    assert finding.description == "a description"
    assert report.size_bytes == 151_318_817
    assert report.distro == "debian 13.6"
    assert report.scanner == "grype"


def test_trivy_output_is_normalised_to_the_same_shape():
    report = scanner._trivy_parse(TRIVY_DOC, "python:3.13-slim", "upstream")
    assert report.total == 2
    assert {f.severity for f in report.findings} == {"Critical", "Low"}
    unfixed = next(f for f in report.findings if f.cve == "CVE-2026-1")
    assert unfixed.fix == "none"
    assert report.distro == "debian 13.6"


def test_missing_scanner_binary_explains_how_to_install_it(monkeypatch):
    monkeypatch.setattr(scanner.shutil, "which", lambda name: None)
    with pytest.raises(scanner.ScanError) as excinfo:
        scanner.resolve_backend("grype")
    assert "not on $PATH" in str(excinfo.value)

    with pytest.raises(scanner.ScanError) as excinfo:
        scanner.resolve_backend("auto")
    assert "No supported scanner" in str(excinfo.value)


def test_labels_are_guessed_from_the_image_reference():
    assert scanner.default_label("cgr.dev/chainguard/python:latest") == "chainguard"
    assert scanner.default_label("cgr.dev/chainguard-private/go") == "chainguard"
    assert scanner.default_label("python:3.13-slim") == "upstream"


def test_cache_round_trip_and_expiry(tmp_path):
    path = tmp_path / "scan.json"
    scanner._write_cache(path, {"matches": []})
    assert scanner._read_cache(path, ttl=3600) == {"matches": []}
    assert scanner._read_cache(path, ttl=0) is None
    assert scanner._read_cache(tmp_path / "missing.json", ttl=3600) is None


def test_a_corrupt_cache_file_is_ignored_rather_than_raising(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text("not json")
    assert scanner._read_cache(path, ttl=3600) is None
