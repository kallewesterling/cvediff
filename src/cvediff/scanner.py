"""Run a vulnerability scanner over an image and normalise the result.

Two backends are supported, both of which are expected on $PATH:

* grype (preferred: its JSON also reports image size and layer digests)
* trivy
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from platformdirs import user_cache_dir

from .model import Finding, ImageReport, normalise_severity

BACKENDS = ("grype", "trivy")

CACHE_TTL_SECONDS = 24 * 60 * 60

INSTALL_HINTS = {
    "grype": "brew install grype  (or: curl -sSfL https://get.anchore.io/grype | sh -s -- -b /usr/local/bin)",
    "trivy": "brew install trivy",
}


class ScanError(RuntimeError):
    """A scanner was missing, failed, or produced output we could not read."""


def available_backends() -> list[str]:
    return [name for name in BACKENDS if shutil.which(name)]


def resolve_backend(preference: str = "auto") -> str:
    """Pick a scanner binary, preferring grype."""
    found = available_backends()
    if preference != "auto":
        if not shutil.which(preference):
            hint = INSTALL_HINTS.get(preference, "")
            raise ScanError(f"{preference} is not on $PATH. Install it with:\n  {hint}")
        return preference
    if not found:
        hints = "\n".join(f"  {name}: {INSTALL_HINTS[name]}" for name in BACKENDS)
        raise ScanError(f"No supported scanner found on $PATH.\n{hints}")
    return found[0]


def default_label(ref: str) -> str:
    """Guess a short pane title for an image reference."""
    if "cgr.dev/chainguard-private/" in ref:
        return "chainguard"
    if "cgr.dev/chainguard/" in ref or ref.startswith("chainguard/"):
        return "chainguard"
    if "/" not in ref.split(":")[0]:
        return "upstream"
    return "upstream"


# --------------------------------------------------------------------------- #
# caching
# --------------------------------------------------------------------------- #


def _cache_path(ref: str, backend: str) -> Path:
    digest = hashlib.sha256(f"{backend}:{ref}".encode()).hexdigest()[:16]
    root = Path(user_cache_dir("cvediff"))
    return root / f"{backend}-{digest}.json"


def _read_cache(path: Path, ttl: int) -> dict | None:
    try:
        age = time.time() - path.stat().st_mtime
    except OSError:
        return None
    if age > ttl:
        return None
    try:
        return json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def _write_cache(path: Path, doc: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc))
    except OSError:
        pass  # a broken cache must never break a scan


# --------------------------------------------------------------------------- #
# backends
# --------------------------------------------------------------------------- #


def _run(argv: list[str], ref: str) -> dict:
    env = {**os.environ, "NO_COLOR": "1"}
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, env=env, check=False
        )
    except OSError as exc:  # pragma: no cover - depends on local $PATH
        raise ScanError(f"could not launch {argv[0]}: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        tail = "\n".join(detail[-6:]) or f"exit code {proc.returncode}"
        raise ScanError(f"{argv[0]} failed on {ref}:\n{tail}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ScanError(
            f"{argv[0]} returned output we could not parse for {ref}"
        ) from exc


def _grype_scan(ref: str) -> dict:
    return _run(["grype", "--output", "json", ref], ref)


def _grype_parse(doc: dict, ref: str, label: str) -> ImageReport:
    findings: dict[tuple[str, str, str], Finding] = {}
    for match in doc.get("matches") or []:
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        fix = vuln.get("fix") or {}
        finding = Finding(
            cve=vuln.get("id") or "",
            severity=normalise_severity(vuln.get("severity")),
            package=artifact.get("name") or "",
            version=artifact.get("version") or "",
            pkg_type=artifact.get("type") or "",
            fix_state=fix.get("state") or "",
            fix_versions=tuple(fix.get("versions") or ()),
            url=vuln.get("dataSource") or "",
            description=(vuln.get("description") or "").strip(),
        )
        findings.setdefault(finding.key, finding)

    target = (doc.get("source") or {}).get("target") or {}
    distro = doc.get("distro") or {}
    distro_name = " ".join(x for x in (distro.get("name"), distro.get("version")) if x)
    return ImageReport(
        ref=ref,
        label=label,
        findings=list(findings.values()),
        size_bytes=target.get("imageSize"),
        distro=distro_name,
        scanner="grype",
        digest=target.get("manifestDigest") or "",
    )


def _trivy_scan(ref: str) -> dict:
    return _run(["trivy", "image", "--quiet", "--format", "json", ref], ref)


def _trivy_parse(doc: dict, ref: str, label: str) -> ImageReport:
    findings: dict[tuple[str, str, str], Finding] = {}
    for result in doc.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            fixed = vuln.get("FixedVersion") or ""
            finding = Finding(
                cve=vuln.get("VulnerabilityID") or "",
                severity=normalise_severity(vuln.get("Severity")),
                package=vuln.get("PkgName") or "",
                version=vuln.get("InstalledVersion") or "",
                pkg_type=result.get("Type") or "",
                fix_state="fixed" if fixed else "not-fixed",
                fix_versions=tuple(v.strip() for v in fixed.split(",") if v.strip()),
                url=vuln.get("PrimaryURL") or "",
                description=(
                    vuln.get("Description") or vuln.get("Title") or ""
                ).strip(),
            )
            findings.setdefault(finding.key, finding)

    meta = doc.get("Metadata") or {}
    osinfo = meta.get("OS") or {}
    distro_name = " ".join(x for x in (osinfo.get("Family"), osinfo.get("Name")) if x)
    return ImageReport(
        ref=ref,
        label=label,
        findings=list(findings.values()),
        size_bytes=meta.get("Size"),
        distro=distro_name,
        scanner="trivy",
        digest=(meta.get("ImageID") or ""),
    )


_BACKENDS = {
    "grype": (_grype_scan, _grype_parse),
    "trivy": (_trivy_scan, _trivy_parse),
}


# --------------------------------------------------------------------------- #
# public API
# --------------------------------------------------------------------------- #


def scan_image(
    ref: str,
    *,
    label: str | None = None,
    backend: str = "auto",
    use_cache: bool = True,
    ttl: int = CACHE_TTL_SECONDS,
) -> ImageReport:
    """Scan one image, returning a normalised report."""
    name = resolve_backend(backend)
    run, parse = _BACKENDS[name]
    path = _cache_path(ref, name)

    cached = _read_cache(path, ttl) if use_cache else None
    doc = cached if cached is not None else run(ref)
    if cached is None and use_cache:
        _write_cache(path, doc)

    report = parse(doc, ref, label or default_label(ref))
    report.from_cache = cached is not None
    return report


def scan_pair(
    left: str,
    right: str,
    *,
    labels: tuple[str | None, str | None] = (None, None),
    backend: str = "auto",
    use_cache: bool = True,
    ttl: int = CACHE_TTL_SECONDS,
) -> tuple[ImageReport, ImageReport]:
    """Scan both images concurrently; scans are I/O bound on registry pulls."""
    resolve_backend(backend)  # fail fast, before spawning threads
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(
                scan_image,
                ref,
                label=label,
                backend=backend,
                use_cache=use_cache,
                ttl=ttl,
            )
            for ref, label in ((left, labels[0]), (right, labels[1]))
        ]
        return futures[0].result(), futures[1].result()
