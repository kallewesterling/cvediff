"""Data model for a two-image vulnerability comparison."""

from __future__ import annotations

from dataclasses import dataclass, field

# Ordered worst-first. Grype and Trivy severities are both normalised into this.
SEVERITIES = ("Critical", "High", "Medium", "Low", "Negligible", "Unknown")

SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}

# Short labels for the chips on an image card.
SEVERITY_ABBR = {
    "Critical": "Crit",
    "High": "High",
    "Medium": "Medi",
    "Low": "Low",
    "Negligible": "Negl",
    "Unknown": "Unkn",
}

# Slightly friendlier abbreviations for the static renderer.
SEVERITY_SHORT = {
    "Critical": "crit",
    "High": "high",
    "Medium": "med",
    "Low": "low",
    "Negligible": "negl",
    "Unknown": "unknown",
}


def normalise_severity(value: str | None) -> str:
    """Map a scanner's severity string onto one of SEVERITIES."""
    if not value:
        return "Unknown"
    title = value.strip().title()
    return title if title in SEVERITY_RANK else "Unknown"


@dataclass(frozen=True)
class Finding:
    """One vulnerability match against one package in one image."""

    cve: str
    severity: str
    package: str
    version: str
    pkg_type: str = ""
    fix_state: str = ""
    fix_versions: tuple[str, ...] = ()
    url: str = ""
    description: str = ""

    @property
    def key(self) -> tuple[str, str, str]:
        """Identity used to de-duplicate matches within one image."""
        return (self.cve, self.package, self.version)

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    @property
    def fix(self) -> str:
        """Human-readable fix column."""
        if self.fix_versions:
            return self.fix_versions[0]
        state = (self.fix_state or "").lower()
        if state in ("not-fixed", "wont-fix", "unknown", ""):
            return {"not-fixed": "none", "wont-fix": "wont fix"}.get(state, "-")
        return state


@dataclass
class ImageReport:
    """Everything one scan told us about one image."""

    ref: str
    label: str
    findings: list[Finding] = field(default_factory=list)
    size_bytes: int | None = None
    size_is_compressed: bool = True
    distro: str = ""
    scanner: str = ""
    digest: str = ""
    from_cache: bool = False

    @property
    def total(self) -> int:
        return len(self.findings)

    @property
    def cves(self) -> set[str]:
        return {f.cve for f in self.findings}

    def counts(self) -> dict[str, int]:
        """Findings per severity, including zeroes, worst-first."""
        out = dict.fromkeys(SEVERITIES, 0)
        for f in self.findings:
            out[f.severity] += 1
        return out

    @property
    def size_human(self) -> str:
        if self.size_bytes is None:
            return "unknown size"
        mb = self.size_bytes / 1_000_000
        size = f"{mb:,.0f}MB" if mb >= 10 else f"{mb:.1f}MB"
        return f"{size} compressed" if self.size_is_compressed else size


@dataclass
class Comparison:
    """A left/right pair plus the set arithmetic between them."""

    left: ImageReport
    right: ImageReport

    @property
    def images(self) -> tuple[ImageReport, ImageReport]:
        return (self.left, self.right)

    @property
    def shared_cves(self) -> set[str]:
        return self.left.cves & self.right.cves

    def delta(self, report: ImageReport, finding: Finding) -> str:
        """`shared` if the other image has this CVE too, else `only`."""
        other = self.right if report is self.left else self.left
        return "shared" if finding.cve in other.cves else "only"

    @property
    def removed_cves(self) -> set[str]:
        """CVEs present in the left image and gone in the right one."""
        return self.left.cves - self.right.cves

    @property
    def added_cves(self) -> set[str]:
        """CVEs the right image has that the left one does not."""
        return self.right.cves - self.left.cves
