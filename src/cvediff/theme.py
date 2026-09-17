"""Shared colours for the cards, the table and the plain renderer."""

from __future__ import annotations

# foreground / chip background per severity
SEVERITY_COLORS: dict[str, str] = {
    "Critical": "#ff6b6b",
    "High": "#f5a05a",
    "Medium": "#e8d44d",
    "Low": "#7ec97e",
    "Negligible": "#8b93a7",
    "Unknown": "#8b93a7",
}

SEVERITY_CHIP_BG: dict[str, str] = {
    "Critical": "#2e1519",
    "High": "#2d2013",
    "Medium": "#2b2911",
    "Low": "#16261a",
    "Negligible": "#1b1e26",
    "Unknown": "#1b1e26",
}

EMPTY_CHIP_FG = "#565d70"
EMPTY_CHIP_BG = "#161922"

DELTA_COLORS = {
    "only": "#8b93a7",
    "shared": "#c3a0f0",
}
