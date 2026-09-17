"""cvediff — compare the known CVEs in two container images, side by side."""

from .model import Comparison, Finding, ImageReport

__all__ = ["Comparison", "Finding", "ImageReport"]
__version__ = "0.1.0"
