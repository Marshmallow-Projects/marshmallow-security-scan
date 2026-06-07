"""Directory/repository-based security scanners."""

from .deprecated import scan_deprecated_functions
from .secrets import scan_secrets

__all__ = ["scan_secrets", "scan_deprecated_functions"]
