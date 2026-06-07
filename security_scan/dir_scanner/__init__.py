"""Directory/repository-based security scanners."""

from .secrets import scan_secrets
from .deprecated import scan_deprecated_functions

__all__ = ["scan_secrets", "scan_deprecated_functions"]
