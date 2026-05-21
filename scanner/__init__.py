"""WebVulnScanner — multi-language web application vulnerability scanner."""
__version__ = "1.0.0"

from scanner.core import Scanner
from scanner.models import ScanResult, Vulnerability, Severity

__all__ = ["Scanner", "ScanResult", "Vulnerability", "Severity"]
