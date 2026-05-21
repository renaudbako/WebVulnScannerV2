"""Abstract base class for all analyzers."""
from __future__ import annotations
from abc import ABC, abstractmethod
from typing import List

from scanner.models import ParsedFile, Vulnerability


class BaseAnalyzer(ABC):
    """All analyzers implement this interface."""

    @abstractmethod
    def analyze(self, parsed_file: ParsedFile) -> List[Vulnerability]:
        """Return a list of vulnerabilities found in *parsed_file*."""
        ...
