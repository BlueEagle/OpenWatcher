from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from openwatcher.core.models import Benchmark, Control, Finding


class BaseModule(ABC):
    """Abstract base class for all OpenWatcher assessment modules.

    A module is a self-contained, deterministic checker. It accepts a target
    (file path, hostname, or other identifier), runs its checks, and returns
    a list of Finding objects. Modules have no knowledge of the agent runtime,
    state store, or LLM layer.

    Subclasses must implement:
        - benchmark: the Benchmark this module assesses against
        - controls: the Control definitions this module checks
        - run(target): execute all checks and return findings
    """

    @property
    @abstractmethod
    def benchmark(self) -> Benchmark:
        """The benchmark this module assesses against."""

    @property
    @abstractmethod
    def controls(self) -> dict[str, Control]:
        """Map of control_id -> Control for every check this module can produce."""

    @abstractmethod
    def run(self, target: Path) -> list[Finding]:
        """Run all checks against target and return findings.

        Args:
            target: Path to the resource being assessed (config export,
                    directory, etc.). The module defines what it expects.

        Returns:
            List of Finding objects. An empty list means all checks passed.
        """
