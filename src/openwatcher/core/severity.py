from enum import Enum


class Severity(str, Enum):
    """Normalized severity scale used across all benchmarks and modules."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def __lt__(self, other: "Severity") -> bool:
        return _SEVERITY_ORDER[self] < _SEVERITY_ORDER[other]

    def __le__(self, other: "Severity") -> bool:
        return _SEVERITY_ORDER[self] <= _SEVERITY_ORDER[other]

    def __gt__(self, other: "Severity") -> bool:
        return _SEVERITY_ORDER[self] > _SEVERITY_ORDER[other]

    def __ge__(self, other: "Severity") -> bool:
        return _SEVERITY_ORDER[self] >= _SEVERITY_ORDER[other]


# Higher number = higher severity. Used for sorting and comparison.
_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class FindingStatus(str, Enum):
    """Lifecycle state of a finding across runs."""
    NEW = "new"                    # first time this control has failed
    ACKNOWLEDGED = "acknowledged"  # known, accepted or deferred
    RESOLVED = "resolved"          # was failing, now passing
    REOPENED = "reopened"          # was resolved, has failed again
    SUPPRESSED = "suppressed"      # permanently silenced (false positive, risk accepted)


class RunStatus(str, Enum):
    """Execution state of a run."""
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ControlStatus(str, Enum):
    """Outcome of evaluating a single control."""
    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"
    NOT_ASSESSED = "not_assessed"


class BenchmarkFramework(str, Enum):
    """The originating standard or framework for a benchmark."""
    CIS = "CIS"
    STIG = "STIG"
    NIST = "NIST"
    CUSTOM = "custom"
