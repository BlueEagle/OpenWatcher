"""CIS Section 8 — Decryption checks."""
from __future__ import annotations

from openwatcher.core.models import Finding
from openwatcher.core.severity import Severity
from openwatcher.modules.panos.parser import PANOSConfig

BENCHMARK_ID = "CIS_PANOS_11"


def _finding(control_id, title, detail, target, severity=Severity.MEDIUM, evidence="", native_severity="Level 1"):
    return Finding(control_id=control_id, benchmark_id=BENCHMARK_ID, target=target,
                   title=title, detail=detail, evidence=evidence, severity=severity, native_severity=native_severity)


def check_8_1(config: PANOSConfig) -> Finding | None:
    """8.1 — Ensure SSL Forward Proxy Policy for traffic destined to the Internet is configured."""
    rules = config.decryption_rules()
    has_fp = any(r.ssl_forward_proxy and not r.disabled for r in rules)
    if not has_fp:
        return _finding("8.1", "No SSL Forward Proxy decryption policy configured",
                        "Without SSL Forward Proxy, the firewall cannot inspect encrypted outbound "
                        "traffic (70-80% of all traffic) for threats or policy violations.",
                        str(config.source_path), Severity.HIGH)
    return None


def check_8_2(config: PANOSConfig) -> Finding | None:
    """8.2 — Ensure SSL Inbound Inspection for all untrusted traffic to SSL/TLS servers."""
    # This is a manual check — we can hint based on whether any inbound inspection rules exist
    rules = config.decryption_rules()
    has_inbound = any(r.ssl_inbound_inspection and not r.disabled for r in rules)
    if not has_inbound:
        return _finding("8.2", "No SSL Inbound Inspection decryption policy configured",
                        "Without SSL Inbound Inspection, the firewall cannot protect "
                        "SSL/TLS-enabled servers from many threat types.",
                        str(config.source_path), Severity.MEDIUM)
    return None


def check_8_3(config: PANOSConfig) -> Finding | None:
    """8.3 — Ensure the Certificate used for Decryption is Trusted (Manual)."""
    return _finding("8.3", "Decryption certificate trust requires manual verification",
                    "CIS L2 requires the CA certificate used for SSL Forward Proxy to be trusted "
                    "by target clients. Verify the certificate is from a trusted CA and is deployed "
                    "to all client trust stores.",
                    str(config.source_path), Severity.INFO, native_severity="Level 2")


CHECKS: dict[str, callable] = {
    "8.1": check_8_1,
    "8.2": check_8_2,
    "8.3": check_8_3,
}
