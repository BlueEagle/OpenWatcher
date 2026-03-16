"""Tests for CIS PAN-OS benchmark check functions.

Uses the sample config fixture which represents a partially-compliant
firewall — some checks should pass, some should fail.
"""
from pathlib import Path

import pytest

from openwatcher.modules.panos.parser import PANOSConfig
from openwatcher.modules.panos.cis_benchmark import CISPANOSBenchmark, _ALL_CHECKS

# Section 1
from openwatcher.modules.panos.checks.device_setup import (
    check_1_1_1_1, check_1_1_1_2, check_1_1_2, check_1_1_3,
    check_1_2_1, check_1_2_2, check_1_2_3, check_1_2_4, check_1_2_5,
    check_1_3_1, check_1_3_2, check_1_3_3, check_1_3_4,
    check_1_3_5, check_1_3_6, check_1_3_7, check_1_3_8,
    check_1_3_9, check_1_3_10, check_1_4_1, check_1_4_2,
    check_1_5_1, check_1_6_1, check_1_6_2, check_1_6_3, check_1_7_1,
)
# Section 2
from openwatcher.modules.panos.checks.user_identification import (
    check_2_1, check_2_2, check_2_3, check_2_4,
    check_2_5, check_2_6, check_2_7, check_2_8,
)
# Section 3
from openwatcher.modules.panos.checks.high_availability import (
    check_3_1, check_3_2, check_3_3,
)
# Section 4
from openwatcher.modules.panos.checks.dynamic_updates import (
    check_4_1, check_4_2,
)
# Section 5
from openwatcher.modules.panos.checks.wildfire import (
    check_5_1, check_5_2, check_5_3, check_5_4,
    check_5_5, check_5_6, check_5_7, check_5_8,
)
# Section 6
from openwatcher.modules.panos.checks.security_profiles import (
    check_6_1, check_6_2, check_6_3, check_6_4, check_6_5,
    check_6_6, check_6_7, check_6_8, check_6_9, check_6_10,
    check_6_11, check_6_12, check_6_13, check_6_14, check_6_15,
    check_6_16, check_6_17, check_6_18, check_6_19,
    check_6_20, check_6_21, check_6_22, check_6_23, check_6_24, check_6_25,
)
# Section 7
from openwatcher.modules.panos.checks.security_policies import (
    check_7_1, check_7_2, check_7_3, check_7_4,
)
# Section 8
from openwatcher.modules.panos.checks.decryption import (
    check_8_1, check_8_2, check_8_3,
)


FIXTURE = Path(__file__).parent / "fixtures" / "panos" / "sample-running-config.xml"


@pytest.fixture
def config() -> PANOSConfig:
    return PANOSConfig.from_file(FIXTURE)


# -----------------------------------------------------------------------
# Section 1 — Device Setup
# -----------------------------------------------------------------------

class TestSection1Passing:
    """Controls that PASS on the sample config."""

    def test_1_1_1_1_syslog(self, config):
        assert check_1_1_1_1(config) is None

    def test_1_1_2_banner(self, config):
        assert check_1_1_2(config) is None

    def test_1_2_1_permitted_ips(self, config):
        assert check_1_2_1(config) is None

    def test_1_2_3_http_telnet(self, config):
        assert check_1_2_3(config) is None

    def test_1_3_1_complexity(self, config):
        assert check_1_3_1(config) is None

    def test_1_3_2_min_length(self, config):
        assert check_1_3_2(config) is None

    def test_1_3_3_uppercase(self, config):
        assert check_1_3_3(config) is None

    def test_1_3_4_lowercase(self, config):
        assert check_1_3_4(config) is None

    def test_1_3_5_numeric(self, config):
        assert check_1_3_5(config) is None

    def test_1_3_6_special(self, config):
        assert check_1_3_6(config) is None

    def test_1_3_10_no_profiles(self, config):
        assert check_1_3_10(config) is None

    def test_1_4_1_timeout(self, config):
        assert check_1_4_1(config) is None

    def test_1_4_2_lockout(self, config):
        assert check_1_4_2(config) is None

    def test_1_6_2_ntp(self, config):
        assert check_1_6_2(config) is None


class TestSection1Failing:
    """Controls that FAIL on the sample config."""

    def test_1_1_1_2_snmp_not_v3(self, config):
        f = check_1_1_1_2(config)
        assert f is not None
        assert f.control_id == "1.1.1.2"

    def test_1_1_3_dp_load(self, config):
        f = check_1_1_3(config)
        assert f is not None

    def test_1_2_2_insecure_mgmt_profile_no_ips(self, config):
        """insecure-mgmt has HTTPS but no permitted IPs."""
        f = check_1_2_2(config)
        assert f is not None
        assert "insecure-mgmt" in f.evidence

    def test_1_2_4_http_telnet_on_profiles(self, config):
        f = check_1_2_4(config)
        assert f is not None
        assert "insecure-mgmt" in f.evidence

    def test_1_3_7_change_period(self, config):
        assert check_1_3_7(config) is not None

    def test_1_3_8_differs(self, config):
        assert check_1_3_8(config) is not None

    def test_1_3_9_reuse(self, config):
        f = check_1_3_9(config)
        assert f is not None
        assert "5" in f.evidence


# -----------------------------------------------------------------------
# Section 2 — User Identification
# -----------------------------------------------------------------------

class TestSection2:
    def test_2_2_wmi_not_enabled(self, config):
        """WMI probing not configured -> pass."""
        assert check_2_2(config) is None

    def test_2_5_manual(self, config):
        """Always returns INFO finding for manual verification."""
        f = check_2_5(config)
        assert f is not None
        assert f.severity.value == "info"

    def test_2_6_manual(self, config):
        f = check_2_6(config)
        assert f is not None
        assert f.severity.value == "info"

    def test_2_7_manual(self, config):
        f = check_2_7(config)
        assert f is not None
        assert f.severity.value == "info"


# -----------------------------------------------------------------------
# Section 3 — High Availability
# -----------------------------------------------------------------------

class TestSection3:
    def test_3_1_ha_configured(self, config):
        assert check_3_1(config) is None

    def test_3_2_monitoring_enabled(self, config):
        assert check_3_2(config) is None

    def test_3_3_passive_auto_no_preempt(self, config):
        assert check_3_3(config) is None


# -----------------------------------------------------------------------
# Section 4 — Dynamic Updates
# -----------------------------------------------------------------------

class TestSection4:
    def test_4_1_av_hourly(self, config):
        assert check_4_1(config) is None

    def test_4_2_threats_daily(self, config):
        assert check_4_2(config) is None


# -----------------------------------------------------------------------
# Section 5 — WildFire
# -----------------------------------------------------------------------

class TestSection5:
    def test_5_1_file_size_limits(self, config):
        assert check_5_1(config) is None

    def test_5_2_profile_missing_on_rule(self, config):
        f = check_5_2(config)
        assert f is not None
        assert "any-any-permit" in f.evidence

    def test_5_6_realtime(self, config):
        assert check_5_6(config) is None

    def test_5_7_default_region(self, config):
        f = check_5_7(config)
        assert f is not None  # Using default US region -> info finding

    def test_5_8_manual(self, config):
        f = check_5_8(config)
        assert f is not None
        assert f.severity.value == "info"


# -----------------------------------------------------------------------
# Section 6 — Security Profiles
# -----------------------------------------------------------------------

class TestSection6:
    def test_6_1_av_decoders(self, config):
        """weak-av profile has http decoder set to alert, not reset-both -> fail."""
        f = check_6_1(config)
        assert f is not None
        assert "weak-av" in str(f.evidence)

    def test_6_2_av_on_rules(self, config):
        f = check_6_2(config)
        assert f is not None
        assert "any-any-permit" in f.evidence

    def test_6_4_sinkhole_missing(self, config):
        f = check_6_4(config)
        assert f is not None
        assert "default" in f.evidence

    def test_6_5_antispyware_missing(self, config):
        f = check_6_5(config)
        assert f is not None

    def test_6_6_vuln_profiles_exist(self, config):
        assert check_6_6(config) is None

    def test_6_7_vuln_missing_on_rules(self, config):
        f = check_6_7(config)
        assert f is not None

    def test_6_8_pandb(self, config):
        """urldb=paloaltonetworks in fixture -> pass."""
        assert check_6_8(config) is None

    def test_6_9_url_categories(self, config):
        f = check_6_9(config)
        assert f is not None
        assert "proxy-avoidance" in f.detail

    def test_6_10_url_logging(self, config):
        f = check_6_10(config)
        assert f is not None

    def test_6_12_url_on_rules(self, config):
        f = check_6_12(config)
        assert f is not None

    def test_6_13_data_filtering_exists(self, config):
        """Data filtering profile exists in fixture -> pass."""
        assert check_6_13(config) is None

    def test_6_15_zone_protection(self, config):
        """dmz zone has no zone protection profile -> fail."""
        f = check_6_15(config)
        assert f is not None
        assert "dmz" in f.evidence

    def test_6_22_manual(self, config):
        f = check_6_22(config)
        assert f is not None
        assert f.severity.value == "info"

    def test_6_23_manual(self, config):
        assert check_6_23(config) is not None

    def test_6_24_manual(self, config):
        assert check_6_24(config) is not None

    def test_6_25_manual(self, config):
        assert check_6_25(config) is not None


# -----------------------------------------------------------------------
# Section 7 — Security Policies
# -----------------------------------------------------------------------

class TestSection7:
    def test_7_1_app_any(self, config):
        f = check_7_1(config)
        assert f is not None
        assert "any-any-permit" in f.evidence

    def test_7_2_service_any(self, config):
        f = check_7_2(config)
        assert f is not None
        assert "any-any-permit" in f.evidence

    def test_7_3_no_ti_deny_rules(self, config):
        f = check_7_3(config)
        assert f is not None

    def test_7_4_default_logging(self, config):
        f = check_7_4(config)
        assert f is not None  # No default security rules in fixture


# -----------------------------------------------------------------------
# Section 8 — Decryption
# -----------------------------------------------------------------------

class TestSection8:
    def test_8_1_ssl_forward_proxy(self, config):
        """SSL Forward Proxy rule exists in fixture -> pass."""
        assert check_8_1(config) is None

    def test_8_2_no_inbound_inspection(self, config):
        """No SSL Inbound Inspection rule -> fail."""
        f = check_8_2(config)
        assert f is not None

    def test_8_3_manual(self, config):
        f = check_8_3(config)
        assert f is not None
        assert f.severity.value == "info"


# -----------------------------------------------------------------------
# Orchestrator integration tests
# -----------------------------------------------------------------------

class TestCISPANOSBenchmark:
    def test_all_79_checks_registered(self):
        assert len(_ALL_CHECKS) == 79

    def test_module_runs_all_checks(self):
        module = CISPANOSBenchmark()
        findings = module.run(FIXTURE)
        assert isinstance(findings, list)
        assert len(findings) > 10
        for f in findings:
            assert f.control_id
            assert f.benchmark_id == "CIS_PANOS_11"
            assert f.title

    def test_module_metadata(self):
        module = CISPANOSBenchmark()
        assert module.benchmark.id == "CIS_PANOS_11"
        assert module.benchmark.version == "1.2.0"
        assert module.implemented_check_count == 79
        assert module.total_control_count == 79

    def test_controls_match_checks(self):
        module = CISPANOSBenchmark()
        for control_id in _ALL_CHECKS:
            assert control_id in module.controls, f"Check {control_id} has no Control"

    def test_finding_control_ids_valid(self):
        module = CISPANOSBenchmark()
        findings = module.run(FIXTURE)
        for f in findings:
            assert f.control_id in module.controls

    def test_no_duplicate_control_ids(self):
        """Every check function ID should be unique."""
        from openwatcher.modules.panos.checks import device_setup, user_identification
        from openwatcher.modules.panos.checks import high_availability, dynamic_updates
        from openwatcher.modules.panos.checks import wildfire, security_profiles
        from openwatcher.modules.panos.checks import security_policies, decryption
        all_ids: list[str] = []
        for mod in [device_setup, user_identification, high_availability,
                    dynamic_updates, wildfire, security_profiles,
                    security_policies, decryption]:
            all_ids.extend(mod.CHECKS.keys())
        assert len(all_ids) == len(set(all_ids)), f"Duplicate IDs: {[x for x in all_ids if all_ids.count(x) > 1]}"
