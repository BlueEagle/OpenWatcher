"""Tests for the PAN-OS configuration XML parser."""
import pytest
from pathlib import Path

from openwatcher.modules.panos.parser import (
    PANOSConfig,
    PANOSConfigError,
)

FIXTURE = Path(__file__).parent / "fixtures" / "panos" / "sample-running-config.xml"


@pytest.fixture
def config() -> PANOSConfig:
    return PANOSConfig.from_file(FIXTURE)


# ---------------------------------------------------------------------------
# Construction and error handling
# ---------------------------------------------------------------------------

def test_loads_from_file(config):
    assert isinstance(config, PANOSConfig)

def test_repr(config):
    assert "fw01-lab" in repr(config)
    assert "11.0.2" in repr(config)

def test_raises_on_missing_file():
    with pytest.raises(PANOSConfigError, match="not found"):
        PANOSConfig.from_file("/nonexistent/path/config.xml")

def test_raises_on_invalid_xml(tmp_path):
    bad = tmp_path / "bad.xml"
    bad.write_text("<not valid xml <<>>")
    with pytest.raises(PANOSConfigError, match="Failed to parse XML"):
        PANOSConfig.from_file(bad)

def test_raises_on_wrong_root_element(tmp_path):
    wrong = tmp_path / "wrong.xml"
    wrong.write_text("<notconfig><devices/></notconfig>")
    with pytest.raises(PANOSConfigError, match="Root element"):
        PANOSConfig.from_file(wrong)


# ---------------------------------------------------------------------------
# Top-level metadata
# ---------------------------------------------------------------------------

def test_hostname(config):
    assert config.hostname == "fw01-lab"

def test_domain(config):
    assert config.domain == "example.com"

def test_pan_os_version(config):
    assert config.pan_os_version == "11.0.2"


# ---------------------------------------------------------------------------
# Management services
# ---------------------------------------------------------------------------

def test_management_services_http_disabled(config):
    svc = config.management_services()
    assert svc.http_disabled is True

def test_management_services_telnet_disabled(config):
    svc = config.management_services()
    assert svc.telnet_disabled is True

def test_management_services_snmp_disabled(config):
    svc = config.management_services()
    assert svc.snmp_disabled is True

def test_management_services_icmp_not_disabled(config):
    svc = config.management_services()
    assert svc.icmp_disabled is False

def test_management_services_ssh_not_present_returns_none(config):
    # SSH not explicitly set in fixture — should return None (not assumed disabled)
    svc = config.management_services()
    assert svc.ssh_disabled is None

def test_login_banner(config):
    assert "UNAUTHORIZED" in config.login_banner

def test_idle_timeout(config):
    assert config.idle_timeout == 10

def test_admin_lockout(config):
    lockout = config.admin_lockout()
    assert lockout.failed_attempts == 5
    assert lockout.lockout_time == 30


# ---------------------------------------------------------------------------
# NTP and DNS
# ---------------------------------------------------------------------------

def test_ntp_primary(config):
    ntp = config.ntp_servers()
    assert ntp.primary == "time.cloudflare.com"

def test_ntp_secondary(config):
    ntp = config.ntp_servers()
    assert ntp.secondary == "time.google.com"

def test_dns_primary(config):
    dns = config.dns_servers()
    assert dns.primary == "1.1.1.1"

def test_dns_secondary(config):
    dns = config.dns_servers()
    assert dns.secondary == "8.8.8.8"


# ---------------------------------------------------------------------------
# Syslog
# ---------------------------------------------------------------------------

def test_syslog_servers_found(config):
    servers = config.syslog_servers()
    assert len(servers) == 1
    assert servers[0].server == "192.168.100.10"
    assert servers[0].transport == "UDP"


# ---------------------------------------------------------------------------
# Password complexity
# ---------------------------------------------------------------------------

def test_password_complexity_enabled(config):
    pc = config.password_complexity()
    assert pc.enabled is True

def test_password_complexity_minimum_length(config):
    pc = config.password_complexity()
    assert pc.minimum_length == 12

def test_password_complexity_block_username(config):
    pc = config.password_complexity()
    assert pc.block_username_inclusion is True

def test_password_history(config):
    pc = config.password_complexity()
    assert pc.password_history_count == 5


# ---------------------------------------------------------------------------
# Administrators
# ---------------------------------------------------------------------------

def test_admin_count(config):
    admins = config.administrators()
    assert len(admins) == 2

def test_admin_superuser(config):
    admins = {a.name: a for a in config.administrators()}
    assert admins["admin"].role == "superuser"
    assert admins["admin"].has_password_hash is True

def test_admin_auth_profile(config):
    admins = {a.name: a for a in config.administrators()}
    assert admins["auditor"].auth_profile == "LDAP-Auth"
    assert admins["auditor"].role == "superreader"


# ---------------------------------------------------------------------------
# Security rules
# ---------------------------------------------------------------------------

def test_security_rule_count(config):
    rules = config.security_rules()
    assert len(rules) == 3

def test_security_rule_allow_outbound(config):
    rules = {r.name: r for r in config.security_rules()}
    rule = rules["allow-outbound-web"]
    assert rule.action == "allow"
    assert rule.disabled is False
    assert "trust" in rule.from_zones
    assert "untrust" in rule.to_zones
    assert "ssl" in rule.applications

def test_security_rule_profile_group(config):
    rules = {r.name: r for r in config.security_rules()}
    rule = rules["allow-outbound-web"]
    assert rule.profile_setting.group == "best-practice"
    assert rule.profile_setting.has_any_profile is True

def test_security_rule_any_any_detected(config):
    rules = {r.name: r for r in config.security_rules()}
    assert rules["any-any-permit"].is_any_any is True

def test_security_rule_disabled_not_flagged_as_any_any(config):
    rules = {r.name: r for r in config.security_rules()}
    # disabled=yes means is_any_any should be False even if fields match
    assert rules["block-all-disabled"].is_any_any is False

def test_security_rule_no_profile(config):
    rules = {r.name: r for r in config.security_rules()}
    assert rules["any-any-permit"].profile_setting.has_any_profile is False


# ---------------------------------------------------------------------------
# Security profiles
# ---------------------------------------------------------------------------

def test_antispyware_profiles(config):
    profiles = {p.name: p for p in config.antispyware_profiles()}
    assert "strict" in profiles
    assert profiles["strict"].sinkholing_enabled is True
    assert profiles["strict"].sinkhole_ipv4 == "pan-sinkhole-default-ip"

def test_antispyware_default_no_sinkhole(config):
    profiles = {p.name: p for p in config.antispyware_profiles()}
    assert profiles["default"].sinkholing_enabled is False

def test_vulnerability_profiles(config):
    profiles = {p.name: p for p in config.vulnerability_profiles()}
    assert "strict" in profiles

def test_wildfire_profiles(config):
    profiles = {p.name: p for p in config.wildfire_profiles()}
    assert "default" in profiles
    assert profiles["default"].rules[0]["analysis"] == "public-cloud"

def test_url_filtering_profiles(config):
    profiles = {p.name: p for p in config.url_filtering_profiles()}
    assert "default" in profiles
    assert "malware" in profiles["default"].blocked_categories
    assert "phishing" in profiles["default"].blocked_categories


# ---------------------------------------------------------------------------
# Missing config elements (empty config edge case)
# ---------------------------------------------------------------------------

def test_missing_ntp_returns_empty(tmp_path):
    minimal = tmp_path / "minimal.xml"
    minimal.write_text(
        '<config version="10.0.0">'
        '<devices><entry name="localhost.localdomain">'
        '<deviceconfig><system><hostname>test</hostname></system></deviceconfig>'
        '</entry></devices>'
        '</config>'
    )
    cfg = PANOSConfig.from_file(minimal)
    ntp = cfg.ntp_servers()
    assert ntp.primary == ""
    assert ntp.secondary == ""

def test_missing_idle_timeout_returns_none(tmp_path):
    minimal = tmp_path / "minimal.xml"
    minimal.write_text(
        '<config version="10.0.0">'
        '<devices><entry name="localhost.localdomain">'
        '<deviceconfig><system><hostname>test</hostname></system></deviceconfig>'
        '</entry></devices>'
        '</config>'
    )
    cfg = PANOSConfig.from_file(minimal)
    assert cfg.idle_timeout is None

def test_empty_vsys_returns_no_rules(tmp_path):
    minimal = tmp_path / "minimal.xml"
    minimal.write_text(
        '<config version="10.0.0">'
        '<devices><entry name="localhost.localdomain">'
        '<deviceconfig><system/></deviceconfig>'
        '</entry></devices>'
        '</config>'
    )
    cfg = PANOSConfig.from_file(minimal)
    assert cfg.security_rules() == []
