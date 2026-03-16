"""PAN-OS running configuration XML parser.

Parses a PAN-OS configuration export (running-config.xml) and exposes
structured accessors for every section relevant to CIS benchmark checks.
No CIS logic lives here — this module is purely concerned with reading
and normalising the raw XML into typed Python objects.

Tested against PAN-OS 10.x and 11.x config exports.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class PANOSConfigError(Exception):
    """Raised when the config file cannot be parsed or has unexpected structure."""


# ---------------------------------------------------------------------------
# Section dataclasses — structured return types for each config area
# ---------------------------------------------------------------------------

@dataclass
class ManagementServices:
    """Which management-plane protocols are enabled or disabled."""
    http_disabled: Optional[bool] = None
    https_disabled: Optional[bool] = None
    telnet_disabled: Optional[bool] = None
    ssh_disabled: Optional[bool] = None
    snmp_disabled: Optional[bool] = None
    icmp_disabled: Optional[bool] = None


@dataclass
class AdminLockout:
    """Brute-force protection settings for the admin interface."""
    failed_attempts: Optional[int] = None   # max failed logins before lockout
    lockout_time: Optional[int] = None      # lockout duration in minutes


@dataclass
class NTPServers:
    primary: str = ""
    secondary: str = ""


@dataclass
class DNSServers:
    primary: str = ""
    secondary: str = ""


@dataclass
class SyslogServer:
    name: str
    server: str
    transport: str = "UDP"
    port: int = 514
    format: str = "BSD"
    facility: str = "LOG_USER"


@dataclass
class PasswordComplexity:
    enabled: Optional[bool] = None
    minimum_length: Optional[int] = None
    minimum_uppercase: Optional[int] = None
    minimum_lowercase: Optional[int] = None
    minimum_numeric: Optional[int] = None
    minimum_special: Optional[int] = None
    block_repeated_characters: Optional[int] = None
    password_history_count: Optional[int] = None
    block_username_inclusion: Optional[bool] = None


@dataclass
class Administrator:
    name: str
    role: str = ""              # "superuser", "superreader", "devicereader", etc.
    auth_profile: str = ""      # authentication profile name, empty = local password
    has_password_hash: bool = False


@dataclass
class ProfileSetting:
    """The security profile configuration attached to a security rule.

    A rule may use a profile *group* (single named group that bundles all
    profile types) or *individual* profiles assigned per-type.  If neither
    is set, the rule has no profile — a significant finding.
    """
    group: str = ""                 # profile-group name, if used
    antivirus: str = ""
    antispyware: str = ""
    vulnerability: str = ""
    url_filtering: str = ""
    wildfire: str = ""

    @property
    def has_any_profile(self) -> bool:
        return bool(
            self.group
            or self.antivirus
            or self.antispyware
            or self.vulnerability
            or self.url_filtering
            or self.wildfire
        )


@dataclass
class SecurityRule:
    name: str
    disabled: bool = False
    action: str = ""                # "allow", "deny", "drop", "reset-client", etc.
    from_zones: list[str] = field(default_factory=list)
    to_zones: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    destinations: list[str] = field(default_factory=list)
    applications: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    profile_setting: ProfileSetting = field(default_factory=ProfileSetting)

    @property
    def is_any_any(self) -> bool:
        """True if rule allows any source/destination/application/service."""
        return (
            "any" in self.sources
            and "any" in self.destinations
            and "any" in self.applications
            and ("any" in self.services or "application-default" in self.services)
            and self.action == "allow"
            and not self.disabled
        )


@dataclass
class AntispywareProfile:
    name: str
    sinkhole_ipv4: str = ""
    sinkhole_ipv6: str = ""
    sinkholing_enabled: bool = False


@dataclass
class VulnerabilityProfile:
    name: str
    rules: list[dict] = field(default_factory=list)   # raw rule entries


@dataclass
class WildfireProfile:
    name: str
    rules: list[dict] = field(default_factory=list)   # analysis, direction, file-types


@dataclass
class URLFilteringProfile:
    name: str
    blocked_categories: list[str] = field(default_factory=list)
    allowed_categories: list[str] = field(default_factory=list)
    log_container_page_only: Optional[bool] = None
    log_http_hdr_user_agent: Optional[bool] = None
    log_http_hdr_referer: Optional[bool] = None
    log_http_hdr_xff: Optional[bool] = None
    credential_enforcement_mode: str = ""  # "disabled", "ip-user", "domain-credentials", "group-mapping"


@dataclass
class AntivirusProfile:
    name: str
    decoders: list[dict] = field(default_factory=list)  # {name, action, wildfire_action}
    mlav_enabled: bool = False  # WildFire Inline ML
    mlav_models: list[dict] = field(default_factory=list)  # {model, action}


@dataclass
class DataFilteringProfile:
    name: str
    rules: list[dict] = field(default_factory=list)  # {name, data_pattern, alert_threshold, block_threshold}


@dataclass
class ZoneProtectionProfile:
    name: str
    # Flood protection
    syn_flood_enabled: bool = False
    syn_flood_action: str = ""  # "red", "syn-cookies"
    syn_flood_alert: Optional[int] = None
    syn_flood_activate: Optional[int] = None
    syn_flood_maximal: Optional[int] = None
    udp_flood_enabled: bool = False
    icmp_flood_enabled: bool = False
    icmpv6_flood_enabled: bool = False
    other_flood_enabled: bool = False
    # Reconnaissance protection
    tcp_port_scan_enabled: bool = False
    tcp_port_scan_action: str = ""
    host_sweep_enabled: bool = False
    host_sweep_action: str = ""
    udp_port_scan_enabled: bool = False
    udp_port_scan_action: str = ""
    # Packet-based attack protection
    spoofed_ip_drop: bool = False
    mismatched_overlap_drop: bool = False
    strict_source_routing_drop: bool = False
    loose_source_routing_drop: bool = False
    malformed_drop: bool = False


@dataclass
class HAConfig:
    enabled: bool = False
    mode: str = ""  # "active-passive", "active-active"
    peer_ip: str = ""
    session_sync_enabled: bool = False
    link_monitoring_enabled: bool = False
    path_monitoring_enabled: bool = False
    passive_link_state: str = ""  # "auto", "shutdown"
    preemptive: bool = False


@dataclass
class UpdateSchedule:
    update_type: str  # "anti-virus", "threats", "wildfire"
    action: str = ""  # "download-and-install", "download-only"
    recurrence: str = ""  # "hourly", "daily", "weekly", "real-time", "every-30-mins"


@dataclass
class InterfaceManagementProfile:
    name: str
    http_enabled: bool = False
    https_enabled: bool = False
    ssh_enabled: bool = False
    telnet_enabled: bool = False
    snmp_enabled: bool = False
    userid_enabled: bool = False
    permitted_ips: list[str] = field(default_factory=list)


@dataclass
class DecryptionRule:
    name: str
    disabled: bool = False
    ssl_forward_proxy: bool = False
    ssl_inbound_inspection: bool = False
    from_zones: list[str] = field(default_factory=list)
    to_zones: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    destinations: list[str] = field(default_factory=list)
    action: str = ""  # "decrypt", "no-decrypt"


@dataclass
class SNMPTrapProfile:
    name: str
    version: str = ""  # "V2c", "V3"
    servers: list[dict] = field(default_factory=list)


@dataclass
class WildFireSettings:
    """Global WildFire settings from Device > Setup > WildFire."""
    file_size_limits: dict[str, int] = field(default_factory=dict)
    report_benign_file: bool = False
    report_grayware_file: bool = False
    # Session information settings
    session_info_source_ip: bool = True
    session_info_source_port: bool = True
    session_info_dest_ip: bool = True
    session_info_dest_port: bool = True
    session_info_vsys: bool = True
    session_info_application: bool = True
    session_info_user: bool = True
    session_info_url: bool = True
    session_info_filename: bool = True
    session_info_email_sender: bool = True
    session_info_email_recipient: bool = True
    session_info_email_subject: bool = True
    public_cloud_server: str = ""
    allow_forward_decrypted_content: Optional[bool] = None


@dataclass
class UserIDConfig:
    enabled_zones: list[str] = field(default_factory=list)
    wmi_probing_enabled: Optional[bool] = None
    include_exclude_networks: list[dict] = field(default_factory=list)  # {name, discovery, network}


# ---------------------------------------------------------------------------
# Main parser class
# ---------------------------------------------------------------------------

class PANOSConfig:
    """Parsed representation of a PAN-OS running configuration export.

    Usage::

        config = PANOSConfig.from_file("/path/to/running-config.xml")
        print(config.hostname)
        print(config.management_services())
        for rule in config.security_rules():
            print(rule.name, rule.is_any_any)
    """

    def __init__(self, root: ET.Element, source_path: Path) -> None:
        self._root = root
        self.source_path = source_path
        self._device = self._find_device_entry()

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    @classmethod
    def from_file(cls, path: Path | str) -> "PANOSConfig":
        """Parse a PAN-OS running-config.xml file.

        Args:
            path: Path to the exported XML file.

        Raises:
            PANOSConfigError: If the file cannot be read, is not valid XML,
                              or does not look like a PAN-OS config.
        """
        path = Path(path)
        if not path.exists():
            raise PANOSConfigError(f"Config file not found: {path}")

        try:
            tree = ET.parse(path)
        except ET.ParseError as exc:
            raise PANOSConfigError(f"Failed to parse XML in {path}: {exc}") from exc

        root = tree.getroot()
        if root.tag != "config":
            raise PANOSConfigError(
                f"Root element is <{root.tag}>, expected <config>. "
                "Is this a PAN-OS running-config export?"
            )

        return cls(root, path)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _find_device_entry(self) -> ET.Element:
        """Return the first <devices><entry> element (the local firewall)."""
        entry = self._root.find("./devices/entry")
        if entry is None:
            raise PANOSConfigError(
                "No <devices><entry> found. The config may be empty or malformed."
            )
        return entry

    def _get_text(self, xpath: str, default: str = "") -> str:
        """Return stripped text at xpath relative to the device entry, or default."""
        el = self._device.find(xpath)
        if el is None or el.text is None:
            return default
        return el.text.strip()

    def _get_root_text(self, xpath: str, default: str = "") -> str:
        """Return stripped text at xpath relative to the config root."""
        el = self._root.find(xpath)
        if el is None or el.text is None:
            return default
        return el.text.strip()

    def _get_bool(self, xpath: str) -> Optional[bool]:
        """Return True/False for a yes/no element, or None if absent."""
        text = self._get_text(xpath)
        if text == "yes":
            return True
        if text == "no":
            return False
        return None

    def _get_int(self, xpath: str) -> Optional[int]:
        """Return int value of element text, or None if absent or non-numeric."""
        text = self._get_text(xpath)
        try:
            return int(text)
        except (ValueError, TypeError):
            return None

    def _members(self, parent: Optional[ET.Element]) -> list[str]:
        """Extract all <member> text values from a parent element."""
        if parent is None:
            return []
        return [m.text.strip() for m in parent.findall("member") if m.text]

    def _vsys_entry(self, vsys: str) -> Optional[ET.Element]:
        return self._device.find(f"./vsys/entry[@name='{vsys}']")

    # ------------------------------------------------------------------
    # Top-level metadata
    # ------------------------------------------------------------------

    @property
    def pan_os_version(self) -> str:
        """PAN-OS version string from the config root attribute."""
        return self._root.get("version", "")

    @property
    def hostname(self) -> str:
        return self._get_text("./deviceconfig/system/hostname")

    @property
    def domain(self) -> str:
        return self._get_text("./deviceconfig/system/domain")

    # ------------------------------------------------------------------
    # Management plane
    # ------------------------------------------------------------------

    def management_services(self) -> ManagementServices:
        """Which management protocols are disabled on the management interface."""
        base = "./deviceconfig/system/service"
        return ManagementServices(
            http_disabled=self._get_bool(f"{base}/disable-http"),
            https_disabled=self._get_bool(f"{base}/disable-https"),
            telnet_disabled=self._get_bool(f"{base}/disable-telnet"),
            ssh_disabled=self._get_bool(f"{base}/disable-ssh"),
            snmp_disabled=self._get_bool(f"{base}/disable-snmp"),
            icmp_disabled=self._get_bool(f"{base}/disable-icmp"),
        )

    @property
    def login_banner(self) -> str:
        # PAN-OS stores the banner under setting/management or system depending on version
        banner = self._get_text("./deviceconfig/setting/management/login-banner")
        if not banner:
            banner = self._get_text("./deviceconfig/system/login-banner")
        return banner

    @property
    def idle_timeout(self) -> Optional[int]:
        """Session idle timeout in minutes. None if not configured."""
        val = self._get_int("./deviceconfig/setting/management/idle-timeout")
        if val is None:
            val = self._get_int("./deviceconfig/system/idle-timeout")
        return val

    def admin_lockout(self) -> AdminLockout:
        base = "./deviceconfig/setting/management/admin-lockout"
        return AdminLockout(
            failed_attempts=self._get_int(f"{base}/failed-attempts"),
            lockout_time=self._get_int(f"{base}/lockout-time"),
        )

    def ntp_servers(self) -> NTPServers:
        base = "./deviceconfig/system/ntp-servers"
        # PAN-OS 9+ wraps address in a child element
        primary = self._get_text(f"{base}/primary-ntp-server/ntp-server-address")
        if not primary:
            primary = self._get_text(f"{base}/primary-ntp-server")
        secondary = self._get_text(f"{base}/secondary-ntp-server/ntp-server-address")
        if not secondary:
            secondary = self._get_text(f"{base}/secondary-ntp-server")
        return NTPServers(primary=primary, secondary=secondary)

    def dns_servers(self) -> DNSServers:
        base = "./deviceconfig/system/dns-setting/servers"
        return DNSServers(
            primary=self._get_text(f"{base}/primary"),
            secondary=self._get_text(f"{base}/secondary"),
        )

    def syslog_servers(self) -> list[SyslogServer]:
        """All syslog server entries from the shared syslog profile."""
        servers: list[SyslogServer] = []
        # Shared log-settings syslog entries
        for profile in self._root.findall("./shared/log-settings/syslog/entry"):
            for server in profile.findall("./server/entry"):
                name = server.get("name", "")
                address = ""
                addr_el = server.find("server")
                if addr_el is not None and addr_el.text:
                    address = addr_el.text.strip()
                transport = "UDP"
                t_el = server.find("transport")
                if t_el is not None and t_el.text:
                    transport = t_el.text.strip()
                servers.append(SyslogServer(name=name, server=address, transport=transport))
        return servers

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def password_complexity(self) -> PasswordComplexity:
        base = "./mgt-config/password-complexity"

        def root_int(path: str) -> Optional[int]:
            el = self._root.find(path)
            if el is None or el.text is None:
                return None
            try:
                return int(el.text.strip())
            except ValueError:
                return None

        def root_bool(path: str) -> Optional[bool]:
            el = self._root.find(path)
            if el is None or el.text is None:
                return None
            return el.text.strip() == "yes"

        return PasswordComplexity(
            enabled=root_bool(f"{base}/enabled"),
            minimum_length=root_int(f"{base}/minimum-length"),
            minimum_uppercase=root_int(f"{base}/minimum-uppercase-letters"),
            minimum_lowercase=root_int(f"{base}/minimum-lowercase-letters"),
            minimum_numeric=root_int(f"{base}/minimum-numeric-letters"),
            minimum_special=root_int(f"{base}/minimum-special-characters"),
            block_repeated_characters=root_int(f"{base}/block-repeated-characters"),
            password_history_count=root_int(f"{base}/password-history-count"),
            block_username_inclusion=root_bool(f"{base}/block-username-inclusion"),
        )

    def administrators(self) -> list[Administrator]:
        admins: list[Administrator] = []
        for entry in self._root.findall("./mgt-config/users/entry"):
            name = entry.get("name", "")
            role_el = entry.find("permissions/role-based")
            role = ""
            if role_el is not None:
                # role is the tag name of the first child (superuser, superreader, etc.)
                children = list(role_el)
                if children:
                    role = children[0].tag
            auth_profile = ""
            ap_el = entry.find("authentication-profile")
            if ap_el is not None and ap_el.text:
                auth_profile = ap_el.text.strip()
            has_hash = entry.find("phash") is not None
            admins.append(Administrator(
                name=name,
                role=role,
                auth_profile=auth_profile,
                has_password_hash=has_hash,
            ))
        return admins

    # ------------------------------------------------------------------
    # Security rules
    # ------------------------------------------------------------------

    def security_rules(self, vsys: str = "vsys1") -> list[SecurityRule]:
        """All security policy rules for the given vsys."""
        vsys_el = self._vsys_entry(vsys)
        if vsys_el is None:
            return []

        rules: list[SecurityRule] = []
        for entry in vsys_el.findall("./rulebase/security/rules/entry"):
            name = entry.get("name", "")
            disabled_text = ""
            d_el = entry.find("disabled")
            if d_el is not None and d_el.text:
                disabled_text = d_el.text.strip()
            disabled = disabled_text == "yes"

            action = ""
            a_el = entry.find("action")
            if a_el is not None and a_el.text:
                action = a_el.text.strip()

            profile_setting = self._parse_profile_setting(entry.find("profile-setting"))

            rules.append(SecurityRule(
                name=name,
                disabled=disabled,
                action=action,
                from_zones=self._members(entry.find("from")),
                to_zones=self._members(entry.find("to")),
                sources=self._members(entry.find("source")),
                destinations=self._members(entry.find("destination")),
                applications=self._members(entry.find("application")),
                services=self._members(entry.find("service")),
                profile_setting=profile_setting,
            ))
        return rules

    def _parse_profile_setting(self, el: Optional[ET.Element]) -> ProfileSetting:
        if el is None:
            return ProfileSetting()

        group_el = el.find("group/member")
        if group_el is not None and group_el.text:
            return ProfileSetting(group=group_el.text.strip())

        profiles_el = el.find("profiles")
        if profiles_el is None:
            return ProfileSetting()

        def first_member(tag: str) -> str:
            m = profiles_el.find(f"{tag}/member")
            return m.text.strip() if m is not None and m.text else ""

        return ProfileSetting(
            antivirus=first_member("virus"),
            antispyware=first_member("spyware"),
            vulnerability=first_member("vulnerability"),
            url_filtering=first_member("url-filtering"),
            wildfire=first_member("wildfire-analysis"),
        )

    # ------------------------------------------------------------------
    # Security profiles
    # ------------------------------------------------------------------

    def _profile_entries(self, profile_type: str, vsys: str) -> list[ET.Element]:
        """Return profile <entry> elements, checking vsys then shared scope."""
        entries: list[ET.Element] = []
        vsys_el = self._vsys_entry(vsys)
        if vsys_el is not None:
            entries.extend(vsys_el.findall(f"./profiles/{profile_type}/entry"))
        entries.extend(self._root.findall(f"./shared/profiles/{profile_type}/entry"))
        return entries

    def antispyware_profiles(self, vsys: str = "vsys1") -> list[AntispywareProfile]:
        profiles: list[AntispywareProfile] = []
        for entry in self._profile_entries("spyware", vsys):
            name = entry.get("name", "")
            sinkhole_ipv4 = ""
            sinkhole_ipv6 = ""
            sinkholing = False

            sinkhole_el = entry.find("./botnet-domains/sinkhole")
            if sinkhole_el is not None:
                ipv4_el = sinkhole_el.find("ipv4-address")
                ipv6_el = sinkhole_el.find("ipv6-address")
                if ipv4_el is not None and ipv4_el.text:
                    sinkhole_ipv4 = ipv4_el.text.strip()
                    sinkholing = True
                if ipv6_el is not None and ipv6_el.text:
                    sinkhole_ipv6 = ipv6_el.text.strip()

            profiles.append(AntispywareProfile(
                name=name,
                sinkhole_ipv4=sinkhole_ipv4,
                sinkhole_ipv6=sinkhole_ipv6,
                sinkholing_enabled=sinkholing,
            ))
        return profiles

    def vulnerability_profiles(self, vsys: str = "vsys1") -> list[VulnerabilityProfile]:
        profiles: list[VulnerabilityProfile] = []
        for entry in self._profile_entries("vulnerability", vsys):
            name = entry.get("name", "")
            rules = [
                {"name": r.get("name", ""), "action": r.findtext("action/", default="")}
                for r in entry.findall("./rules/entry")
            ]
            profiles.append(VulnerabilityProfile(name=name, rules=rules))
        return profiles

    def wildfire_profiles(self, vsys: str = "vsys1") -> list[WildfireProfile]:
        profiles: list[WildfireProfile] = []
        for entry in self._profile_entries("wildfire-analysis", vsys):
            name = entry.get("name", "")
            rules = []
            for rule in entry.findall("./rules/entry"):
                analysis_el = rule.find("analysis")
                direction_el = rule.find("direction")
                rules.append({
                    "name": rule.get("name", ""),
                    "analysis": analysis_el.text.strip() if analysis_el is not None and analysis_el.text else "",
                    "direction": direction_el.text.strip() if direction_el is not None and direction_el.text else "",
                    "file_types": self._members(rule.find("file-type")),
                })
            profiles.append(WildfireProfile(name=name, rules=rules))
        return profiles

    def url_filtering_profiles(self, vsys: str = "vsys1") -> list[URLFilteringProfile]:
        profiles: list[URLFilteringProfile] = []
        for entry in self._profile_entries("url-filtering", vsys):
            name = entry.get("name", "")
            profiles.append(URLFilteringProfile(
                name=name,
                blocked_categories=self._members(entry.find("block")),
                allowed_categories=self._members(entry.find("allow")),
            ))
        return profiles

    # ------------------------------------------------------------------
    # Antivirus profiles
    # ------------------------------------------------------------------

    def antivirus_profiles(self, vsys: str = "vsys1") -> list[AntivirusProfile]:
        profiles: list[AntivirusProfile] = []
        for entry in self._profile_entries("virus", vsys):
            name = entry.get("name", "")
            decoders: list[dict] = []
            for dec in entry.findall("./decoders/entry"):
                dec_name = dec.get("name", "")
                action_el = dec.find("action")
                wf_action_el = dec.find("wildfire-action")
                decoders.append({
                    "name": dec_name,
                    "action": action_el.text.strip() if action_el is not None and action_el.text else "default",
                    "wildfire_action": wf_action_el.text.strip() if wf_action_el is not None and wf_action_el.text else "default",
                })
            mlav_el = entry.find("./mlav-engine-filebased-enabled")
            mlav_models: list[dict] = []
            for m in (mlav_el or []):
                mlav_models.append({
                    "model": m.get("name", ""),
                    "action": m.findtext("mlav-policy", default=""),
                })
            mlav_enabled = bool(mlav_models) or (
                entry.find("./mlav-category-exception") is not None
            )
            profiles.append(AntivirusProfile(
                name=name, decoders=decoders,
                mlav_enabled=mlav_enabled, mlav_models=mlav_models,
            ))
        return profiles

    # ------------------------------------------------------------------
    # Data filtering profiles
    # ------------------------------------------------------------------

    def data_filtering_profiles(self, vsys: str = "vsys1") -> list[DataFilteringProfile]:
        profiles: list[DataFilteringProfile] = []
        for entry in self._profile_entries("data-filtering", vsys):
            name = entry.get("name", "")
            rules: list[dict] = []
            for r in entry.findall("./rules/entry"):
                rules.append({
                    "name": r.get("name", ""),
                    "alert_threshold": r.findtext("alert-threshold", default="0"),
                    "block_threshold": r.findtext("block-threshold", default="0"),
                })
            profiles.append(DataFilteringProfile(name=name, rules=rules))
        return profiles

    # ------------------------------------------------------------------
    # Zone protection profiles
    # ------------------------------------------------------------------

    def zone_protection_profiles(self) -> list[ZoneProtectionProfile]:
        profiles: list[ZoneProtectionProfile] = []
        base_paths = [
            "./network/profiles/zone-protection-profile/entry",
        ]
        # Check under device entry and shared
        for bp in base_paths:
            for entry in self._device.findall(bp):
                profiles.append(self._parse_zone_protection(entry))
        for entry in self._root.findall("./shared/profiles/zone-protection-profile/entry"):
            profiles.append(self._parse_zone_protection(entry))
        return profiles

    def _parse_zone_protection(self, entry: ET.Element) -> ZoneProtectionProfile:
        name = entry.get("name", "")
        flood = entry.find("./flood-protection")
        recon = entry.find("./scan-white-list") or entry.find("./reconnaissance-protection")
        pba = entry.find("./packet-based-attack-protection")

        zp = ZoneProtectionProfile(name=name)

        if flood is not None:
            syn = flood.find("syn")
            if syn is not None:
                en = syn.find("enable")
                zp.syn_flood_enabled = en is not None and en.text and en.text.strip() == "yes"
                act = syn.find("action/syn-cookies")
                if act is not None:
                    zp.syn_flood_action = "syn-cookies"
                else:
                    red = syn.find("action/red")
                    if red is not None:
                        zp.syn_flood_action = "red"
                zp.syn_flood_alert = self._int_from_el(syn.find("alert-rate"))
                zp.syn_flood_activate = self._int_from_el(syn.find("activate-rate"))
                zp.syn_flood_maximal = self._int_from_el(syn.find("maximal-rate"))
            udp = flood.find("udp")
            if udp is not None:
                en = udp.find("enable")
                zp.udp_flood_enabled = en is not None and en.text and en.text.strip() == "yes"
            icmp = flood.find("icmp")
            if icmp is not None:
                en = icmp.find("enable")
                zp.icmp_flood_enabled = en is not None and en.text and en.text.strip() == "yes"
            icmpv6 = flood.find("icmpv6")
            if icmpv6 is not None:
                en = icmpv6.find("enable")
                zp.icmpv6_flood_enabled = en is not None and en.text and en.text.strip() == "yes"
            other = flood.find("other")
            if other is not None:
                en = other.find("enable")
                zp.other_flood_enabled = en is not None and en.text and en.text.strip() == "yes"

        # Reconnaissance protection - can be under different paths depending on PAN-OS version
        recon_el = entry.find("./reconnaissance-protection")
        if recon_el is None:
            recon_el = entry.find("./scan")
        if recon_el is not None:
            for scan_type, attr_en, attr_act in [
                ("tcp-port-scan", "tcp_port_scan_enabled", "tcp_port_scan_action"),
                ("host-sweep", "host_sweep_enabled", "host_sweep_action"),
                ("udp-port-scan", "udp_port_scan_enabled", "udp_port_scan_action"),
            ]:
                el = recon_el.find(scan_type)
                if el is not None:
                    en = el.find("enabled")
                    setattr(zp, attr_en, en is not None and en.text and en.text.strip() == "yes")
                    act = el.find("action")
                    if act is not None:
                        # Action can be a child element like <block-ip/>, <block/>, <alert/>
                        children = list(act)
                        if children:
                            setattr(zp, attr_act, children[0].tag)
                        elif act.text:
                            setattr(zp, attr_act, act.text.strip())

        if pba is not None:
            tcp_drop = pba.find("tcp-drop")
            ip_drop = pba.find("ip-drop")
            if tcp_drop is not None:
                sp = tcp_drop.find("spoofed-ip-address")
                zp.spoofed_ip_drop = sp is not None and sp.text and sp.text.strip() == "yes"
                mo = tcp_drop.find("mismatched-overlapping-tcp-segment")
                zp.mismatched_overlap_drop = mo is not None and mo.text and mo.text.strip() == "yes"
            if ip_drop is not None:
                zp.strict_source_routing_drop = self._bool_from_el(ip_drop.find("strict-source-routing"))
                zp.loose_source_routing_drop = self._bool_from_el(ip_drop.find("loose-source-routing"))
                zp.malformed_drop = self._bool_from_el(ip_drop.find("malformed-option"))

        return zp

    def _int_from_el(self, el: Optional[ET.Element]) -> Optional[int]:
        if el is None or not el.text:
            return None
        try:
            return int(el.text.strip())
        except ValueError:
            return None

    def _bool_from_el(self, el: Optional[ET.Element]) -> bool:
        return el is not None and el.text is not None and el.text.strip() == "yes"

    # ------------------------------------------------------------------
    # Network zones (for zone protection profile assignment)
    # ------------------------------------------------------------------

    def zone_protection_assignments(self, vsys: str = "vsys1") -> dict[str, str]:
        """Return {zone_name: zone_protection_profile_name} for all zones."""
        assignments: dict[str, str] = {}
        vsys_el = self._vsys_entry(vsys)
        if vsys_el is None:
            return assignments
        for entry in vsys_el.findall("./zone/entry"):
            name = entry.get("name", "")
            zpp = entry.findtext("network/zone-protection-profile", default="")
            assignments[name] = zpp
        return assignments

    # ------------------------------------------------------------------
    # High Availability
    # ------------------------------------------------------------------

    def ha_config(self) -> HAConfig:
        ha = HAConfig()
        base = "./deviceconfig/high-availability"
        ha_el = self._device.find(base)
        if ha_el is None:
            return ha
        ha.enabled = True  # presence of HA config means it's configured
        iface = ha_el.find("./interface/ha2")
        if iface is not None:
            sync = iface.find("session-synchronization/enabled")
            ha.session_sync_enabled = sync is not None and sync.text and sync.text.strip() == "yes"
        group = ha_el.find("./group")
        if group is not None:
            mode_el = group.find("mode")
            if mode_el is not None:
                children = list(mode_el)
                if children:
                    ha.mode = children[0].tag  # "active-passive" or "active-active"
            peer = group.find("peer-ip")
            if peer is not None and peer.text:
                ha.peer_ip = peer.text.strip()
            # Passive link state
            pls = group.find("./mode/active-passive/passive-link-state")
            if pls is not None and pls.text:
                ha.passive_link_state = pls.text.strip()
            # Preemptive
            pre = group.find("./election-option/preemptive")
            if pre is not None and pre.text:
                ha.preemptive = pre.text.strip() == "yes"
        # Link monitoring
        lm = ha_el.find("./group/monitoring/link-monitoring")
        if lm is not None:
            en = lm.find("enabled")
            ha.link_monitoring_enabled = en is not None and en.text and en.text.strip() == "yes"
        # Path monitoring
        pm = ha_el.find("./group/monitoring/path-monitoring")
        if pm is not None:
            en = pm.find("enabled")
            ha.path_monitoring_enabled = en is not None and en.text and en.text.strip() == "yes"
        return ha

    # ------------------------------------------------------------------
    # Dynamic update schedules
    # ------------------------------------------------------------------

    def update_schedules(self) -> list[UpdateSchedule]:
        schedules: list[UpdateSchedule] = []
        base = "./deviceconfig/system/update-schedule"
        us_el = self._device.find(base)
        if us_el is None:
            return schedules
        for update_type in ["anti-virus", "threats", "wildfire"]:
            el = us_el.find(update_type)
            if el is not None:
                recurring = el.find("recurring")
                action = ""
                recurrence = ""
                if recurring is not None:
                    # Recurrence is determined by child tag: hourly, daily, weekly, real-time, every-30-mins
                    for child in recurring:
                        recurrence = child.tag
                        act_el = child.find("action")
                        if act_el is not None and act_el.text:
                            action = act_el.text.strip()
                        break
                schedules.append(UpdateSchedule(
                    update_type=update_type,
                    action=action,
                    recurrence=recurrence,
                ))
        return schedules

    # ------------------------------------------------------------------
    # Interface management profiles
    # ------------------------------------------------------------------

    def interface_management_profiles(self) -> list[InterfaceManagementProfile]:
        profiles: list[InterfaceManagementProfile] = []
        for entry in self._device.findall("./network/profiles/interface-management-profile/entry"):
            name = entry.get("name", "")
            profiles.append(InterfaceManagementProfile(
                name=name,
                http_enabled=self._bool_from_el(entry.find("http")),
                https_enabled=self._bool_from_el(entry.find("https")),
                ssh_enabled=self._bool_from_el(entry.find("ssh")),
                telnet_enabled=self._bool_from_el(entry.find("telnet")),
                snmp_enabled=self._bool_from_el(entry.find("snmp")),
                userid_enabled=self._bool_from_el(entry.find("userid-service")),
                permitted_ips=self._members(entry.find("permitted-ip")),
            ))
        return profiles

    # ------------------------------------------------------------------
    # SNMP trap server profiles
    # ------------------------------------------------------------------

    def snmp_trap_profiles(self) -> list[SNMPTrapProfile]:
        profiles: list[SNMPTrapProfile] = []
        for entry in self._device.findall("./deviceconfig/setting/management/snmp-trap-server-profile/entry"):
            pass  # Older path
        # Standard path
        for entry in self._root.findall("./shared/server-profile/snmp-trap/entry"):
            name = entry.get("name", "")
            version_el = entry.find("version")
            version = ""
            if version_el is not None:
                children = list(version_el)
                if children:
                    version = children[0].tag  # "v2c" or "v3"
            servers: list[dict] = []
            for s in entry.findall("./server/entry"):
                servers.append({"name": s.get("name", ""), "manager": s.findtext("manager", default="")})
            profiles.append(SNMPTrapProfile(name=name, version=version, servers=servers))
        return profiles

    # ------------------------------------------------------------------
    # Decryption rules
    # ------------------------------------------------------------------

    def decryption_rules(self, vsys: str = "vsys1") -> list[DecryptionRule]:
        vsys_el = self._vsys_entry(vsys)
        if vsys_el is None:
            return []
        rules: list[DecryptionRule] = []
        for entry in vsys_el.findall("./rulebase/decryption/rules/entry"):
            name = entry.get("name", "")
            disabled = entry.findtext("disabled", default="no").strip() == "yes"
            action_el = entry.find("action")
            action = action_el.text.strip() if action_el is not None and action_el.text else ""
            type_el = entry.find("type")
            ssl_fp = False
            ssl_inbound = False
            if type_el is not None:
                if type_el.find("ssl-forward-proxy") is not None:
                    ssl_fp = True
                if type_el.find("ssl-inbound-inspection") is not None:
                    ssl_inbound = True
            rules.append(DecryptionRule(
                name=name,
                disabled=disabled,
                ssl_forward_proxy=ssl_fp,
                ssl_inbound_inspection=ssl_inbound,
                from_zones=self._members(entry.find("from")),
                to_zones=self._members(entry.find("to")),
                sources=self._members(entry.find("source")),
                destinations=self._members(entry.find("destination")),
                action=action,
            ))
        return rules

    # ------------------------------------------------------------------
    # WildFire global settings
    # ------------------------------------------------------------------

    def wildfire_settings(self) -> WildFireSettings:
        ws = WildFireSettings()
        base = "./deviceconfig/setting/wildfire"
        wf_el = self._device.find(base)
        if wf_el is None:
            return ws
        # File size limits
        for ft_el in wf_el.findall("./file-size-limit/entry"):
            ft_name = ft_el.get("name", "")
            size_el = ft_el.find("size-limit")
            if size_el is not None and size_el.text:
                try:
                    ws.file_size_limits[ft_name] = int(size_el.text.strip())
                except ValueError:
                    pass
        # Public cloud server
        pc = wf_el.find("cloud-server")
        if pc is not None and pc.text:
            ws.public_cloud_server = pc.text.strip()
        # Session info — check for disabled flags (all enabled by default)
        si = wf_el.find("session-info-select")
        if si is not None:
            for attr in ["source-ip", "source-port", "destination-ip", "destination-port",
                         "vsys", "application", "user", "url", "filename",
                         "email-sender", "email-recipient", "email-subject"]:
                el = si.find(f"disable-{attr}")
                python_attr = "session_info_" + attr.replace("-", "_")
                if el is not None and el.text and el.text.strip() == "yes":
                    setattr(ws, python_attr, False)
        # Allow forward decrypted content
        afc = wf_el.find("allow-forward-decrypted-content")
        if afc is not None and afc.text:
            ws.allow_forward_decrypted_content = afc.text.strip() == "yes"
        return ws

    # ------------------------------------------------------------------
    # User-ID configuration
    # ------------------------------------------------------------------

    def userid_config(self) -> UserIDConfig:
        uid = UserIDConfig()
        # WMI probing
        wmi = self._device.find("./deviceconfig/setting/user-id-agent/wmi-probing/enabled")
        if wmi is not None and wmi.text:
            uid.wmi_probing_enabled = wmi.text.strip() == "yes"
        # Include/Exclude networks
        for entry in self._device.findall("./deviceconfig/setting/user-id-agent/include-exclude-network/entry"):
            uid.include_exclude_networks.append({
                "name": entry.get("name", ""),
                "discovery": entry.findtext("discovery", default=""),
                "network": entry.findtext("network-address", default=""),
            })
        return uid

    # ------------------------------------------------------------------
    # Log forwarding profiles (for WildFire alert checks)
    # ------------------------------------------------------------------

    def log_forwarding_profiles(self, vsys: str = "vsys1") -> list[dict]:
        """Return log forwarding profile entries with their match-list config."""
        vsys_el = self._vsys_entry(vsys)
        profiles: list[dict] = []
        search_roots = []
        if vsys_el is not None:
            search_roots.append(vsys_el)
        shared = self._root.find("./shared")
        if shared is not None:
            search_roots.append(shared)
        for root in search_roots:
            for entry in root.findall("./log-settings/profiles/entry"):
                name = entry.get("name", "")
                match_list: list[dict] = []
                for ml in entry.findall("./match-list/entry"):
                    ml_name = ml.get("name", "")
                    log_type = ml.findtext("log-type", default="")
                    filter_text = ml.findtext("filter", default="")
                    match_list.append({
                        "name": ml_name,
                        "log_type": log_type,
                        "filter": filter_text,
                    })
                profiles.append({"name": name, "match_list": match_list})
        return profiles

    # ------------------------------------------------------------------
    # Management interface permitted IPs
    # ------------------------------------------------------------------

    @property
    def management_permitted_ips(self) -> list[str]:
        """Permitted IP addresses on the management interface."""
        ips: list[str] = []
        for entry in self._device.findall("./deviceconfig/system/permitted-ip/entry"):
            name = entry.get("name", "")
            if name:
                ips.append(name)
        return ips

    # ------------------------------------------------------------------
    # Verify update server identity
    # ------------------------------------------------------------------

    @property
    def verify_update_server(self) -> Optional[bool]:
        val = self._get_text("./deviceconfig/system/server-verification")
        if not val:
            val = self._get_text("./deviceconfig/system/update-server/verify-update-server")
        if val == "yes":
            return True
        if val == "no":
            return False
        return None

    def __repr__(self) -> str:
        return (
            f"PANOSConfig(hostname={self.hostname!r}, "
            f"version={self.pan_os_version!r}, "
            f"source={self.source_path.name!r})"
        )
