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

    def __repr__(self) -> str:
        return (
            f"PANOSConfig(hostname={self.hostname!r}, "
            f"version={self.pan_os_version!r}, "
            f"source={self.source_path.name!r})"
        )
