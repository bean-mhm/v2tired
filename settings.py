"""settings schema, validation and atomic file writing."""

from __future__ import annotations

import ipaddress
import math
import json
import os
import re
import sys
import threading
from dataclasses import dataclass, field
from typing import Any

from utils import (
    APP_NAME, SETTINGS_PATH, DEFAULT_USER_AGENT, replace_file,
)

def toml_loads(text: str) -> dict:
    """parse TOML with the standard library or the Python 3.8 fallback."""
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    return tomllib.loads(text)


# settings.toml

DEFAULT_DIRECT_DOMAINS: list = []
DEFAULT_DIRECT_IPS: list = []
DEFAULT_DIRECT_GEOSITES: list = ["[local]", "./geosite-ir.txt"]
DEFAULT_BLOCKED_GEOSITES: list = [ "./geosite-ads.txt" ]
ROUTING_LIST_NAMES: tuple = (
    "direct_domains",
    "direct_ips",
    "direct_geosites",
    "blocked_domains",
    "blocked_ips",
    "blocked_geosites",
)

# defaults shared by the default settings.toml text below and by
# OPTIONAL_KEYS (used when a key is missing from settings.toml). each value
# is defined only here, so the two can never drift apart.
DEFAULT_DOWNLOAD_TIMEOUT_SEC: float = 60.0
DEFAULT_SOCKS_USERNAME: str = ""
DEFAULT_SOCKS_PASSWORD: str = ""
DEFAULT_BLOCKED_DOMAINS: list = []
DEFAULT_BLOCKED_IPS: list = []
DEFAULT_REFRESH_INTERVAL_MIN: float = 60.0
DEFAULT_RECHECK_INTERVAL_MIN: float = 1.0
DEFAULT_CRISIS_TIMEOUT_MIN: float = 30.0
DEFAULT_CRISIS_CHECK_URL: str = "https://www.google.com/generate_204"
DEFAULT_CRISIS_CHECK_STATUS_CODE: int = 204
DEFAULT_CHECK_CRISIS_URLS_DURING_REFRESH: bool = True
DEFAULT_MAX_CHECKS_PER_REFRESH: int = 500
DEFAULT_CREDIBILITY_WINDOW_DURATION_MIN: float = 30.0
DEFAULT_N_CREDIBILITY_WINDOWS: int = 48
DEFAULT_MAX_CONSECUTIVE_FAILS: int = 2
DEFAULT_DEPRIVE_TIMEOUT_MIN: float = 1440.0
DEFAULT_DEPRIVE_TIMEOUT_TOLERANCE: float = 240.0
DEFAULT_TOP_CONFIGS_TO_SPEED_TEST: int = 0


DEFAULT_SETTINGS_TEXT: str = "\n".join(
    [
        "[general]",
        'user_agent = "%s"' % DEFAULT_USER_AGENT,
        "verify_tls = true",
        "timeout_sec = 10.0",
        f"download_timeout_sec = {DEFAULT_DOWNLOAD_TIMEOUT_SEC}",
        "max_redirects = 10",
        "",
        "[control_panel]",
        'listen_addr = "127.0.0.1:7344"',
        'password = "admin"',
        "",
        "[socks]",
        'listen_addr = "127.0.0.1:10505"  # 127.0.0.1: only this device, ',
        "                                 # 0.0.0.0: everything on LAN",
        f'username = "{DEFAULT_SOCKS_USERNAME}"  '
        "# optional authentication for the exposed proxy",
        f'password = "{DEFAULT_SOCKS_PASSWORD}"',
        "# a leading period (.example.com) matches the domain and all of its",
        "# subdomains. without it only the exact domain matches.",
        f"direct_domains = {json.dumps(DEFAULT_DIRECT_DOMAINS)}",
        "# also accepts CIDRs",
        f"direct_ips = {json.dumps(DEFAULT_DIRECT_IPS)}",
        f"direct_geosites = "
        f"{json.dumps(DEFAULT_DIRECT_GEOSITES, ensure_ascii=False)}",
        f"blocked_domains = {json.dumps(DEFAULT_BLOCKED_DOMAINS)}",
        f"blocked_ips = {json.dumps(DEFAULT_BLOCKED_IPS)}",
        f"blocked_geosites = "
        f"{json.dumps(DEFAULT_BLOCKED_GEOSITES, ensure_ascii=False)}",
        "",
        "[configs]",
        f"refresh_interval_min = {DEFAULT_REFRESH_INTERVAL_MIN}",
        f"recheck_interval_min = {DEFAULT_RECHECK_INTERVAL_MIN}"
        "  # 0 disables rechecks",
        f"crisis_timeout_min = {DEFAULT_CRISIS_TIMEOUT_MIN}"
        "  # 0 disables crises",
        "crisis_check_urls = [",
        f'  {{ url = "{DEFAULT_CRISIS_CHECK_URL}", '
        f"status_code = {DEFAULT_CRISIS_CHECK_STATUS_CODE} }},",
        "]",
        (
            "check_crisis_urls_during_refresh = "
            f"{str(DEFAULT_CHECK_CRISIS_URLS_DURING_REFRESH).lower()}"
        ),
        f"max_checks_per_refresh = {DEFAULT_MAX_CHECKS_PER_REFRESH}",
        "credibility_window_duration_min = "
        f"{DEFAULT_CREDIBILITY_WINDOW_DURATION_MIN}",
        f"n_credibility_windows = {DEFAULT_N_CREDIBILITY_WINDOWS}",
        f"max_consecutive_fails = {DEFAULT_MAX_CONSECUTIVE_FAILS}",
        f"deprive_timeout_min = {DEFAULT_DEPRIVE_TIMEOUT_MIN}  "
        "# 0 disables deprivation",
        "deprive_timeout_tolerance = "
        f"{DEFAULT_DEPRIVE_TIMEOUT_TOLERANCE}  "
        "# each timeout is randomized by up to this many minutes",
        "check_urls = [",
        '  { url = "https://www.youtube.com/generate_204", status_code = 204 },',
        '  { url = "http://detectportal.firefox.com/success.txt", response_text = "success" },',
        '  { url = "http://www.msftconnecttest.com/connecttest.txt", response_text = "Microsoft Connect Test" },',
        '  { url = "http://captive.apple.com/hotspot-detect.html", response_text = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>" },',
        "]",
        "speed_test_urls = [",
        '  { url = "https://blog.adobe.com/en/publish/2026/11/10/media_1fee39381a5c3b8ebb875051b9f74af46b84f64d3.jpg", md5 = "b547945fe30320ce3dfb2b65b85e8285" },',
        "]",
        "top_configs_to_speed_test_after_refresh = "
        f"{DEFAULT_TOP_CONFIGS_TO_SPEED_TEST}",
        "max_concurrent_checks = 8",
        "sources = [",
        '  # { type = "file", path = "./configs.txt" },  # relative paths are based on this settings file\'s directory',
        '  { type = "url", url = "https://raw.githubusercontent.com/barry-far/V2ray-Config/refs/heads/main/All_Configs_Sub.txt" },',
        '  { type = "url", url = "https://raw.githubusercontent.com/MustafaBaqer/VestraNet-Nodes/refs/heads/main/subscriptions/mix-normal.txt" },',
        '  { type = "url", url = "https://raw.githubusercontent.com/Firmfox/Proxify/refs/heads/main/v2ray_configs/subscriptions/subscription-1.txt" },',
        '  { type = "url", url = "https://raw.githubusercontent.com/Firmfox/Proxify/refs/heads/main/v2ray_configs/subscriptions/subscription-2.txt" },',
        '  { type = "url", url = "https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/refs/heads/main/sub.txt" },',
        '  { type = "url", url = "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/refs/heads/main/configs/all.txt" },',
        '  { type = "url", url = "https://raw.githubusercontent.com/roosterkid/openproxylist/refs/heads/main/V2RAY_RAW.txt" },',
        "]",
        "",
    ]
)


class SettingsError(Exception):
    """raised for an invalid settings.toml."""


@dataclass
class CheckUrl:
    url: str
    status_code: int | None = None
    md5: str | None = None
    response_text: str | None = None


@dataclass
class XrayExtras:
    """optional client-side tweaks applied to every parsed outbound."""

    mux_concurrency: int = 0
    fragment: bool = False
    fragment_packets: str = "tlshello"
    fragment_length: str = "100-200"
    fragment_interval: str = "10-20"
    tcp_fast_open: bool = False


ADD_FILTER_ATTRIBUTES: tuple = ("name", "address", "share_link")


@dataclass
class AddFilter:
    """regex rules deciding whether a new config may be added."""

    never: list = field(default_factory=list)  # compiled patterns
    only: list = field(default_factory=list)  # compiled patterns

    def allows(self, text: str) -> bool:
        """true when text passes the never rules and the only rules."""
        if any(pattern.search(text) for pattern in self.never):
            return False
        if self.only:
            return any(pattern.search(text) for pattern in self.only)
        return True


@dataclass
class AddFilters:
    """the add filters of the three config attributes, all must pass."""

    name: AddFilter = field(default_factory=AddFilter)
    address: AddFilter = field(default_factory=AddFilter)
    share_link: AddFilter = field(default_factory=AddFilter)

    def allows(self, config: Any) -> bool:
        return (
            self.name.allows(config.name)
            and self.address.allows(config.address)
            and self.share_link.allows(config.share_link)
        )


@dataclass
class Source:
    kind: str  # "file" or "URL"
    target: str  # absolute path or URL


@dataclass
class Settings:
    user_agent: str
    verify_tls: bool
    timeout_sec: float
    download_timeout_sec: float
    max_redirects: int
    panel_host: str
    panel_port: int
    panel_password: str
    socks_host: str
    socks_port: int
    socks_username: str
    socks_password: str
    direct_domains: list
    direct_ips: list
    direct_geosites: list
    blocked_domains: list
    blocked_ips: list
    blocked_geosites: list
    refresh_interval_min: float
    recheck_interval_min: float
    crisis_timeout_min: float
    crisis_check_urls: list
    check_crisis_urls_during_refresh: bool
    max_checks_per_refresh: int
    credibility_window_duration_min: float
    n_credibility_windows: int
    max_consecutive_fails: int
    deprive_timeout_min: float
    deprive_timeout_tolerance: float
    check_urls: list
    speed_test_urls: list
    top_configs_to_speed_test_after_refresh: int
    max_concurrent_checks: int
    sources: list
    xray: XrayExtras = field(default_factory=XrayExtras)
    add_filters: AddFilters = field(default_factory=AddFilters)


KNOWN_KEYS: dict = {
    "general": {
        "user_agent", "verify_tls", "timeout_sec",
        "download_timeout_sec", "max_redirects",
    },
    "control_panel": {"listen_addr", "password"},
    "socks": {
        "listen_addr", "username", "password", *ROUTING_LIST_NAMES,
    },
    "configs": {
        "refresh_interval_min",
        "credibility_window_duration_min",
        "recheck_interval_min",
        "crisis_timeout_min",
        "crisis_check_urls",
        "check_crisis_urls_during_refresh",
        "max_checks_per_refresh",
        "n_credibility_windows",
        "max_consecutive_fails",
        "deprive_timeout_min",
        "deprive_timeout_tolerance",
        "check_urls",
        "speed_test_urls",
        "top_configs_to_speed_test_after_refresh",
        "max_concurrent_checks",
        "sources",
        *(
            f"{mode}_add_if_{attribute}_matches"
            for mode in ("never", "only")
            for attribute in ADD_FILTER_ATTRIBUTES
        ),
    },
    "xray": {
        "mux_concurrency",
        "fragment",
        "fragment_packets",
        "fragment_length",
        "fragment_interval",
        "tcp_fast_open",
    },
}
OPTIONAL_KEYS: dict = {
    "general": {
        "user_agent": DEFAULT_USER_AGENT,
        "download_timeout_sec": DEFAULT_DOWNLOAD_TIMEOUT_SEC,
    },
    "control_panel": {"password": ""},
    "socks": {
        "username": DEFAULT_SOCKS_USERNAME,
        "password": DEFAULT_SOCKS_PASSWORD,
        "direct_domains": DEFAULT_DIRECT_DOMAINS,
        "direct_ips": DEFAULT_DIRECT_IPS,
        "direct_geosites": DEFAULT_DIRECT_GEOSITES,
        "blocked_domains": DEFAULT_BLOCKED_DOMAINS,
        "blocked_ips": DEFAULT_BLOCKED_IPS,
        "blocked_geosites": DEFAULT_BLOCKED_GEOSITES,
    },
    "configs": {
        "recheck_interval_min": DEFAULT_RECHECK_INTERVAL_MIN,
        "crisis_timeout_min": DEFAULT_CRISIS_TIMEOUT_MIN,
        "crisis_check_urls": [
            {
                "url": DEFAULT_CRISIS_CHECK_URL,
                "status_code": DEFAULT_CRISIS_CHECK_STATUS_CODE,
            },
        ],
        "check_crisis_urls_during_refresh": (
            DEFAULT_CHECK_CRISIS_URLS_DURING_REFRESH
        ),
        "max_checks_per_refresh": DEFAULT_MAX_CHECKS_PER_REFRESH,
        "credibility_window_duration_min": (
            DEFAULT_CREDIBILITY_WINDOW_DURATION_MIN
        ),
        "n_credibility_windows": DEFAULT_N_CREDIBILITY_WINDOWS,
        "max_consecutive_fails": DEFAULT_MAX_CONSECUTIVE_FAILS,
        "deprive_timeout_min": DEFAULT_DEPRIVE_TIMEOUT_MIN,
        "deprive_timeout_tolerance": DEFAULT_DEPRIVE_TIMEOUT_TOLERANCE,
        "top_configs_to_speed_test_after_refresh": (
            DEFAULT_TOP_CONFIGS_TO_SPEED_TEST
        ),
    },
    "xray": {
        "mux_concurrency": 0,
        "fragment": False,
        "fragment_packets": "tlshello",
        "fragment_length": "100-200",
        "fragment_interval": "10-20",
        "tcp_fast_open": False,
    },
}
_MISSING: object = object()


def read_value(table: dict, section: str, key: str, kind: str) -> Any:
    """read one key of a validated type; kind is str/bool/int/float/list."""
    value = table.get(key, _MISSING)
    if value is _MISSING:
        if key in OPTIONAL_KEYS.get(section, {}):
            return OPTIONAL_KEYS[section][key]
        raise SettingsError(f"[{section}] is missing '{key}'")
    is_number = isinstance(value, (int, float)) and not isinstance(
        value, bool
    )
    valid = {
        "str": isinstance(value, str),
        "bool": isinstance(value, bool),
        "int": isinstance(value, int) and not isinstance(value, bool),
        "float": is_number,
        "list": isinstance(value, list),
        "table": isinstance(value, dict),
    }[kind]
    if not valid:
        raise SettingsError(f"[{section}] '{key}' must be of type {kind}")
    return float(value) if kind == "float" else value


DOMAIN_PREFIXES: tuple = (
    "domain:", "full:", "keyword:", "regexp:", "geosite:",
    "ext:", "dotless:",
)


def convert_domain_line(line: str) -> str | None:
    """convert a user domain line into an Xray domain matcher."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    if text.lower().startswith(DOMAIN_PREFIXES):
        return text
    if re.search(r"\s", text):
        raise ValueError(f"invalid domain: {text}")
    text = text.lower()
    if text.startswith("*."):
        text = text[1:]
    if text.startswith("."):
        # a leading period means the domain and all of its subdomains
        if len(text) < 2:
            raise ValueError(f"invalid domain: {line.strip()}")
        return "domain:" + text[1:]
    return "full:" + text


def convert_ip_line(line: str) -> str | None:
    """convert a user IP/cidr line into an Xray IP matcher."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    if text.lower().startswith(("geoip:", "ext:")):
        return text
    match = re.match(r"^\[([0-9a-fA-F:.]+)\](.*)$", text)
    if match:
        text = match.group(1) + match.group(2)
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ValueError(f"invalid ip or cidr: {line.strip()}") from None
    return text


def convert_geosite_line(line: str) -> tuple:
    """convert one mixed geosite line into an Xray domain or IP matcher."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None, None

    looks_like_ip = (
        text.startswith("[")
        or ":" in text
        or re.fullmatch(r"\d+(?:\.\d+){3}(?:/\d+)?", text)
        is not None
    )
    if looks_like_ip:
        return None, convert_ip_line(text)
    return convert_domain_line(text), None


def read_string_list(table: dict, key: str) -> list:
    """read a list of strings from [SOCKS]."""
    value = read_value(table, "socks", key, "list")
    if not all(isinstance(item, str) for item in value):
        raise SettingsError(f"[socks] '{key}' must contain only strings")
    converter = convert_domain_line if "domains" in key else convert_ip_line
    for item in value:
        try:
            converter(item)
        except ValueError as error:
            raise SettingsError(f"[socks] '{key}': {error}") from error
    return list(value)


def read_geosite_paths(
    table: dict, key: str, settings_dir: str
) -> list:
    """read geosite paths relative to the settings file directory."""
    value = read_value(table, "socks", key, "list")
    if not all(isinstance(item, str) for item in value):
        raise SettingsError(f"[socks] '{key}' must contain only strings")
    paths: list = []
    for item in value:
        path = item.strip()
        if not path:
            raise SettingsError(f"[socks] '{key}' must not contain empty paths")
        paths.append(
            "[local]" if path == "[local]"
            else resolve_settings_path(path, settings_dir)
        )
    return list(dict.fromkeys(paths))


def parse_listen_addr(text: str, where: str) -> tuple:
    """split 'host:port' (IPv6 as '[::1]:port') into (host, port)."""
    host, sep, port_text = text.strip().rpartition(":")
    host = host.strip("[]")
    if not sep or not host or not port_text.isdigit():
        raise SettingsError(f"{where} must look like 'host:port'")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise SettingsError(f"{where} has an invalid port")
    if host != "localhost":
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise SettingsError(f"{where} host must be an ip address") from None
    return host, port


def resolve_settings_path(path: str, settings_dir: str) -> str:
    """resolve a path relative to the settings file directory."""
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        path = os.path.join(settings_dir, path)
    return os.path.normpath(path)


def parse_check_url(item: dict, where: str) -> CheckUrl:
    """parse one { url, status_code?, md5?, response_text? } table."""
    if not isinstance(item.get("url"), str):
        raise SettingsError(f"{where} needs a 'url' string")
    if not re.match(r"^https?://[^/\s]+", item["url"], re.IGNORECASE):
        raise SettingsError(f"{where} has an invalid url")
    for field_name in item:
        if field_name not in (
            "url", "status_code", "md5", "response_text"
        ):
            raise SettingsError(f"{where} has unknown key '{field_name}'")
    status = item.get("status_code")
    if status is not None and (
        isinstance(status, bool) or not isinstance(status, int)
    ):
        raise SettingsError(f"{where} 'status_code' must be an integer")
    digest = item.get("md5")
    if digest is not None and not (
        isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{32}", digest)
    ):
        raise SettingsError(f"{where} 'md5' must be 32 hex digits")
    text = item.get("response_text")
    if text is not None and not (isinstance(text, str) and text.strip()):
        raise SettingsError(
            f"{where} 'response_text' must be a non-empty string"
        )
    return CheckUrl(
        item["url"], status, digest.lower() if digest else None, text
    )


def parse_check_urls(
    configs: dict, key: str, allow_empty: bool = False
) -> list:
    """parse a list of check-URL tables from [configs]."""
    value = read_value(configs, "configs", key, "list")
    if not value and not allow_empty:
        raise SettingsError(
            f"[configs] '{key}' must contain at least one table"
        )
    parsed: list = []
    for index, item in enumerate(value, 1):
        where = f"[configs] '{key}' item {index}"
        if not isinstance(item, dict):
            raise SettingsError(f"{where} must be a table")
        parsed.append(parse_check_url(item, where))
    return parsed


def validate_int_range(
    text: str, where: str, minimum: int
) -> None:
    """validate an Xray integer or 'min-max' range string."""
    match = re.fullmatch(r"(\d+)(?:-(\d+))?", text)
    if match is None:
        raise SettingsError(f"{where} must be an integer or 'min-max' range")
    values = [int(value) for value in match.groups() if value is not None]
    if any(value < minimum for value in values):
        raise SettingsError(f"{where} values must be >= {minimum}")


def parse_xray_extras(data: dict) -> XrayExtras:
    """parse the optional [Xray] section."""
    table = data.get("xray", {})
    mux = read_value(
        table, "xray", "mux_concurrency", "int"
    )
    fragment = read_value(table, "xray", "fragment", "bool")
    packets = read_value(
        table, "xray", "fragment_packets", "str"
    ).strip()
    length = read_value(
        table, "xray", "fragment_length", "str"
    ).strip()
    interval = read_value(
        table, "xray", "fragment_interval", "str"
    ).strip()
    fast_open = read_value(table, "xray", "tcp_fast_open", "bool")

    if not 0 <= mux <= 32767:
        raise SettingsError(
            "[xray] 'mux_concurrency' must be between 0 and 32767"
        )
    if fragment:
        if not (
            packets.lower() == "tlshello"
            or re.fullmatch(r"[1-9]\d*(?:-[1-9]\d*)?", packets)
        ):
            raise SettingsError(
                "[xray] 'fragment_packets' must be 'tlshello' "
                "or a positive integer/range"
            )
        validate_int_range(
            length, "[xray] 'fragment_length'", 1
        )
        validate_int_range(
            interval, "[xray] 'fragment_interval'", 0
        )
    return XrayExtras(
        mux_concurrency=mux,
        fragment=fragment,
        fragment_packets=packets,
        fragment_length=length,
        fragment_interval=interval,
        tcp_fast_open=fast_open,
    )


def compile_regex(text: str) -> re.Pattern:
    """compile a user regex (Python re syntax), raising re.error.

    the add filters in settings.toml and the panel search both use this,
    so a pattern means the same thing in both places.
    """
    try:
        return re.compile(text)
    except (RecursionError, OverflowError) as error:
        raise re.error(str(error) or type(error).__name__) from error


def parse_add_filter(configs: dict, attribute: str) -> AddFilter:
    """parse never_add_if_X_matches and only_add_if_X_matches of [configs].

    each value is one regex string or a non-empty list of them. Python
    re syntax is used, see the readme.
    """
    rules: dict = {}
    for mode in ("never", "only"):
        key = f"{mode}_add_if_{attribute}_matches"
        value = configs.get(key, _MISSING)
        if value is _MISSING:
            continue
        items = [value] if isinstance(value, str) else value
        if (
            not isinstance(items, list)
            or not items
            or not all(isinstance(item, str) for item in items)
        ):
            raise SettingsError(
                f"[configs] '{key}' must be a string or a non-empty "
                "list of strings"
            )
        compiled: list = []
        for item in items:
            if not item:
                raise SettingsError(
                    f"[configs] '{key}' must not contain an empty pattern"
                )
            try:
                compiled.append(compile_regex(item))
            except re.error as error:
                raise SettingsError(
                    f"[configs] '{key}' has an invalid regex "
                    f"{item!r}: {error}"
                ) from error
        rules[mode] = compiled
    if len(rules) == 2:
        raise SettingsError(
            f"[configs] 'never_add_if_{attribute}_matches' and "
            f"'only_add_if_{attribute}_matches' cannot be used together"
        )
    return AddFilter(**rules)


def parse_settings_text(
    text: str, settings_dir: str | None = None
) -> Settings:
    """parse and validate settings text, resolving paths beside the file."""
    if settings_dir is None:
        settings_dir = os.path.dirname(os.path.abspath(SETTINGS_PATH))
    else:
        settings_dir = os.path.abspath(os.path.expanduser(settings_dir))
    try:
        data = toml_loads(text)
    except (ValueError, RecursionError) as error:
        raise SettingsError(f"badly formatted toml: {error}") from error

    # sections and unknown keys
    for section, keys in KNOWN_KEYS.items():
        section_data = data.get(section)
        if section_data is None and section == "xray":
            continue
        if not isinstance(section_data, dict):
            raise SettingsError(f"missing section [{section}]")
        for key in section_data:
            if key not in keys:
                raise SettingsError(f"[{section}] has unknown key '{key}'")
    for section in data:
        if section not in KNOWN_KEYS:
            raise SettingsError(f"unknown section [{section}]")
    general, panel = data["general"], data["control_panel"]
    socks, configs = data["socks"], data["configs"]

    # general
    user_agent = read_value(
        general, "general", "user_agent", "str"
    )
    verify_tls = read_value(general, "general", "verify_tls", "bool")
    timeout = read_value(general, "general", "timeout_sec", "float")
    download_timeout = read_value(
        general, "general", "download_timeout_sec", "float"
    )
    redirects = read_value(general, "general", "max_redirects", "int")
    if not math.isfinite(timeout) or timeout <= 0:
        raise SettingsError(
            "[general] 'timeout_sec' must be finite and positive"
        )
    if not math.isfinite(download_timeout) or download_timeout <= 0:
        raise SettingsError(
            "[general] 'download_timeout_sec' must be finite and positive"
        )
    if redirects < 0:
        raise SettingsError("[general] 'max_redirects' must be >= 0")

    # control panel and SOCKS proxy
    panel_host, panel_port = parse_listen_addr(
        read_value(panel, "control_panel", "listen_addr", "str"),
        "[control_panel] 'listen_addr'",
    )
    panel_password = read_value(panel, "control_panel", "password", "str")
    socks_host, socks_port = parse_listen_addr(
        read_value(socks, "socks", "listen_addr", "str"),
        "[socks] 'listen_addr'",
    )
    username = read_value(socks, "socks", "username", "str")
    password = read_value(socks, "socks", "password", "str")
    direct_domains = read_string_list(socks, "direct_domains")
    direct_ips = read_string_list(socks, "direct_ips")
    direct_geosites = read_geosite_paths(
        socks, "direct_geosites", settings_dir
    )
    blocked_domains = read_string_list(socks, "blocked_domains")
    blocked_ips = read_string_list(socks, "blocked_ips")
    blocked_geosites = read_geosite_paths(
        socks, "blocked_geosites", settings_dir
    )
    if bool(username) != bool(password):
        raise SettingsError(
            "[socks] 'username' and 'password' must both be set or empty"
        )

    # numeric settings of [configs]
    interval = read_value(
        configs, "configs", "refresh_interval_min", "float"
    )
    credibility_window_duration = read_value(
        configs, "configs", "credibility_window_duration_min", "float"
    )
    credibility_windows = read_value(
        configs, "configs", "n_credibility_windows", "int"
    )
    max_consecutive_fails = read_value(
        configs, "configs", "max_consecutive_fails", "int"
    )
    deprive_timeout = read_value(
        configs, "configs", "deprive_timeout_min", "float"
    )
    deprive_tolerance = read_value(
        configs, "configs", "deprive_timeout_tolerance", "float"
    )
    workers = read_value(configs, "configs", "max_concurrent_checks", "int")
    top_n = read_value(
        configs,
        "configs",
        "top_configs_to_speed_test_after_refresh",
        "int",
    )
    recheck = read_value(
        configs, "configs", "recheck_interval_min", "float"
    )
    crisis_timeout = read_value(
        configs, "configs", "crisis_timeout_min", "float"
    )
    max_checks = read_value(
        configs, "configs", "max_checks_per_refresh", "int"
    )
    if not math.isfinite(recheck) or recheck < 0:
        raise SettingsError(
            "[configs] 'recheck_interval_min' must be finite and >= 0 "
            "(0 disables rechecks)"
        )
    if not math.isfinite(crisis_timeout) or crisis_timeout < 0:
        raise SettingsError(
            "[configs] 'crisis_timeout_min' must be finite and >= 0 "
            "(0 disables crises)"
        )
    if max_checks < 0:
        raise SettingsError(
            "[configs] 'max_checks_per_refresh' must be >= 0 (0 = no limit)"
        )
    if not math.isfinite(interval) or interval <= 0:
        raise SettingsError(
            "[configs] 'refresh_interval_min' must be finite and positive"
        )
    if (
        not math.isfinite(credibility_window_duration)
        or credibility_window_duration <= 0
    ):
        raise SettingsError(
            "[configs] 'credibility_window_duration_min' "
            "must be finite and positive"
        )
    if credibility_windows < 0:
        raise SettingsError(
            "[configs] 'n_credibility_windows' must be >= 0"
        )
    if max_consecutive_fails < 0:
        raise SettingsError(
            "[configs] 'max_consecutive_fails' must be >= 0"
        )
    if not math.isfinite(deprive_timeout) or deprive_timeout < 0:
        raise SettingsError(
            "[configs] 'deprive_timeout_min' must be finite and >= 0 "
            "(0 disables deprivation)"
        )
    if not math.isfinite(deprive_tolerance) or deprive_tolerance < 0:
        raise SettingsError(
            "[configs] 'deprive_timeout_tolerance' must be finite "
            "and >= 0"
        )
    if workers < 1:
        raise SettingsError("[configs] 'max_concurrent_checks' must be >= 1")
    if top_n < 0:
        raise SettingsError(
            "[configs] 'top_configs_to_speed_test_after_refresh' must be >= 0"
        )

    # each check/speed-test list uses the same table format
    check_urls = parse_check_urls(configs, "check_urls")
    crisis_check_urls = parse_check_urls(
        configs, "crisis_check_urls", allow_empty=True
    )
    check_crisis_urls_during_refresh = read_value(
        configs, "configs", "check_crisis_urls_during_refresh", "bool"
    )
    speed_test_urls = parse_check_urls(configs, "speed_test_urls")
    xray = parse_xray_extras(data)
    add_filters = AddFilters(
        **{
            attribute: parse_add_filter(configs, attribute)
            for attribute in ADD_FILTER_ATTRIBUTES
        }
    )

    # sources (local-configs.txt is always included implicitly)
    sources: list = []
    raw_sources = read_value(configs, "configs", "sources", "list")
    for index, item in enumerate(raw_sources, 1):
        where = f"[configs] sources item {index}"
        if not isinstance(item, dict):
            raise SettingsError(f"{where} must be a table")
        kind = item.get("type")
        allowed = None
        if kind == "file":
            allowed = {"type", "path"}
        elif kind == "url":
            allowed = {"type", "url"}
        if allowed is not None:
            for field_name in item:
                if field_name not in allowed:
                    raise SettingsError(
                        f"{where} has unknown key '{field_name}'"
                    )
        if kind == "file" and isinstance(item.get("path"), str):
            sources.append(Source(
                "file", resolve_settings_path(item["path"], settings_dir)
            ))
        elif kind == "url" and isinstance(item.get("url"), str):
            if not re.match(
                r"^https?://[^/\s]+", item["url"], re.IGNORECASE
            ):
                raise SettingsError(f"{where} has an invalid url")
            sources.append(Source("url", item["url"]))
        else:
            raise SettingsError(
                f"{where} needs type = \"file\" with 'path' "
                "or type = \"url\" with 'url'"
            )

    return Settings(
        user_agent=user_agent,
        verify_tls=verify_tls,
        timeout_sec=timeout,
        download_timeout_sec=download_timeout,
        max_redirects=redirects,
        panel_host=panel_host,
        panel_port=panel_port,
        panel_password=panel_password,
        socks_host=socks_host,
        socks_port=socks_port,
        socks_username=username,
        socks_password=password,
        direct_domains=direct_domains,
        direct_ips=direct_ips,
        direct_geosites=direct_geosites,
        blocked_domains=blocked_domains,
        blocked_ips=blocked_ips,
        blocked_geosites=blocked_geosites,
        refresh_interval_min=interval,
        credibility_window_duration_min=credibility_window_duration,
        recheck_interval_min=recheck,
        crisis_timeout_min=crisis_timeout,
        crisis_check_urls=crisis_check_urls,
        check_crisis_urls_during_refresh=check_crisis_urls_during_refresh,
        max_checks_per_refresh=max_checks,
        n_credibility_windows=credibility_windows,
        max_consecutive_fails=max_consecutive_fails,
        deprive_timeout_min=deprive_timeout,
        deprive_timeout_tolerance=deprive_tolerance,
        check_urls=check_urls,
        speed_test_urls=speed_test_urls,
        top_configs_to_speed_test_after_refresh=top_n,
        max_concurrent_checks=workers,
        sources=sources,
        xray=xray,
        add_filters=add_filters,
    )


FILE_WRITE_LOCK: threading.Lock = threading.Lock()


def write_text_atomic(path: str, text: str) -> None:
    """write a file so readers never see a half-written version.

    the file is private (0600) from the first byte, because settings.toml,
    state.toml and local-configs.txt hold passwords and share links.
    """
    parent_dir = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent_dir, mode=0o700, exist_ok=True)
    temp_path = path + ".part"
    with FILE_WRITE_LOCK:  # writers must not share the temp file
        fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.chmod(temp_path, 0o600)  # also fixes a stale temp file
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        replace_file(temp_path, path)


def load_settings_file(path: str | None = None) -> Settings:
    """read settings.toml (creating the default on first run) or exit."""
    path = SETTINGS_PATH if path is None else path
    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.exists(path):
        try:
            write_text_atomic(path, DEFAULT_SETTINGS_TEXT)
        except OSError as error:
            print(f"{APP_NAME}: cannot create {path}: {error}")
            sys.exit(1)
        print(f"{APP_NAME}: created default {path}")
    try:
        with open(path, encoding="utf-8") as handle:
            return parse_settings_text(
                handle.read(), os.path.dirname(path)
            )
    except (SettingsError, OSError, UnicodeDecodeError) as error:
        print(f"{APP_NAME}: invalid {path}: {error}")
        sys.exit(1)
