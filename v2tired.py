#!/usr/bin/env python3
"""v2tired keeps a SOCKS proxy on the best working V2Ray config.

it gathers share links from files and URLs, tests and scores configs,
switches the proxy to a working config, and provides a web control panel.
settings live in config.toml and persistent config data in state.toml.
"""

from __future__ import annotations

import argparse
import atexit
import base64
import binascii
import collections
import contextlib
import copy
import hashlib
import hmac
import http.client
import http.server
import importlib
import io
import ipaddress
import json
import logging
import math
import os
import platform
import random
import re
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

APP_NAME: str = "v2tired"
VERSION: str = "0.1"
MIN_PYTHON: tuple = (3, 8)
SCRIPT_DIR: str = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH: str = os.path.join(SCRIPT_DIR, "config.toml")
STATE_PATH: str = os.path.join(SCRIPT_DIR, "state.toml")
XRAY_DIR: str = os.path.join(SCRIPT_DIR, "xray-bin")
XRAY_PATH: str = os.path.join(XRAY_DIR, "xray")
XRAY_DOWNLOAD_BASE: str = (
    "https://github.com/XTLS/Xray-core/releases/latest/download/"
)
DEFAULT_USER_AGENT: str = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/158.0.0.0 Safari/537.36"
)
SOURCE_MAX_BYTES: int = 32 * 1024 * 1024
CHECK_MAX_BYTES: int = 64 * 1024 * 1024
SEC_PER_MIN: float = 60.0

# set by check_environment(), these modules are optional at import time
toml_loads: Callable[[str], dict] = lambda text: {}
ssl: Any = None


# stable clock for all interval timing

def pick_stable_clock() -> Callable[[], float]:
    """return a clock that never jumps and keeps counting during sleep.

    CLOCK_BOOTTIME keeps running while a phone is suspended. the plain
    monotonic clock stops then, and the wall clock can be stepped
    forwards or backwards by the system, so neither is dependable for
    "run again in N minutes" on android.
    """
    clock_id = getattr(time, "CLOCK_BOOTTIME", None)
    if clock_id is not None:
        try:
            time.clock_gettime(clock_id)
        except OSError:
            pass
        else:
            return lambda: time.clock_gettime(clock_id)
    return time.monotonic


stable_clock_s: Callable[[], float] = pick_stable_clock()


# step 0: environment detection and dependency checks

def is_termux() -> bool:
    """true when running inside termux on android."""
    prefix = os.environ.get("PREFIX", "")
    return "com.termux" in prefix or "TERMUX_VERSION" in os.environ


def is_android() -> bool:
    """true on any android environment (termux included)."""
    return (
        is_termux()
        or hasattr(sys, "getandroidapilevel")
        or "ANDROID_ROOT" in os.environ
    )


def network_is_disconnected(net_dir: str = "/sys/class/net") -> bool:
    """detect a device with every non-loopback network interface down.

    /sys/class/net is readable without special permissions on Linux and
    Termux/Android. when it is unavailable, return false instead of risking
    a false cancellation.
    """
    try:
        names = [
            name for name in os.listdir(net_dir)
            if name != "lo"
        ]
    except OSError:
        LOG.debug("cannot inspect network interfaces at %s", net_dir)
        return False
    if not names:
        return True

    inspected = False
    for name in names:
        base = os.path.join(net_dir, name)
        try:
            with open(
                os.path.join(base, "operstate"), encoding="ascii"
            ) as handle:
                state = handle.read().strip().lower()
            inspected = True
        except OSError:
            state = ""
        if state == "up":
            return False
        if state and state != "unknown":
            continue
        # UNKNOWN is used by tunnels and some virtual devices while they
        # are usable, so check their interface flags before deciding.
        try:
            with open(os.path.join(base, "flags"), encoding="ascii") as handle:
                flags = int(handle.read().strip(), 16)
            inspected = True
        except (OSError, ValueError):
            if state == "unknown":
                return False
            continue
        if flags & 0x1 and flags & 0x40:  # IFF_UP and IFF_RUNNING
            return False
    return inspected


def detect_package_manager() -> str:
    """return the system package manager key used by install_hint()."""
    if is_termux():
        return "termux"
    for name in ("apt-get", "dnf", "pacman", "apk", "zypper"):
        if shutil.which(name):
            return name
    return "other"


# install commands per dependency, keyed by package manager
INSTALL_COMMANDS: dict = {
    "python": {
        "termux": "pkg upgrade python",
        "apt-get": "sudo apt-get install --only-upgrade python3",
        "dnf": "sudo dnf upgrade python3",
        "pacman": "sudo pacman -S python",
        "apk": "sudo apk add --upgrade python3",
        "zypper": "sudo zypper update python3",
        "other": "install python 3.8 or newer from your package manager",
    },
    "tomli": {
        "termux": "pip install tomli",
        "apt-get": "sudo apt-get install python3-tomli",
        "dnf": "sudo dnf install python3-tomli",
        "pacman": "sudo pacman -S python-tomli",
        "apk": "sudo apk add py3-tomli",
        "zypper": "sudo zypper install python3-tomli",
        "other": "python3 -m pip install --user tomli",
    },
    "ssl": {
        "termux": "pkg install --reinstall python openssl",
        "apt-get": "sudo apt-get install --reinstall python3 libssl3",
        "dnf": "sudo dnf reinstall python3 openssl-libs",
        "pacman": "sudo pacman -S python openssl",
        "apk": "sudo apk add --force-overwrite python3 openssl",
        "zypper": "sudo zypper install --force python3 libopenssl3",
        "other": "reinstall python3 with ssl support",
    },
    "ca-certificates": {
        "termux": "pkg install ca-certificates",
        "apt-get": "sudo apt-get install ca-certificates",
        "dnf": "sudo dnf install ca-certificates",
        "pacman": "sudo pacman -S ca-certificates",
        "apk": "sudo apk add ca-certificates",
        "zypper": "sudo zypper install ca-certificates",
        "other": "install your distribution's ca-certificates package",
    },
}


def install_hint(need: str) -> str:
    """return the command that fixes a missing dependency."""
    table = INSTALL_COMMANDS[need]
    return table.get(detect_package_manager(), table["other"])


def has_ca_certificates() -> bool:
    """check that python can find a bundle of trusted root certificates."""
    paths = ssl.get_default_verify_paths()
    candidates = [
        os.environ.get("SSL_CERT_FILE", ""),
        paths.cafile or "",
        paths.openssl_cafile or "",
    ]
    if any(path and os.path.isfile(path) for path in candidates):
        return True
    directories = [paths.capath or "", paths.openssl_capath or ""]
    return any(
        path and os.path.isdir(path) and os.listdir(path)
        for path in directories
    )


def check_environment() -> None:
    """verify python, packages and the platform, or tell how to fix."""
    global toml_loads, ssl
    problems: list = []

    # platform: linux and termux only (python 3.13+ reports "android")
    supported = sys.platform.startswith(("linux", "android"))
    if not (supported or is_termux()):
        print(f"{APP_NAME}: only linux and termux are supported")
        sys.exit(1)

    # python version
    if sys.version_info < MIN_PYTHON:
        problems.append(
            (
                "python %d.%d or newer is required (found %d.%d)"
                % (MIN_PYTHON + sys.version_info[:2]),
                install_hint("python"),
            )
        )

    # toml parser: tomllib (python 3.11+) or the tomli package
    for module_name in ("tomllib", "tomli"):
        try:
            toml_loads = importlib.import_module(module_name).loads
            break
        except ImportError:
            continue
    else:
        problems.append(
            ("python package 'tomli' is missing", install_hint("tomli"))
        )

    # ssl support and a root certificate bundle
    try:
        ssl = importlib.import_module("ssl")
    except ImportError:
        problems.append(
            ("python was built without ssl support", install_hint("ssl"))
        )
    else:
        if not has_ca_certificates():
            problems.append(
                (
                    "no root certificates found (https would fail)",
                    install_hint("ca-certificates"),
                )
            )

    # xray needs a known cpu architecture
    if xray_asset_name() == "":
        problems.append(
            (
                "unsupported cpu architecture: " + platform.machine(),
                "build xray yourself and put it at " + XRAY_PATH,
            )
        )

    if problems:
        print(f"{APP_NAME}: some requirements are not met:\n")
        for message, command in problems:
            print(f"  - {message}\n    fix: {command}\n")
        sys.exit(1)


# step 1: xray binary

def xray_asset_name() -> str:
    """return the release asset name for this cpu, or '' if unknown."""
    machine = platform.machine().lower()
    arch_table = {
        "x86_64": "64",
        "amd64": "64",
        "i386": "32",
        "i686": "32",
        "aarch64": "arm64-v8a",
        "arm64": "arm64-v8a",
        "armv8l": "arm32-v7a",
        "armv7l": "arm32-v7a",
        "armv6l": "arm32-v6",
        "armv5tel": "arm32-v5",
        "riscv64": "riscv64",
        "loongarch64": "loong64",
        "ppc64le": "ppc64le",
        "ppc64": "ppc64",
        "s390x": "s390x",
    }
    arch = arch_table.get(machine, "")
    if not arch:
        return ""

    # android builds exist for arm64 and amd64 only
    if is_android() and arch in ("arm64-v8a", "64"):
        arch = "arm64-v8a" if arch == "arm64-v8a" else "amd64"
        return f"Xray-android-{arch}.zip"
    return f"Xray-linux-{arch}.zip"


def xray_version_line() -> str:
    """return the first line of 'xray version', or '' if it won't run."""
    if not os.path.isfile(XRAY_PATH):
        return ""
    try:
        result = subprocess.run(
            [XRAY_PATH, "version"],
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if result.returncode != 0:
        return ""
    lines = result.stdout.decode("utf-8", "replace").splitlines()
    return lines[0] if lines else ""


def download_headers() -> dict:
    """request headers for the plain downloads (xray release, fonts)."""
    user_agent = (
        settings.user_agent if settings is not None
        else DEFAULT_USER_AGENT
    )
    return {"User-Agent": user_agent}


def http_get_bytes(url: str, timeout_s: float = 60.0) -> bytes:
    """plain https download used for the xray release (always verified)."""
    request = urllib.request.Request(url, headers=download_headers())
    with urllib.request.urlopen(request, timeout=timeout_s) as response:
        return response.read()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """make urllib report a redirect instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def resolve_xray_release(asset: str) -> tuple:
    """return (version tag, direct download url) of the latest release.

    the 'latest/download' url redirects to the versioned one, which also
    pins the archive and its digest to the same release.
    """
    request = urllib.request.Request(
        XRAY_DOWNLOAD_BASE + asset,
        headers=download_headers(),
        method="HEAD",
    )
    location = ""
    try:
        urllib.request.build_opener(NoRedirect).open(request, timeout=30.0)
    except urllib.error.HTTPError as error:
        location = error.headers.get("Location", "")
    match = re.search(r"/releases/download/([^/]+)/", location)
    if match is None:
        raise RuntimeError("could not find out the latest xray version")
    return match.group(1), location


def ensure_xray(force: bool = False) -> None:
    """download the xray binary for this system unless already present."""
    version_line = xray_version_line()
    if version_line and not force:
        LOG.info("using xray: %s", version_line)
        return

    asset = xray_asset_name()
    system = "android" if is_android() else "linux"
    direct_url = ""
    try:
        # the 'latest/download' redirect needs no api call (no rate limit)
        tag, direct_url = resolve_xray_release(asset)
        print(
            f"{APP_NAME}: downloading xray {tag} for {system}/"
            f"{platform.machine()} ({asset}) ..."
        )
        print(f"  direct link: {direct_url}")
        if version_line:
            print(f"  replacing the installed {version_line}")
        archive = http_get_bytes(direct_url, 300.0)

        # verify the sha256 digest published with the release; an archive
        # that cannot be verified is never installed
        digest_text = http_get_bytes(direct_url + ".dgst", 30.0).decode(
            "utf-8", "replace"
        )
        match = re.search(r"SHA2-256=\s*([0-9a-fA-F]{64})", digest_text)
        if match is None:
            raise RuntimeError("the release has no sha256 digest")
        if match.group(1).lower() != hashlib.sha256(archive).hexdigest():
            raise RuntimeError("sha256 digest mismatch")

        # extract only the files we need, never trusting archive paths
        os.makedirs(XRAY_DIR, exist_ok=True)
        wanted = {"xray", "geoip.dat", "geosite.dat", "LICENSE"}
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            for member in bundle.namelist():
                base = os.path.basename(member)
                if base not in wanted:
                    continue
                target = os.path.join(XRAY_DIR, base)
                with open(target + ".part", "wb") as handle:
                    handle.write(bundle.read(member))
                os.replace(target + ".part", target)
        os.chmod(XRAY_PATH, 0o755)
    except Exception as error:  # network, parsing or filesystem problems
        print(f"{APP_NAME}: could not download xray: {error}")
        link = direct_url or "https://github.com/XTLS/Xray-core/releases"
        print(
            f"  download the zip for your system manually from\n"
            f"  {link}\n"
            f"  and extract the 'xray' binary and the .dat files into\n"
            f"  {XRAY_DIR}"
        )
        sys.exit(1)

    version_line = xray_version_line()
    if not version_line:
        print(f"{APP_NAME}: the downloaded xray binary does not run here")
        sys.exit(1)
    LOG.info("installed xray: %s", version_line)


# interface fonts (kept local, downloaded once if they are missing)

FONTS_DIR: str = os.path.join(SCRIPT_DIR, "fonts")
FONT_BASE_URL: str = "https://raw.githubusercontent.com/google/fonts/main/ofl/"
FONT_FILES: dict = {
    "Lato/Lato-Regular.ttf": "lato/Lato-Regular.ttf",
    "Lato/Lato-Bold.ttf": "lato/Lato-Bold.ttf",
    "Lato/OFL.txt": "lato/OFL.txt",
    "SpaceMono/SpaceMono-Regular.ttf": "spacemono/SpaceMono-Regular.ttf",
    "SpaceMono/SpaceMono-Bold.ttf": "spacemono/SpaceMono-Bold.ttf",
    "SpaceMono/OFL.txt": "spacemono/OFL.txt",
}


def download_fonts(missing: list) -> None:
    """fetch font files; give up quietly after the first failure."""
    for relative, upstream in missing:
        target = os.path.join(FONTS_DIR, *relative.split("/"))
        try:
            data = http_get_bytes(FONT_BASE_URL + upstream, 8.0)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target + ".part", "wb") as handle:
                handle.write(data)
            os.replace(target + ".part", target)
            LOG.info("downloaded font file %s", relative)
        except OSError as error:
            LOG.warning(
                "fonts could not be downloaded (%s), the control panel "
                "will use system fonts",
                error,
            )
            return


def ensure_fonts() -> None:
    """download missing font files in the background (best effort).

    this never delays startup: without internet the panel simply falls
    back to the fonts of the device.
    """
    missing = [
        (relative, upstream)
        for relative, upstream in FONT_FILES.items()
        if not os.path.isfile(os.path.join(FONTS_DIR, *relative.split("/")))
    ]
    if missing:
        threading.Thread(
            target=download_fonts, args=(missing,), daemon=True
        ).start()


# logging with an in-memory ring buffer for the control panel

LOG: logging.Logger = logging.getLogger(APP_NAME)
XRAY_LOG: logging.Logger = logging.getLogger(APP_NAME + ".xray")
LOG_LEVEL: str = "info"
LOG_LEVELS: dict = {
    "error": logging.ERROR,
    "warning": logging.WARNING,
    "warn": logging.WARNING,
    "info": logging.INFO,
    "debug": logging.DEBUG,
}


class RingHandler(logging.Handler):
    """keeps the latest log lines so the control panel can show them."""

    def __init__(self, capacity: int = 3000) -> None:
        super().__init__()
        self.lines: collections.deque = collections.deque(maxlen=capacity)
        self.sequence: int = 0
        self.guard: threading.Lock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        text = self.format(record)
        with self.guard:
            self.sequence += 1
            self.lines.append((self.sequence, text))

    def since(self, after: int) -> tuple:
        """return (lines newer than 'after', latest sequence number)."""
        with self.guard:
            fresh = [text for seq, text in self.lines if seq > after]
            return fresh, self.sequence


RING: RingHandler = RingHandler()


class FileLineHandler(logging.Handler):
    """append log lines to a file, keeping at most max_lines of them."""

    def __init__(self, path: str, max_lines: int) -> None:
        super().__init__()
        self.path: str = path
        self.max_lines: int = max_lines
        self.batch: int = max(1, max_lines // 10)
        self.stream: Any = None
        self.count: int = 0
        self._trim(self.max_lines)
        atexit.register(self.close)

    def _trim(self, keep: int) -> None:
        """keep only the newest keep lines of the file."""
        try:
            with open(
                self.path, "r", encoding="utf-8", errors="replace"
            ) as handle:
                lines = handle.readlines()
        except OSError:
            lines = []
        if len(lines) > keep:
            lines = lines[-keep:] if keep > 0 else []
            with open(
                self.path, "w", encoding="utf-8", errors="replace"
            ) as handle:
                handle.writelines(lines)
        self.count = len(lines)
        self.stream = open(
            self.path, "a", encoding="utf-8", errors="replace"
        )

    def emit(self, record: logging.LogRecord) -> None:
        if self.stream is None:
            return
        try:
            if self.count >= self.max_lines:
                self.stream.close()
                self.stream = None
                self._trim(self.max_lines - self.batch)
            self.stream.write(self.format(record) + "\n")
            self.stream.flush()
            self.count += 1
        except OSError:
            self.handleError(record)

    def close(self) -> None:
        if self.stream is not None:
            self.stream.close()
            self.stream = None
        super().close()


class LocalLogFormatter(logging.Formatter):
    """format log levels compactly and timestamps in the local time zone."""

    def format(self, record: logging.LogRecord) -> str:
        formatted_record = copy.copy(record)
        if formatted_record.levelname == "WARNING":
            formatted_record.levelname = "WARN"
        return super().format(formatted_record)

    def formatTime(
        self, record: logging.LogRecord, datefmt: str | None = None
    ) -> str:
        local_time = time.localtime(record.created)
        return time.strftime(
            datefmt or "%Y-%m-%d  %H:%M:%S %z", local_time
        )


def setup_logging(
    level_name: str, log_file: str | None, log_lines: int
) -> None:
    """install console and ring handlers, plus an optional file handler."""
    global LOG_LEVEL
    if not LOG.handlers:
        formatter = LocalLogFormatter(
            "%(asctime)s  %(levelname)-5s %(message)s",
            "%Y-%m-%d  %H:%M:%S %z",
        )
        console = logging.StreamHandler(sys.stderr)
        console.setFormatter(formatter)
        RING.setFormatter(formatter)
        LOG.addHandler(console)
        LOG.addHandler(RING)
        if log_file is not None:
            try:
                file_handler = FileLineHandler(log_file, log_lines)
            except OSError as error:
                print(
                    f"{APP_NAME}: cannot open log file {log_file}: "
                    f"{error}"
                )
            else:
                file_handler.setFormatter(formatter)
                LOG.addHandler(file_handler)
        LOG.propagate = False
    LOG_LEVEL = level_name
    LOG.setLevel(LOG_LEVELS[level_name])


XRAY_TIMESTAMP_RE: re.Pattern = re.compile(
    r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?\s*"
)


def strip_xray_timestamp(line: str) -> str:
    """remove xray's own timestamp, our formatter adds one."""
    return XRAY_TIMESTAMP_RE.sub("", line, count=1)


XRAY_LEVEL_PREFIX_RE: re.Pattern = re.compile(
    r"^\[(Info|Warning|Error)\]\s*"
)
XRAY_LOG_LEVELS: dict = {
    "Info": logging.INFO,
    "Warning": logging.WARNING,
    "Error": logging.ERROR,
}


def parse_xray_log_line(line: str) -> tuple:
    """return an xray log's severity and message without its level prefix."""
    match = XRAY_LEVEL_PREFIX_RE.match(line)
    if match is None:
        return logging.DEBUG, line
    return XRAY_LOG_LEVELS[match.group(1)], line[match.end():]


# step 3: config.toml

ADOBE_URL: str = (
    "https://blog.adobe.com/en/publish/2026/11/10/"
    "media_1fee39381a5c3b8ebb875051b9f74af46b84f64d3.jpg"
)
ADOBE_MD5: str = "b547945fe30320ce3dfb2b65b85e8285"
SOURCE_URL: str = (
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/"
    "refs/heads/main/All_Configs_Sub.txt"
)

DEFAULT_DIRECT_DOMAINS: list = [
    "localhost",
    "google.com",
    ".ir",
    ".digikala.com",
    ".eitaa.com",
    ".wikishia.net",
    ".utwente.nl",
    ".par30games.net",
    ".digikala.com",
    ".gaplication.com",
    ".snapp.taxi",
    ".eitaa.com",
    ".bale.ai",
    ".thecaferobot.com",
    ".parsimap.com",
    ".cafearz.com",
]
DEFAULT_DIRECT_IPS: list = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "[::1]",
    "[fc00::]/7",
    "[fe80::]/10",
    "185.166.104.30",
    "2.189.68.106",
    "185.166.104.6",
    "2.188.186.84",
    "2.189.58.63",
    "198.18.0.2",
    "2.188.186.88",
    "198.18.0.2",
    "185.38.109.201",
]
ROUTING_LIST_NAMES: tuple = (
    "direct_domains",
    "direct_ips",
    "blocked_domains",
    "blocked_ips",
)


DEFAULT_CONFIG_TEXT: str = "\n".join(
    [
        "[general]",
        'user_agent = "%s"' % DEFAULT_USER_AGENT,
        "verify_tls = true",
        "timeout_sec = 10.0",
        "source_timeout_sec = 60.0",
        "max_redirects = 10",
        "",
        "[control_panel]",
        'listen_addr = "127.0.0.1:7344"',
        'password = "admin"',
        "",
        "[socks]",
        'listen_addr = "127.0.0.1:10505"  # 127.0.0.1: only this device, '
        "0.0.0.0: everything on LAN",
        'username = ""  # optional authentication for the exposed proxy',
        'password = ""',
        "# a leading period (.example.com) matches the domain and all of its",
        "# subdomains. without it only the exact domain matches.",
        "direct_domains = [",
        *[f'  {json.dumps(item, ensure_ascii=False)},'
          for item in DEFAULT_DIRECT_DOMAINS],
        "]",
        "# also accepts CIDRs",
        "direct_ips = [",
        *[f'  {json.dumps(item, ensure_ascii=False)},'
          for item in DEFAULT_DIRECT_IPS],
        "]",
        "blocked_domains = []",
        "blocked_ips = []",
        "",
        "[configs]",
        "refresh_interval_min = 60  # minutes",
        "recheck_active_config_interval_min = 1  # minutes",
        "max_checks_per_refresh = 300",
        "n_recorded_windows = 24",
        "max_consecutive_fails = 3",
        "check_urls = [",
        '  { url = "https://www.youtube.com/generate_204", '
        "status_code = 204 },",
        "]",
        "speed_test_urls = [",
        '  { url = "%s", md5 = "%s" },' % (ADOBE_URL, ADOBE_MD5),
        "]",
        "top_configs_to_speed_test_after_refresh = 0",
        "max_concurrent_checks = 8",
        "sources = [",
        '  # { type = "file", path = "./configs.txt" },  '
        "# `.` is the script's parent directory",
        '  { type = "url", url = "%s" }' % SOURCE_URL,
        "]",
        "",
    ]
)


class ConfigError(Exception):
    """raised for an invalid config.toml."""


@dataclass
class CheckUrl:
    url: str
    status_code: int | None = None
    md5: str | None = None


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

    def allows(self, config: Config) -> bool:
        return (
            self.name.allows(config.name)
            and self.address.allows(config.address)
            and self.share_link.allows(config.share_link)
        )


@dataclass
class Source:
    kind: str  # "file" or "url"
    target: str  # absolute path or url


@dataclass
class Settings:
    user_agent: str
    verify_tls: bool
    timeout_sec: float
    source_timeout_sec: float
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
    blocked_domains: list
    blocked_ips: list
    refresh_interval_min: float
    recheck_active_config_interval_min: float
    max_checks_per_refresh: int
    n_recorded_windows: int
    max_consecutive_fails: int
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
        "source_timeout_sec", "max_redirects",
    },
    "control_panel": {"listen_addr", "password"},
    "socks": {
        "listen_addr", "username", "password", *ROUTING_LIST_NAMES,
    },
    "configs": {
        "refresh_interval_min",
        "recheck_active_config_interval_min",
        "max_checks_per_refresh",
        "n_recorded_windows",
        "max_consecutive_fails",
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
        "source_timeout_sec": 60.0,
    },
    "control_panel": {"password": ""},
    "socks": {
        "username": "",
        "password": "",
        "direct_domains": DEFAULT_DIRECT_DOMAINS,
        "direct_ips": DEFAULT_DIRECT_IPS,
        "blocked_domains": [],
        "blocked_ips": [],
    },
    "configs": {
        "recheck_active_config_interval_min": 1,
        "max_checks_per_refresh": 300,
        "n_recorded_windows": 24,
        "max_consecutive_fails": 3,
        "top_configs_to_speed_test_after_refresh": 0,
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
OLD_KEYS: set = {"check_timeout_sec", "check_max_redirects"}

# keys renamed or removed since the last release, with advice for the user
OUTDATED_KEY_ADVICE: dict = {
    "n_recorded_checks": (
        "renamed to 'n_recorded_windows' (number of refresh windows)"
    ),
    "refresh_interval_sec": (
        "renamed to 'refresh_interval_min' and now counts minutes"
    ),
    "recheck_active_config_interval_sec": (
        "renamed to 'recheck_active_config_interval_min' and now counts "
        "minutes"
    ),
    "score_decay_rate": "removed (score decay no longer exists), delete it",
    "log_level": "moved to the command line, use -l/--log-level",
    "top_configs_to_speed_test": (
        "renamed to 'top_configs_to_speed_test_after_refresh'"
    ),
    "check_url": "renamed to 'check_urls' and is now a list of tables",
    "speed_test_url": (
        "renamed to 'speed_test_urls' and is now a list of tables"
    ),
}
_MISSING: object = object()


def read_value(table: dict, section: str, key: str, kind: str) -> Any:
    """read one key of a validated type; kind is str/bool/int/float/list."""
    value = table.get(key, _MISSING)
    if value is _MISSING:
        if key in OPTIONAL_KEYS.get(section, {}):
            return OPTIONAL_KEYS[section][key]
        raise ConfigError(f"[{section}] is missing '{key}'")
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
        raise ConfigError(f"[{section}] '{key}' must be of type {kind}")
    return float(value) if kind == "float" else value


def read_string_list(table: dict, key: str) -> list:
    """read a list of strings from [socks]."""
    value = read_value(table, "socks", key, "list")
    if not all(isinstance(item, str) for item in value):
        raise ConfigError(f"[socks] '{key}' must contain only strings")
    converter = convert_domain_line if "domains" in key else convert_ip_line
    for item in value:
        try:
            converter(item)
        except ValueError as error:
            raise ConfigError(f"[socks] '{key}': {error}") from error
    return list(value)


def parse_listen_addr(text: str, where: str) -> tuple:
    """split 'host:port' (ipv6 as '[::1]:port') into (host, port)."""
    host, sep, port_text = text.strip().rpartition(":")
    host = host.strip("[]")
    if not sep or not host or not port_text.isdigit():
        raise ConfigError(f"{where} must look like 'host:port'")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ConfigError(f"{where} has an invalid port")
    if host != "localhost":
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise ConfigError(f"{where} host must be an ip address") from None
    return host, port


def resolve_script_path(path: str) -> str:
    """resolve a path from config.toml; '.' is the script's directory."""
    path = os.path.expanduser(path)
    if not os.path.isabs(path):
        path = os.path.join(SCRIPT_DIR, path)
    return os.path.normpath(path)


def parse_check_url(item: dict, where: str) -> CheckUrl:
    """parse one { url, status_code?, md5? } table."""
    if not isinstance(item.get("url"), str):
        raise ConfigError(f"{where} needs a 'url' string")
    if not re.match(r"^https?://[^/\s]+", item["url"]):
        raise ConfigError(f"{where} has an invalid url")
    for field_name in item:
        if field_name not in ("url", "status_code", "md5"):
            raise ConfigError(f"{where} has unknown key '{field_name}'")
    status = item.get("status_code")
    if status is not None and (
        isinstance(status, bool) or not isinstance(status, int)
    ):
        raise ConfigError(f"{where} 'status_code' must be an integer")
    digest = item.get("md5")
    if digest is not None and not (
        isinstance(digest, str) and re.fullmatch(r"[0-9a-fA-F]{32}", digest)
    ):
        raise ConfigError(f"{where} 'md5' must be 32 hex digits")
    return CheckUrl(item["url"], status, digest.lower() if digest else None)


def parse_check_urls(configs: dict, key: str) -> list:
    """parse a non-empty list of check-url tables from [configs]."""
    value = read_value(configs, "configs", key, "list")
    if not value:
        raise ConfigError(f"[configs] '{key}' must contain at least one table")
    parsed: list = []
    for index, item in enumerate(value, 1):
        where = f"[configs] '{key}' item {index}"
        if not isinstance(item, dict):
            raise ConfigError(f"{where} must be a table")
        parsed.append(parse_check_url(item, where))
    return parsed


def validate_int_range(
    text: str, where: str, minimum: int
) -> None:
    """validate an xray integer or 'min-max' range string."""
    match = re.fullmatch(r"(\d+)(?:-(\d+))?", text)
    if match is None:
        raise ConfigError(f"{where} must be an integer or 'min-max' range")
    values = [int(value) for value in match.groups() if value is not None]
    if any(value < minimum for value in values):
        raise ConfigError(f"{where} values must be >= {minimum}")


def parse_xray_extras(data: dict) -> XrayExtras:
    """parse the optional [xray] section."""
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
        raise ConfigError(
            "[xray] 'mux_concurrency' must be between 0 and 32767"
        )
    if fragment:
        if not (
            packets.lower() == "tlshello"
            or re.fullmatch(r"[1-9]\d*(?:-[1-9]\d*)?", packets)
        ):
            raise ConfigError(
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
    """compile a user regex (python re syntax), raising re.error.

    the add filters in config.toml and the panel search both use this,
    so a pattern means the same thing in both places.
    """
    try:
        return re.compile(text)
    except (RecursionError, OverflowError) as error:
        raise re.error(str(error) or type(error).__name__) from error


def parse_add_filter(configs: dict, attribute: str) -> AddFilter:
    """parse never_add_if_X_matches and only_add_if_X_matches of [configs].

    each value is one regex string or a non-empty list of them. python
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
            raise ConfigError(
                f"[configs] '{key}' must be a string or a non-empty "
                "list of strings"
            )
        compiled: list = []
        for item in items:
            if not item:
                raise ConfigError(
                    f"[configs] '{key}' must not contain an empty pattern"
                )
            try:
                compiled.append(compile_regex(item))
            except re.error as error:
                raise ConfigError(
                    f"[configs] '{key}' has an invalid regex "
                    f"{item!r}: {error}"
                ) from error
        rules[mode] = compiled
    if len(rules) == 2:
        raise ConfigError(
            f"[configs] 'never_add_if_{attribute}_matches' and "
            f"'only_add_if_{attribute}_matches' cannot be used together"
        )
    return AddFilter(**rules)


def parse_settings_text(text: str) -> Settings:
    """parse and validate config.toml text, raising ConfigError."""
    try:
        data = toml_loads(text)
    except ValueError as error:
        raise ConfigError(f"badly formatted toml: {error}") from error

    # sections and unknown keys
    for section, keys in KNOWN_KEYS.items():
        section_data = data.get(section)
        if section_data is None and section == "xray":
            continue
        if not isinstance(section_data, dict):
            raise ConfigError(f"missing section [{section}]")
        for key in section_data:
            if key in OUTDATED_KEY_ADVICE:
                raise ConfigError(
                    f"[{section}] '{key}' is outdated: "
                    + OUTDATED_KEY_ADVICE[key]
                )
            if key in OLD_KEYS:
                raise ConfigError(
                    f"[{section}] '{key}' is from an older version, see the "
                    "new default config (delete config.toml to regenerate)"
                )
            if key not in keys:
                raise ConfigError(f"[{section}] has unknown key '{key}'")
    for section in data:
        if section not in KNOWN_KEYS:
            raise ConfigError(f"unknown section [{section}]")
    general, panel = data["general"], data["control_panel"]
    socks, configs = data["socks"], data["configs"]

    # general
    user_agent = read_value(
        general, "general", "user_agent", "str"
    )
    verify_tls = read_value(general, "general", "verify_tls", "bool")
    timeout = read_value(general, "general", "timeout_sec", "float")
    source_timeout = read_value(
        general, "general", "source_timeout_sec", "float"
    )
    redirects = read_value(general, "general", "max_redirects", "int")
    if timeout <= 0:
        raise ConfigError("[general] 'timeout_sec' must be positive")
    if source_timeout <= 0:
        raise ConfigError(
            "[general] 'source_timeout_sec' must be positive"
        )
    if redirects < 0:
        raise ConfigError("[general] 'max_redirects' must be >= 0")

    # control panel and socks proxy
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
    blocked_domains = read_string_list(socks, "blocked_domains")
    blocked_ips = read_string_list(socks, "blocked_ips")
    if bool(username) != bool(password):
        raise ConfigError(
            "[socks] 'username' and 'password' must both be set or empty"
        )

    # numeric settings of [configs]
    interval = read_value(configs, "configs", "refresh_interval_min", "float")
    recorded_windows = read_value(
        configs, "configs", "n_recorded_windows", "int"
    )
    max_consecutive_fails = read_value(
        configs, "configs", "max_consecutive_fails", "int"
    )
    workers = read_value(configs, "configs", "max_concurrent_checks", "int")
    top_n = read_value(
        configs,
        "configs",
        "top_configs_to_speed_test_after_refresh",
        "int",
    )
    recheck = read_value(
        configs, "configs", "recheck_active_config_interval_min", "float"
    )
    max_checks = read_value(
        configs, "configs", "max_checks_per_refresh", "int"
    )
    if recheck <= 0:
        raise ConfigError(
            "[configs] 'recheck_active_config_interval_min' must be positive"
        )
    if max_checks < 0:
        raise ConfigError(
            "[configs] 'max_checks_per_refresh' must be >= 0 (0 = no limit)"
        )
    if interval <= 0:
        raise ConfigError("[configs] 'refresh_interval_min' must be positive")
    if recorded_windows < 0:
        raise ConfigError(
            "[configs] 'n_recorded_windows' must be >= 0"
        )
    if max_consecutive_fails < 0:
        raise ConfigError(
            "[configs] 'max_consecutive_fails' must be >= 0"
        )
    if max_consecutive_fails > recorded_windows:
        raise ConfigError(
            "[configs] 'max_consecutive_fails' must be <= "
            "'n_recorded_windows'"
        )
    if workers < 1:
        raise ConfigError("[configs] 'max_concurrent_checks' must be >= 1")
    if top_n < 0:
        raise ConfigError(
            "[configs] 'top_configs_to_speed_test_after_refresh' must be >= 0"
        )

    # each check/speed-test list uses the same table format
    check_urls = parse_check_urls(configs, "check_urls")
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
            raise ConfigError(f"{where} must be a table")
        kind = item.get("type")
        if kind == "file" and isinstance(item.get("path"), str):
            sources.append(Source("file", resolve_script_path(item["path"])))
        elif kind == "url" and isinstance(item.get("url"), str):
            if not re.match(r"^https?://[^/\s]+", item["url"]):
                raise ConfigError(f"{where} has an invalid url")
            sources.append(Source("url", item["url"]))
        else:
            raise ConfigError(
                f"{where} needs type = \"file\" with 'path' "
                "or type = \"url\" with 'url'"
            )

    return Settings(
        user_agent=user_agent,
        verify_tls=verify_tls,
        timeout_sec=timeout,
        source_timeout_sec=source_timeout,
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
        blocked_domains=blocked_domains,
        blocked_ips=blocked_ips,
        refresh_interval_min=interval,
        recheck_active_config_interval_min=recheck,
        max_checks_per_refresh=max_checks,
        n_recorded_windows=recorded_windows,
        max_consecutive_fails=max_consecutive_fails,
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

    the file is private (0600) from the first byte, because config.toml,
    state.toml and local-configs.txt hold passwords and share links.
    """
    temp_path = path + ".part"
    with FILE_WRITE_LOCK:  # writers must not share the temp file
        fd = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.chmod(temp_path, 0o600)  # also fixes a stale temp file
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)


def load_settings_file() -> Settings:
    """read config.toml (creating the default on first run) or exit."""
    if not os.path.exists(CONFIG_PATH):
        write_text_atomic(CONFIG_PATH, DEFAULT_CONFIG_TEXT)
        print(f"{APP_NAME}: created default {CONFIG_PATH}")
    try:
        with open(CONFIG_PATH, encoding="utf-8") as handle:
            return parse_settings_text(handle.read())
    except (ConfigError, OSError, UnicodeDecodeError) as error:
        print(f"{APP_NAME}: invalid {CONFIG_PATH}: {error}")
        sys.exit(1)


# config model and global state (step 6)

@dataclass(eq=False)
class Config:
    name: str
    share_link: str
    # completed refresh windows, oldest first, newest last. true means the
    # window had no failed checks (including windows with no checks at all).
    recent_checks: list = field(default_factory=list)
    # stable-clock start of the currently open refresh window
    window_started_at: float = field(
        default_factory=lambda: stable_clock_s()
    )
    window_failed: bool = False
    check_time: float = 999.0
    speed: float = 0.0  # bytes per second
    speed_test_passed: bool = False
    speed_test_attempted: bool = False
    checked: bool = False  # true once a check has finished on this item
    pinned: bool = False
    key: str = ""  # identity used for deduplication
    protocol: str = ""
    address: str = ""  # server as host:port, ipv6 as [host]:port

    def score(self) -> float:
        """the score used for display, sorting and picking the best."""
        cfg = settings
        check_score = 0.0
        if self.checked and self.check_time < 999.0:
            check_score = 1.0 / (self.check_time + 1.0)

        speed_score = 0.0
        if self.speed_test_passed:
            speed_mib = self.speed / 1048576.0
            speed_score = speed_mib / (speed_mib + 2.0)

        bonus = 0.0
        count = cfg.n_recorded_windows
        if count > 0:
            passed = sum(self.recent_checks[-count:])
            bonus = passed / count

        return check_score + speed_score + bonus


@dataclass
class BlockedConfig:
    name: str
    share_link: str
    key: str


# all mutable state below is guarded by STATE_LOCK
STATE_LOCK: threading.RLock = threading.RLock()
configs: list = []  # list[Config], the global config list
blocked_configs: list = []  # list[BlockedConfig]
auto_select: bool = True
active_key: str | None = None
active_name: str = ""
state_rev: int = 0
state_dirty: bool = False
settings: Settings = None  # type: ignore[assignment]
alerts: list = []  # recent (id, kind, text) shown as toasts
alert_counter: int = 0
network_outage_reported: bool = False
active_link: str = ""

# changes on every program start; the control panel uses it to notice a
# restart, because the alert ids above start over from 1
BOOT_ID: str = secrets.token_hex(4)


def bump_rev() -> None:
    """mark the shared state as changed (also schedules a save)."""
    global state_rev, state_dirty
    with STATE_LOCK:
        state_rev += 1
        state_dirty = True


def push_alert(kind: str, text: str) -> None:
    """queue a toast for the control panel."""
    global alert_counter
    with STATE_LOCK:
        alert_counter += 1
        alerts.append({"id": alert_counter, "kind": kind, "text": text})
        del alerts[:-20]


def find_config(key: str | None) -> Config | None:
    """look up a config by its dedup key (caller holds STATE_LOCK)."""
    for config in configs:
        if config.key == key:
            return config
    return None


# share link parsing

class ShareLinkError(ValueError):
    """raised when a share link is not a usable v2ray link."""


@dataclass
class ParsedLink:
    protocol: str
    name: str
    key: str
    outbound: dict
    address: str = ""  # server as host:port, ipv6 as [host]:port


LINK_PATTERN: re.Pattern = re.compile(
    r"(?:vless|vmess|trojan|ss)://[^\s\"'<>`\\]+", re.IGNORECASE
)
NETWORKS: dict = {
    "tcp": "tcp",
    "raw": "tcp",
    "ws": "ws",
    "websocket": "ws",
    "grpc": "grpc",
    "gun": "grpc",
    "kcp": "kcp",
    "mkcp": "kcp",
    "httpupgrade": "httpupgrade",
    "xhttp": "xhttp",
    "splithttp": "xhttp",
}
SS_METHODS: set = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "xchacha20-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
}
VMESS_SECURITIES: set = {
    "auto",
    "aes-128-gcm",
    "chacha20-poly1305",
    "none",
    "zero",
}


def b64_decode_text(data: str) -> str:
    """decode standard or url-safe base64 (padding optional) to text."""
    cleaned = re.sub(r"\s+", "", data).replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    raw = base64.b64decode(cleaned, validate=True)
    return raw.decode("utf-8", errors="replace")


def split_host_port(text: str) -> tuple:
    """split 'host:port' where host may be a bracketed ipv6 address."""
    text = text.strip().rstrip("/")
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port_text = rest.lstrip(":")
    else:
        host, _, port_text = text.rpartition(":")
    host = host.strip().lower()
    if not host or not port_text.isdigit():
        raise ShareLinkError("bad server address")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ShareLinkError("bad server port")
    return host, port


def split_url_link(link: str) -> tuple:
    """split a vless/trojan style link into its parts."""
    try:
        parts = urllib.parse.urlsplit(link)
    except ValueError as error:
        raise ShareLinkError(str(error)) from error
    userinfo, at, hostport = parts.netloc.rpartition("@")
    if not at or not userinfo:
        raise ShareLinkError("missing credentials")
    host, port = split_host_port(hostport)
    params = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    return (
        urllib.parse.unquote(userinfo),
        host,
        port,
        params,
        urllib.parse.unquote(parts.fragment).strip(),
    )


def build_stream_settings(params: dict, default_security: str) -> dict:
    """translate share link parameters into xray streamSettings."""
    network_name = (params.get("type") or "tcp").lower()
    network = NETWORKS.get(network_name)
    if network is None:
        raise ShareLinkError(f"unsupported transport '{network_name}'")
    security = (params.get("security") or default_security).lower()
    if security == "xtls":
        security = "tls"
    if security not in ("none", "tls", "reality"):
        raise ShareLinkError(f"unsupported security '{security}'")

    host = params.get("host", "")
    path = params.get("path", "")
    header_type = params.get("headerType") or "none"
    stream: dict = {
        "network": "raw" if network == "tcp" else network,
        "security": security,
    }

    # transport specific settings
    if network == "tcp" and header_type == "http":
        request: dict = {
            "path": [item for item in (path or "/").split(",") if item]
        }
        hosts = [item.strip() for item in host.split(",") if item.strip()]
        if hosts:
            request["headers"] = {"Host": hosts}
        stream["rawSettings"] = {
            "header": {"type": "http", "request": request}
        }
    elif network == "ws":
        ws: dict = {"path": path or "/"}
        if host:
            ws["host"] = host
        stream["wsSettings"] = ws
    elif network == "grpc":
        grpc: dict = {
            "serviceName": params.get("serviceName") or path,
            "multiMode": params.get("mode", "") == "multi",
        }
        if params.get("authority"):
            grpc["authority"] = params["authority"]
        stream["grpcSettings"] = grpc
    elif network == "kcp":
        kcp: dict = {"header": {"type": header_type}}
        if params.get("seed"):
            kcp["seed"] = params["seed"]
        stream["kcpSettings"] = kcp
    elif network == "httpupgrade":
        upgrade: dict = {"path": path or "/"}
        if host:
            upgrade["host"] = host
        stream["httpupgradeSettings"] = upgrade
    elif network == "xhttp":
        xhttp: dict = {
            "path": path or "/",
            "mode": params.get("mode") or "auto",
        }
        if host:
            xhttp["host"] = host
        if params.get("extra"):
            try:
                xhttp["extra"] = json.loads(params["extra"])
            except ValueError:
                raise ShareLinkError("bad xhttp 'extra' json") from None
        stream["xhttpSettings"] = xhttp

    # security settings (allowInsecure was removed from xray)
    sni = params.get("sni") or params.get("peer") or ""
    if security == "tls":
        if not sni and network != "tcp":
            sni = host.split(",")[0].strip()
        tls: dict = {}
        if sni:
            tls["serverName"] = sni
        alpn = [item for item in params.get("alpn", "").split(",") if item]
        if alpn:
            tls["alpn"] = alpn
        if params.get("fp"):
            tls["fingerprint"] = params["fp"]
        stream["tlsSettings"] = tls
    elif security == "reality":
        if not params.get("pbk"):
            raise ShareLinkError("reality link without public key")
        stream["realitySettings"] = {
            "serverName": sni,
            "fingerprint": params.get("fp") or "chrome",
            "publicKey": params["pbk"],
            "shortId": params.get("sid", ""),
            "spiderX": params.get("spx", ""),
        }
    return stream


def make_parsed(
    protocol: str, name: str, host: str, port: int, outbound: dict
) -> ParsedLink:
    """build a ParsedLink; the key ignores the name (for dedup)."""
    canonical = json.dumps(outbound, sort_keys=True, separators=(",", ":"))
    key = hashlib.sha1(canonical.encode("utf-8")).hexdigest()[:16]
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return ParsedLink(
        protocol, name.strip() or f"{host}:{port}", key, outbound, address
    )


def parse_vless(link: str) -> ParsedLink:
    user, host, port, params, name = split_url_link(link)
    settings_part: dict = {
        "address": host,
        "port": port,
        "id": user,
        "encryption": params.get("encryption") or "none",
    }
    if params.get("flow"):
        settings_part["flow"] = params["flow"]
    outbound = {
        "protocol": "vless",
        "settings": settings_part,
        "streamSettings": build_stream_settings(params, "none"),
    }
    return make_parsed("vless", name, host, port, outbound)


def parse_trojan(link: str) -> ParsedLink:
    password, host, port, params, name = split_url_link(link)
    outbound = {
        "protocol": "trojan",
        "settings": {"address": host, "port": port, "password": password},
        "streamSettings": build_stream_settings(params, "tls"),
    }
    return make_parsed("trojan", name, host, port, outbound)


def parse_vmess(rest: str) -> ParsedLink:
    try:
        data = json.loads(b64_decode_text(rest.split("#")[0]))
    except ValueError as error:
        raise ShareLinkError(f"bad vmess payload: {error}") from error
    if not isinstance(data, dict):
        raise ShareLinkError("bad vmess payload")
    host, port = split_host_port(
        "%s:%s" % (str(data.get("add", "")).strip(), data.get("port", ""))
    )
    uuid = str(data.get("id", "")).strip()
    if not uuid:
        raise ShareLinkError("vmess link without id")

    # map the vmess json fields onto the common parameter names
    network = str(data.get("net") or "tcp").lower()
    tls_value = str(data.get("tls") or "").lower()
    params: dict = {
        "type": network,
        "security": tls_value if tls_value in ("tls", "reality") else "none",
        "host": str(data.get("host") or ""),
        "path": str(data.get("path") or ""),
        "sni": str(data.get("sni") or ""),
        "alpn": str(data.get("alpn") or ""),
        "fp": str(data.get("fp") or ""),
        "headerType": str(data.get("type") or "none"),
    }
    if network in ("grpc", "gun"):
        params["serviceName"] = params["path"]
        params["mode"] = "multi" if params["headerType"] == "multi" else ""
    if network in ("kcp", "mkcp"):
        params["seed"] = params["path"]
    security = str(data.get("scy") or "auto").lower()
    if security not in VMESS_SECURITIES:
        security = "auto"
    outbound = {
        "protocol": "vmess",
        "settings": {
            "address": host,
            "port": port,
            "id": uuid,
            "security": security,
        },
        "streamSettings": build_stream_settings(params, "none"),
    }
    return make_parsed("vmess", str(data.get("ps") or ""), host, port, outbound)


def parse_shadowsocks(rest: str) -> ParsedLink:
    main, _, fragment = rest.partition("#")
    main, _, query = main.partition("?")
    main = main.rstrip("/")
    params = dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
    if params.get("plugin"):
        raise ShareLinkError("shadowsocks plugins are not supported")
    try:
        if "@" in main:
            userinfo, _, hostport = main.rpartition("@")
            userinfo = urllib.parse.unquote(userinfo)
            if ":" not in userinfo:
                userinfo = b64_decode_text(userinfo)
        else:
            userinfo, _, hostport = b64_decode_text(main).rpartition("@")
    except ValueError:
        raise ShareLinkError("bad shadowsocks payload") from None
    method, sep, password = userinfo.partition(":")
    method = method.strip().lower()
    if not sep or method not in SS_METHODS:
        raise ShareLinkError(f"unsupported shadowsocks method '{method}'")
    host, port = split_host_port(hostport)
    outbound: dict = {
        "protocol": "shadowsocks",
        "settings": {
            "address": host,
            "port": port,
            "method": method,
            "password": password,
        },
    }
    if params.get("type") or params.get("security"):
        outbound["streamSettings"] = build_stream_settings(params, "none")
    return make_parsed(
        "ss", urllib.parse.unquote(fragment), host, port, outbound
    )


def parse_share_link(link: str) -> ParsedLink:
    """parse a share link into an xray outbound or raise ShareLinkError."""
    link = link.strip()
    scheme, sep, rest = link.partition("://")
    scheme = scheme.lower()
    if not sep or not rest:
        raise ShareLinkError("not a share link")
    try:
        if scheme == "vless":
            return parse_vless(link)
        if scheme == "trojan":
            return parse_trojan(link)
        if scheme == "vmess":
            return parse_vmess(rest)
        if scheme == "ss":
            return parse_shadowsocks(rest)
    except ShareLinkError:
        raise
    except (
        KeyError, TypeError, ValueError, IndexError, AttributeError,
        binascii.Error,
    ) as error:
        raise ShareLinkError(f"malformed link: {error}") from error
    raise ShareLinkError(f"unsupported scheme '{scheme}'")


def extract_share_links(text: str) -> list:
    """find valid share links in text (plain or a base64 subscription)."""
    found = LINK_PATTERN.findall(text)
    if not found:
        try:
            found = LINK_PATTERN.findall(b64_decode_text(text))
        except ValueError:
            found = []
    links: list = []
    seen: set = set()
    for link in found:
        if link in seen:
            continue
        seen.add(link)
        try:
            parse_share_link(link)
        except ShareLinkError:
            continue
        links.append(link)
    return links


def make_config(link: str) -> Config | None:
    """create a Config from a share link, or None if it is not valid."""
    try:
        parsed = parse_share_link(link)
    except ShareLinkError:
        return None
    return Config(
        name=parsed.name,
        share_link=link.strip(),
        key=parsed.key,
        protocol=parsed.protocol,
        address=parsed.address,
    )


# xray configuration

NEEDS_BUILTIN_DNS: bool = not os.path.exists("/etc/resolv.conf")
BUILTIN_DNS_SERVERS: list = ["1.1.1.1", "8.8.8.8"]
DOMAIN_PREFIXES: tuple = (
    "domain:",
    "full:",
    "keyword:",
    "regexp:",
    "geosite:",
    "ext:",
    "dotless:",
)


def convert_domain_line(line: str) -> str | None:
    """convert a user domain line into an xray domain matcher."""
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
    """convert a user ip/cidr line into an xray ip matcher."""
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


def convert_lines(lines: list, converter: Callable) -> list:
    """convert user lines, skipping invalid ones and duplicates."""
    result: list = []
    for line in lines:
        try:
            value = converter(line)
        except ValueError as error:
            LOG.warning("ignoring list entry (%s)", error)
            continue
        if value is not None:
            result.append(value)
    return list(dict.fromkeys(result))


def guess_lan_ip() -> str:
    """best effort local address, used for socks udp replies."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def connect_host(listen_host: str) -> str:
    """address to dial when probing a listening socket."""
    if listen_host in ("0.0.0.0", ""):
        return "127.0.0.1"
    if listen_host == "::":
        return "::1"
    return listen_host


def dns_parts() -> tuple:
    """return (dns block, routing rules, outbounds) for hosts without dns."""
    if not NEEDS_BUILTIN_DNS:
        return None, [], []
    dns = {"servers": list(BUILTIN_DNS_SERVERS), "queryStrategy": "UseIP"}
    rules = [
        {
            "type": "field",
            "ip": list(BUILTIN_DNS_SERVERS),
            "port": "53",
            "outboundTag": "direct",
        }
    ]
    return dns, rules, [direct_outbound()]


def direct_outbound() -> dict:
    """outbound that connects directly, resolving names with xray's dns."""
    return {
        "tag": "direct",
        "protocol": "freedom",
        "settings": {},
        "streamSettings": {"sockopt": {"domainStrategy": "UseIP"}},
    }


def xray_log_level(level_name: str) -> str:
    """map our log level onto xray's (xray 'info' logs every request)."""
    return {"info": "warning"}.get(level_name, level_name)


def apply_xray_extras(outbound: dict, cfg: Settings) -> dict:
    """return a copy of an outbound with optional [xray] tweaks applied."""
    result = copy.deepcopy(outbound)
    extras = cfg.xray

    if extras.mux_concurrency and result.get("protocol") in (
        "vless", "vmess"
    ):
        settings_part = result.setdefault("settings", {})
        settings_part["multiplex"] = {
            "concurrency": extras.mux_concurrency,
        }

    stream = result.get("streamSettings")
    if extras.fragment or extras.tcp_fast_open:
        stream = result.setdefault("streamSettings", {})
    if extras.tcp_fast_open:
        sockopt = stream.setdefault("sockopt", {})
        sockopt["tcpFastOpen"] = True
    if extras.fragment:
        finalmask = stream.setdefault("finalmask", {})
        tcp_masks = finalmask.setdefault("tcp", [])
        tcp_masks.append({
            "type": "fragment",
            "settings": {
                "packets": extras.fragment_packets,
                "length": extras.fragment_length,
                "delay": extras.fragment_interval,
            },
        })
    return result


def outbound_from_link(link: str, cfg: Settings) -> dict:
    """parse a share link and apply the optional client-side xray extras."""
    return apply_xray_extras(parse_share_link(link).outbound, cfg)


def build_main_config(
    outbound: dict, cfg: Settings, lists: dict
) -> dict:
    """xray config for the long running process serving the socks port."""
    dns, dns_rules, _unused = dns_parts()
    inbound_settings: dict = {"udp": True}
    if cfg.socks_username:
        inbound_settings["auth"] = "password"
        inbound_settings["accounts"] = [
            {"user": cfg.socks_username, "pass": cfg.socks_password}
        ]
    else:
        inbound_settings["auth"] = "noauth"
    if cfg.socks_host in ("0.0.0.0", "::", ""):
        inbound_settings["ip"] = guess_lan_ip()
    else:
        inbound_settings["ip"] = cfg.socks_host

    # routing: blocked first, then direct, everything else uses the proxy
    rules = list(dns_rules)
    for tag, domain_key, ip_key in (
        ("block", "blocked_domains", "blocked_ips"),
        ("direct", "direct_domains", "direct_ips"),
    ):
        domains = convert_lines(lists[domain_key], convert_domain_line)
        ips = convert_lines(lists[ip_key], convert_ip_line)
        if domains:
            rules.append(
                {"type": "field", "domain": domains, "outboundTag": tag}
            )
        if ips:
            rules.append({"type": "field", "ip": ips, "outboundTag": tag})

    outbounds = [dict(outbound, tag="proxy")]
    outbounds.append(direct_outbound())
    outbounds.append({"tag": "block", "protocol": "blackhole", "settings": {}})
    config: dict = {
        "log": {"loglevel": xray_log_level(LOG_LEVEL)},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": cfg.socks_host,
                "port": cfg.socks_port,
                "protocol": "socks",
                "settings": inbound_settings,
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls"],
                    "routeOnly": True,
                },
            }
        ],
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
    if dns:
        config["dns"] = dns
    return config


def build_test_config(outbound: dict, port: int) -> dict:
    """xray config for a temporary process that only uses one config."""
    dns, dns_rules, extra_outbounds = dns_parts()
    config: dict = {
        "log": {"loglevel": "error"},
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls"],
                    "routeOnly": True,
                },
            }
        ],
        "outbounds": [dict(outbound, tag="proxy")] + extra_outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": dns_rules},
    }
    if dns:
        config["dns"] = dns
    return config


# xray processes

LIVE_PROCESSES: set = set()
LIVE_LOCK: threading.RLock = threading.RLock()


def xray_env() -> dict:
    """environment for xray: asset dir, plus a cert bundle on termux."""
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = XRAY_DIR
    if "SSL_CERT_FILE" not in env:
        for candidate in (
            os.path.join(os.environ.get("PREFIX", ""), "etc/tls/cert.pem"),
            "/etc/ssl/certs/ca-certificates.crt",
        ):
            if os.path.isfile(candidate):
                env["SSL_CERT_FILE"] = candidate
                break
    return env


class XrayProcess:
    """one xray child process, fed its config through stdin."""

    def __init__(self, config: dict, label: str, quiet: bool) -> None:
        self.config: dict = config
        self.label: str = label
        self.quiet: bool = quiet
        self.process: subprocess.Popen | None = None
        self.stopping: bool = False
        self.output: collections.deque = collections.deque(maxlen=30)

    def read_output(self) -> None:
        """forward xray output to the log until the process ends."""
        stream = self.process.stdout if self.process else None
        if stream is None:
            return
        for raw in iter(stream.readline, b""):
            line = strip_xray_timestamp(
                raw.decode("utf-8", "replace").rstrip()
            )
            self.output.append(line)
            level, message = parse_xray_log_line(line)

            # ignore annoying xray messages that are not useful to the user
            if (
                "infra/conf/serial: Reading config:" in message
                or "common/errors: The feature" in message
            ):
                continue

            if not self.quiet:
                XRAY_LOG.log(level, "[xray] %s", message)
            else:
                LOG.log(logging.DEBUG, "[xray (%s)] %s", self.label, message)

    def start(
        self, host: str, port: int, timeout_s: float, settle_s: float = 0.0
    ) -> str | None:
        """spawn xray; return None when listening, else an error text."""
        try:
            self.process = subprocess.Popen(
                [XRAY_PATH, "run", "-config", "stdin:"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=xray_env(),
                start_new_session=True,
            )
        except OSError as error:
            return f"cannot execute xray: {error}"
        with LIVE_LOCK:
            LIVE_PROCESSES.add(self)
        try:
            stdin = self.process.stdin
            if stdin is None:
                raise OSError("xray has no stdin")
            stdin.write(json.dumps(self.config).encode("utf-8"))
            stdin.close()
        except OSError:
            pass  # xray exits without a config, start() reports that
        threading.Thread(target=self.read_output, daemon=True).start()

        # wait until the socks port accepts connections or xray dies
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            code = self.process.poll()
            if code is not None:
                time.sleep(0.1)
                return f"xray exited with code {code}: {self.failure_tail()}"
            try:
                socket.create_connection((host, port), timeout=0.3).close()
            except OSError:
                time.sleep(0.05)
                continue

            # the port may belong to someone else: make sure xray survives
            settle_end = time.monotonic() + settle_s
            while time.monotonic() < settle_end:
                code = self.process.poll()
                if code is not None:
                    tail = self.failure_tail()
                    return f"xray exited with code {code}: {tail}"
                time.sleep(0.05)
            return None
        return "timed out waiting for xray to start listening"

    def failure_tail(self) -> str:
        """the most telling last output lines of a dead process."""
        lines = list(self.output)
        telling = [line for line in lines if "ailed" in line]
        return " | ".join((telling or lines)[-2:])

    def is_running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def stop(self) -> None:
        """terminate the process (kill if it ignores the request)."""
        self.stopping = True
        process = self.process
        if process is None:
            return
        if process.poll() is None:
            try:
                process.terminate()
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
            except OSError:
                pass
        for stream in (process.stdin, process.stdout):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass
        with LIVE_LOCK:
            LIVE_PROCESSES.discard(self)


def kill_temporary_processes() -> None:
    """stop every xray child except the main one (used on shutdown)."""
    with LIVE_LOCK:
        victims = [p for p in LIVE_PROCESSES if p.label != "main"]
    for victim in victims:
        victim.stop()


def kill_all_processes() -> None:
    with LIVE_LOCK:
        victims = list(LIVE_PROCESSES)
    for victim in victims:
        victim.stop()


atexit.register(kill_all_processes)


def pick_free_port() -> int:
    """ask the os for a free local tcp port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# http fetching, directly or through a socks5 proxy (remote dns)

TLS_CONTEXTS: dict = {}
TLS_LOCK: threading.Lock = threading.Lock()


class FetchError(Exception):
    """raised when a download fails for any reason."""


@dataclass
class FetchResult:
    status: int
    body: bytes
    elapsed_s: float


def get_tls_context(verify: bool) -> Any:
    """cached client tls context, with or without certificate checks."""
    with TLS_LOCK:
        if verify not in TLS_CONTEXTS:
            context = ssl.create_default_context()
            if not verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            TLS_CONTEXTS[verify] = context
        return TLS_CONTEXTS[verify]


def recv_exact(sock: socket.socket, count: int, deadline: float) -> bytes:
    """read exactly 'count' bytes before the deadline."""
    data = b""
    while len(data) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise FetchError("timed out")
        sock.settimeout(remaining)
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise FetchError("connection closed by proxy")
        data += chunk
    return data


def socks5_connect(
    proxy: tuple,
    host: str,
    port: int,
    deadline: float,
    auth: tuple | None,
) -> socket.socket:
    """open a tunnel through a socks5 proxy; the proxy resolves 'host'."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise FetchError("timed out")
    sock = socket.create_connection(proxy, timeout=remaining)
    try:
        # method negotiation, with optional username/password
        if auth:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")
        version, method = recv_exact(sock, 2, deadline)
        if version != 5 or method == 0xFF:
            raise FetchError("socks5 negotiation rejected")
        if method == 2:
            if not auth:
                raise FetchError("socks5 proxy wants a password")
            user, secret = auth[0].encode(), auth[1].encode()
            sock.sendall(
                b"\x01" + bytes([len(user)]) + user
                + bytes([len(secret)]) + secret
            )
            if recv_exact(sock, 2, deadline)[1] != 0:
                raise FetchError("socks5 authentication failed")

        # connect request: ip literals as such, names stay names
        try:
            address = b"\x01" + socket.inet_pton(socket.AF_INET, host)
        except OSError:
            try:
                address = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
            except OSError:
                name = host.encode("idna")
                if len(name) > 255:
                    raise FetchError("host name too long") from None
                address = b"\x03" + bytes([len(name)]) + name
        sock.sendall(b"\x05\x01\x00" + address + struct.pack("!H", port))

        # reply: version, status, reserved, address type, address, port
        _, status, _, atype = recv_exact(sock, 4, deadline)
        if status != 0:
            raise FetchError(f"proxy refused the connection ({status})")
        if atype == 1:
            recv_exact(sock, 6, deadline)
        elif atype == 4:
            recv_exact(sock, 18, deadline)
        else:
            length = recv_exact(sock, 1, deadline)[0]
            recv_exact(sock, length + 2, deadline)
        return sock
    except BaseException:
        sock.close()
        raise


class ProxyConnection(http.client.HTTPConnection):
    """http(s) connection that may tunnel through a socks5 proxy."""

    def __init__(
        self,
        host: str,
        port: int,
        use_tls: bool,
        proxy: tuple | None,
        auth: tuple | None,
        verify: bool,
        deadline: float,
    ) -> None:
        super().__init__(host, port)
        self.use_tls: bool = use_tls
        self.proxy: tuple | None = proxy
        self.auth: tuple | None = auth
        self.verify: bool = verify
        self.deadline: float = deadline
        if use_tls:
            self.default_port = 443  # keeps ':443' out of the host header

    def connect(self) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise FetchError("timed out")
        if self.proxy:
            sock = socks5_connect(
                self.proxy, self.host, self.port, self.deadline, self.auth
            )
        else:
            sock = socket.create_connection(
                (self.host, self.port), timeout=remaining
            )
        if self.use_tls:
            try:
                sock.settimeout(max(0.05, self.deadline - time.monotonic()))
                sock = get_tls_context(self.verify).wrap_socket(
                    sock, server_hostname=self.host
                )
            except BaseException:
                sock.close()
                raise
        self.sock = sock


def fetch(
    url: str,
    proxy: tuple | None,
    auth: tuple | None,
    timeout_s: float,
    max_redirects: int,
    verify_tls: bool,
    max_bytes: int,
    user_agent: str,
) -> FetchResult:
    """download a url (following redirects) within an overall timeout."""
    started = time.monotonic()
    deadline = started + timeout_s
    current = url
    for _hop in range(max_redirects + 1):
        parts = urllib.parse.urlsplit(current)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https") or not parts.hostname:
            raise FetchError(f"unsupported url: {current}")
        use_tls = scheme == "https"
        try:
            port = parts.port or (443 if use_tls else 80)
        except ValueError:
            raise FetchError("bad port in url") from None
        target = (parts.path or "/") + (
            "?" + parts.query if parts.query else ""
        )
        connection = ProxyConnection(
            parts.hostname, port, use_tls, proxy, auth, verify_tls, deadline
        )
        try:
            connection.request(
                "GET",
                target,
                headers={
                    "User-Agent": user_agent,
                    "Accept": "*/*",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            # keep our own handle: http.client drops conn.sock on close
            sock = connection.sock
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            response = connection.getresponse()

            # follow redirects ourselves so they can be counted
            location = response.getheader("Location")
            if response.status in (301, 302, 303, 307, 308) and location:
                current = urllib.parse.urljoin(current, location)
                continue

            # read the body in chunks, honoring the overall deadline
            chunks: list = []
            total = 0
            while not response.isclosed():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise FetchError("timed out")
                try:
                    sock.settimeout(remaining)
                except OSError:
                    pass  # http.client already closed it after the body
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise FetchError("response too large")
                chunks.append(chunk)
            return FetchResult(
                response.status,
                b"".join(chunks),
                time.monotonic() - started,
            )
        except FetchError:
            raise
        except (OSError, http.client.HTTPException, ValueError) as error:
            raise FetchError(f"{type(error).__name__}: {error}") from error
        finally:
            connection.close()
    raise FetchError("too many redirects")


def verify_response(item: CheckUrl, result: FetchResult) -> bool:
    """apply the status_code / md5 rules of one check url."""
    if item.status_code is None and item.md5 is None:
        return 200 <= result.status <= 399
    if item.status_code is not None and result.status != item.status_code:
        return False
    if item.md5 is not None:
        if hashlib.md5(result.body).hexdigest() != item.md5:
            return False
    return True


# temporary xray processes and config checks

STOP: threading.Event = threading.Event()
CANCEL_REFRESH: threading.Event = threading.Event()
WAKE: threading.Event = threading.Event()


def aborted() -> bool:
    """true when the program is stopping or a refresh was cancelled."""
    return STOP.is_set() or CANCEL_REFRESH.is_set()


@contextlib.contextmanager
def temporary_proxy(outbound: dict):
    """run a throwaway xray for one outbound; yields its socks port."""
    process: XrayProcess | None = None
    error: str | None = "not started"
    for _attempt in range(2):
        port = pick_free_port()
        process = XrayProcess(build_test_config(outbound, port), "temp", True)
        error = process.start("127.0.0.1", port, 8.0)
        if error is None:
            break
        process.stop()
        process = None
        if "in use" not in error.lower() and "bind" not in error.lower():
            break
    if process is None:
        raise FetchError(f"temporary xray failed: {error}")
    try:
        yield port
    finally:
        process.stop()


def check_config_link(share_link: str, cfg: Settings) -> tuple | None:
    """check one config; returns (ok, average seconds), or None."""
    try:
        outbound = outbound_from_link(share_link, cfg)
        elapsed: list = []
        with temporary_proxy(outbound) as port:
            for item in cfg.check_urls:
                result = fetch(
                    item.url,
                    ("127.0.0.1", port),
                    None,
                    cfg.timeout_sec,
                    cfg.max_redirects,
                    cfg.verify_tls,
                    CHECK_MAX_BYTES,
                    cfg.user_agent,
                )
                if not verify_response(item, result):
                    LOG.debug("check failed (verification): %s", item.url)
                    return False, 999.0
                elapsed.append(result.elapsed_s)
        return True, sum(elapsed) / len(elapsed)
    except (FetchError, ShareLinkError) as error:
        if aborted():
            return None
        LOG.debug("check failed: %s", error)
        return False, 999.0


def format_speed(speed: float) -> str:
    """human readable speed in B/s, KiB/s, MiB/s, GiB/s or TiB/s."""
    units = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"]
    index = 0
    while speed >= 1024 and index < len(units) - 1:
        speed /= 1024
        index += 1
    return "%.2f %s" % (speed, units[index])


def speed_test_config(config: Config, cfg: Settings) -> bool:
    """download every speed test url; return true when all succeed."""
    try:
        outbound = outbound_from_link(config.share_link, cfg)
        speeds: list = []
        with temporary_proxy(outbound) as port:
            for item in cfg.speed_test_urls:
                result = fetch(
                    item.url,
                    ("127.0.0.1", port),
                    None,
                    cfg.timeout_sec,
                    cfg.max_redirects,
                    cfg.verify_tls,
                    1024**4,
                    cfg.user_agent,
                )
                if not verify_response(item, result):
                    raise FetchError(
                        f"speed test response did not match: {item.url}"
                    )
                if result.elapsed_s <= 0:
                    raise FetchError(
                        "speed test returned an invalid duration"
                    )
                speeds.append(len(result.body) / result.elapsed_s)
        speed = sum(speeds) / len(speeds)
    except Exception as error:
        LOG.debug("speed test failed: %s", error)
        with STATE_LOCK:
            update_config_score(
                config, cfg, speed_test_passed=False
            )
            bump_rev()
        return False

    with STATE_LOCK:
        update_config_score(
            config, cfg, speed=speed, speed_test_passed=True
        )
        bump_rev()
    return True


# persistent state (state.toml)

def toml_text(value: Any) -> str:
    """render a bool, number or string as a toml value."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return repr(value if math.isfinite(value) else 0.0)
    if isinstance(value, int):
        return str(value)
    text = str(value)
    text = text.encode("utf-16-le", "surrogatepass").decode(
        "utf-16-le", "replace"
    )
    return json.dumps(text, ensure_ascii=False)


def repair_toml_surrogates(text: str) -> str:
    """repair JSON-style UTF-16 surrogate escapes found in old state files."""
    pair = re.compile(
        r"(?<!\\)\\u([dD][89aAbB][0-9a-fA-F]{2})"
        r"\\u([dD][c-fC-F][0-9a-fA-F]{2})"
    )

    def combine(match: re.Match) -> str:
        high = int(match.group(1), 16)
        low = int(match.group(2), 16)
        codepoint = 0x10000 + ((high - 0xD800) << 10) + low - 0xDC00
        return chr(codepoint)

    text = pair.sub(combine, text)
    lone = re.compile(
        r"(?<!\\)\\u(?:[dD][89aAbB][0-9a-fA-F]{2}"
        r"|[dD][c-fC-F][0-9a-fA-F]{2})"
    )
    return lone.sub(lambda _match: "\\uFFFD", text)


def advance_config_window(
    config: Config, cfg: Settings, now_s: float | None = None
) -> bool:
    """close every fully elapsed refresh window on one config."""
    now_s = stable_clock_s() if now_s is None else now_s
    limit = cfg.n_recorded_windows
    if limit <= 0:
        changed = bool(config.recent_checks) or config.window_failed
        config.recent_checks.clear()
        config.window_failed = False
        config.window_started_at = now_s
        return changed

    interval_s = cfg.refresh_interval_min * SEC_PER_MIN
    changed = False
    if (
        not math.isfinite(config.window_started_at)
        or config.window_started_at <= 0
        or config.window_started_at > now_s
    ):
        config.window_started_at = now_s
        changed = True

    elapsed = now_s - config.window_started_at
    if elapsed < interval_s:
        return changed

    completed = int(elapsed // interval_s)
    # the pending failure belongs to the first elapsed window; later
    # elapsed windows had no checks observed and therefore passed.
    fresh = [not config.window_failed]
    fresh.extend([True] * min(completed - 1, limit))
    config.recent_checks.extend(fresh)
    if len(config.recent_checks) > limit:
        del config.recent_checks[:-limit]
    config.window_failed = False
    config.window_started_at += completed * interval_s
    return True


def advance_all_check_windows(
    cfg: Settings, now_s: float | None = None
) -> bool:
    """close elapsed refresh windows for all configs (hold STATE_LOCK)."""
    now_s = stable_clock_s() if now_s is None else now_s
    changed = False
    for config in configs:
        changed = advance_config_window(config, cfg, now_s) or changed
    return changed


def dump_state_locked() -> str:
    """serialize the persistent state (caller holds STATE_LOCK)."""
    lines = [
        "# v2tired state, managed automatically",
        "version = 1",
        "auto_select = " + toml_text(auto_select),
        "active_key = " + toml_text(active_key or ""),
        "active_name = " + toml_text(active_name),
        "active_link = " + toml_text(active_link),
        "",
    ]
    for config in configs:
        lines += [
            "",
            "[[configs]]",
            "share_link = " + toml_text(config.share_link),
            "recent_checks = " + toml_text(
                "".join("1" if ok else "0" for ok in config.recent_checks)
            ),
            "window_started_at = " + toml_text(
                float(config.window_started_at)
            ),
            "window_failed = " + toml_text(config.window_failed),
            "check_time = " + toml_text(float(config.check_time)),
            "speed = " + toml_text(float(config.speed)),
            "speed_test_passed = " + toml_text(config.speed_test_passed),
            "speed_test_attempted = " + toml_text(
                config.speed_test_attempted
            ),
            "checked = " + toml_text(config.checked),
            "pinned = " + toml_text(config.pinned),
        ]
    for blocked in blocked_configs:
        lines += [
            "",
            "[[blocked]]",
            "share_link = " + toml_text(blocked.share_link),
        ]
    return "\n".join(lines) + "\n"


FLUSH_LOCK: threading.Lock = threading.Lock()


def flush_state(force: bool = False) -> None:
    """write state.toml if anything changed since the last write."""
    global state_dirty

    # the snapshot is taken inside FLUSH_LOCK, so an older snapshot can
    # never overwrite a newer one (lock order: FLUSH_LOCK, STATE_LOCK)
    with FLUSH_LOCK:
        with STATE_LOCK:
            if not (state_dirty or force):
                return
            state_dirty = False
            text = dump_state_locked()
        try:
            write_text_atomic(STATE_PATH, text)
        except OSError as error:
            LOG.error("cannot write %s: %s", STATE_PATH, error)
            with STATE_LOCK:
                state_dirty = True  # try again on the next save tick


def saver_loop() -> None:
    """background thread saving the state a few seconds after changes."""
    while not STOP.wait(3.0):
        with STATE_LOCK:
            if settings is not None and advance_all_check_windows(settings):
                prune_failed_configs(settings)
                bump_rev()
        flush_state()


def migrate_state_routing_lists(data: dict) -> bool:
    """move legacy routing lists from state.toml into [socks]."""
    global settings
    if not any(name in data for name in ROUTING_LIST_NAMES):
        return False
    try:
        with open(CONFIG_PATH, encoding="utf-8") as handle:
            text = handle.read()
        parsed = toml_loads(text)
        socks = parsed.get("socks", {})
        missing = [name for name in ROUTING_LIST_NAMES if name not in socks]
        if not missing:
            return True

        lines = text.splitlines()
        section_start = next(
            index for index, line in enumerate(lines)
            if line.strip() == "[socks]"
        )
        section_end = next(
            (index for index in range(section_start + 1, len(lines))
             if re.match(r"^\s*\[", lines[index])),
            len(lines),
        )
        additions: list = []
        for name in missing:
            legacy = data.get(name)
            values = (
                legacy if isinstance(legacy, list)
                and all(isinstance(item, str) for item in legacy)
                else getattr(settings, name)
            )
            if name == "direct_domains":
                additions.extend([
                    "# a leading period (.example.com) matches the domain and",
                    "# all of its subdomains. without it only the exact domain",
                    "# matches.",
                ])
            elif name == "direct_ips":
                additions.append("# also accepts CIDRs")
            additions.append(f"{name} = [")
            additions.extend(f"  {toml_text(item)}," for item in values)
            additions.extend(["]", ""])
        lines[section_end:section_end] = additions
        updated = "\n".join(lines).rstrip() + "\n"
        new_settings = parse_settings_text(updated)
        write_text_atomic(CONFIG_PATH, updated)
        settings = new_settings
        LOG.info("migrated routing rules from state.toml to config.toml")
    except (OSError, ValueError, ConfigError, StopIteration) as error:
        LOG.warning(
            "could not migrate routing rules from state.toml: %s", error
        )
        return False
    return True


def load_state() -> None:
    """restore configs and blocked configs from state.toml."""
    global auto_select, active_key, active_name, active_link
    if not os.path.exists(STATE_PATH):
        return
    try:
        with open(STATE_PATH, encoding="utf-8") as handle:
            raw = handle.read()
        repaired = repair_toml_surrogates(raw)
        data = toml_loads(repaired)
    except (OSError, ValueError) as error:
        backup = STATE_PATH + ".bad"
        LOG.error("state.toml unreadable (%s), moved to %s", error, backup)
        try:
            os.replace(STATE_PATH, backup)
        except OSError:
            pass
        return
    if repaired != raw:
        try:
            write_text_atomic(STATE_PATH, repaired)
        except OSError as error:
            LOG.warning("could not rewrite repaired state.toml: %s", error)

    legacy_routing_lists = migrate_state_routing_lists(data)
    with STATE_LOCK:
        auto_select = bool(data.get("auto_select", True))

        # configs, skipping duplicates and anything unparsable
        seen: set = set()
        for item in data.get("configs", []):
            config = make_config(str(item.get("share_link", "")))
            if config is None or config.key in seen:
                continue
            seen.add(config.key)
            try:
                config.check_time = float(item.get("check_time", 999))
                config.speed = float(item.get("speed", 0.0))
            except (TypeError, ValueError):
                pass
            config.speed_test_passed = bool(
                item.get("speed_test_passed", False)
            )
            config.speed_test_attempted = bool(
                item.get(
                    "speed_test_attempted",
                    config.speed_test_passed or config.speed > 0,
                )
            )
            if not config.speed_test_passed:
                config.speed = 0.0
            config.checked = bool(item.get("checked", False))
            if config.checked and config.check_time >= 999.0:
                config.speed = 0.0
                config.speed_test_passed = False
                config.speed_test_attempted = True
            config.pinned = bool(
                item.get("pinned", item.get("never_remove", False))
            )
            try:
                config.window_started_at = float(
                    item.get("window_started_at", stable_clock_s())
                )
            except (TypeError, ValueError):
                pass
            config.window_failed = bool(item.get("window_failed", False))

            # check history is stored as a string of 1 (passed window) and
            # 0 (a window with at least one failed check)
            history = item.get("recent_checks", "")
            if isinstance(history, str):
                limit = settings.n_recorded_windows
                recorded = [
                    char == "1" for char in history if char in "01"
                ]
                config.recent_checks = recorded[-limit:] if limit else []
            configs.append(config)
        for item in data.get("blocked", []):
            config = make_config(str(item.get("share_link", "")))
            if config is not None:
                blocked_configs.append(
                    BlockedConfig(config.name, config.share_link, config.key)
                )
        link = str(data.get("active_link", ""))
        restored = make_config(link) if link else None
        if restored is not None:
            active_key = restored.key
            active_link = link
            active_name = str(data.get("active_name", ""))
        advance_all_check_windows(settings)
        removed = prune_failed_configs(settings)
    LOG.info(
        "loaded %d configs and %d blocked configs",
        len(configs),
        len(blocked_configs),
    )
    if legacy_routing_lists or removed:
        flush_state(force=True)


# the main xray process (serves the exposed socks proxy)

main_xray: XrayProcess | None = None
# lock order: MAIN_XRAY_LOCK may be held while taking STATE_LOCK, never the
# other way around
MAIN_XRAY_LOCK: threading.RLock = threading.RLock()
crash_count: int = 0

# key of the config that xray was last announced as serving (guarded by
# MAIN_XRAY_LOCK); restarts of the same config stay silent
announced_key: str | None = None


def stop_main_xray() -> None:
    global main_xray
    with MAIN_XRAY_LOCK:
        if main_xray is not None:
            main_xray.stop()
            main_xray = None


def main_xray_running() -> bool:
    with MAIN_XRAY_LOCK:
        return main_xray is not None and main_xray.is_running()


def restart_main_xray(from_monitor: bool = False) -> bool:
    """(re)start xray for the active config; false if it failed."""
    global main_xray, crash_count, announced_key
    with MAIN_XRAY_LOCK:
        stop_main_xray()
        if not from_monitor:
            crash_count = 0
        with STATE_LOCK:
            link, name, key = active_link, active_name, active_key
            cfg = settings
            lists = {
                "direct_domains": list(cfg.direct_domains),
                "direct_ips": list(cfg.direct_ips),
                "blocked_domains": list(cfg.blocked_domains),
                "blocked_ips": list(cfg.blocked_ips),
            }
        if not link:
            return True

        # build the config and start the process
        try:
            outbound = outbound_from_link(link, cfg)
        except ShareLinkError as error:
            push_alert("error", f"active config is invalid: {error}")
            return False
        process = XrayProcess(
            build_main_config(outbound, cfg, lists), "main", False
        )
        error_text = process.start(
            connect_host(cfg.socks_host), cfg.socks_port, 10.0, 0.6
        )
        if error_text:
            process.stop()
            LOG.error("xray failed to start: %s", error_text)
            push_alert(
                "xray_failed", "xray failed to start: " + error_text[:220]
            )
            return False
        main_xray = process

        # announce only a new config: restarts for changed settings or
        # after a crash serve the same config and stay silent
        if key != announced_key:
            announced_key = key
            LOG.info("now active: '%s'", name)
            push_alert("info", f"now active: {name}")
        return True


def monitor_loop() -> None:
    """background thread: restart xray if it dies unexpectedly."""
    global main_xray, crash_count
    while not STOP.wait(2.0):
        with MAIN_XRAY_LOCK:
            process = main_xray
            dead = (
                process is not None
                and not process.is_running()
                and not process.stopping
            )
            if dead:
                crash_count += 1
                main_xray = None
                give_up = crash_count > 3
        if not dead:
            continue
        LOG.error("xray stopped unexpectedly (attempt %d)", crash_count)
        if give_up:
            push_alert("xray_failed", "xray keeps stopping, see the logs")
        else:
            restart_main_xray(from_monitor=True)


def activate_config(key: str) -> bool:
    """make a config the active one; restart xray when it changed."""
    global active_key, active_name, active_link
    with STATE_LOCK:
        config = find_config(key)
        if config is None:
            raise KeyError(key)
        changed = key != active_key
        active_key = config.key
        active_name = config.name
        active_link = config.share_link
        bump_rev()
    if changed or not main_xray_running():
        started = restart_main_xray()
    else:
        started = True
    prune_failed_configs(settings)
    return started


def deactivate_config() -> None:
    """clear the active config and stop xray."""
    global active_key, active_name, active_link, announced_key
    with STATE_LOCK:
        active_key, active_name, active_link = None, "", ""
        bump_rev()
    stop_main_xray()
    with MAIN_XRAY_LOCK:
        announced_key = None


def remove_config(key: str, block: bool) -> bool:
    """remove a config, optionally blocking it from future refreshes."""
    with STATE_LOCK:
        config = find_config(key)
        if config is None:
            return False
        configs.remove(config)
        if block:
            blocked_configs.append(
                BlockedConfig(config.name, config.share_link, config.key)
            )
        was_active = key == active_key
        bump_rev()
    if was_active:
        deactivate_config()
    return True


# local configs (local-configs.txt, always part of every refresh)

LOCAL_CONFIGS_PATH: str = os.path.join(SCRIPT_DIR, "local-configs.txt")
LOCAL_LOCK: threading.RLock = threading.RLock()


def read_local_text() -> str:
    try:
        with open(LOCAL_CONFIGS_PATH, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def local_entries() -> list:
    """valid, unique share links of the local file with their names."""
    rows: list = []
    seen: set = set()
    for link in extract_share_links(read_local_text()):
        config = make_config(link)
        if config is None or config.key in seen:
            continue
        seen.add(config.key)
        rows.append(
            {"key": config.key, "name": config.name, "share_link": link}
        )
    return rows


def local_add(links: list) -> int:
    """append new share links to the local file; returns how many."""
    with LOCAL_LOCK:
        existing = {row["key"] for row in local_entries()}
        fresh: list = []
        for link in links:
            config = make_config(link)
            if config is None or config.key in existing:
                continue
            existing.add(config.key)
            fresh.append(link.strip())
        if fresh:
            text = read_local_text()
            if text and not text.endswith("\n"):
                text += "\n"
            text += "\n".join(fresh) + "\n"
            write_text_atomic(LOCAL_CONFIGS_PATH, text)
        return len(fresh)


def local_remove(keys: set) -> int:
    """drop the lines of the local file that hold any of the given configs.

    returns how many of the given configs were found.
    """
    with LOCAL_LOCK:
        kept: list = []
        found: set = set()
        for line in read_local_text().splitlines():
            hits = {
                config.key
                for config in map(make_config, LINK_PATTERN.findall(line))
                if config is not None and config.key in keys
            }
            if hits:
                found |= hits
                continue
            kept.append(line)
        if found:
            text = "\n".join(kept) + ("\n" if kept else "")
            write_text_atomic(LOCAL_CONFIGS_PATH, text)
        return len(found)


def activate_local(key: str) -> bool:
    """activate a local config, adding it to the config list if needed."""
    for row in local_entries():
        if row["key"] != key:
            continue
        config = make_config(row["share_link"])
        with STATE_LOCK:
            if config is not None and find_config(key) is None:
                configs.append(config)
                bump_rev()
        return activate_config(key)
    raise KeyError(key)


# refresh (step 7)

REFRESH_LOCK: threading.Lock = threading.Lock()
refresh_requested: bool = True
refresh_running: bool = False
refresh_phase: str = ""
refresh_done: int = 0
refresh_total: int = 0
last_refresh_end: float | None = None  # stable_clock_s() value


def cancel_refresh_for_network() -> bool:
    """cancel the running refresh once when the device goes offline."""
    global network_outage_reported
    with STATE_LOCK:
        if not refresh_running or network_outage_reported:
            return False
        network_outage_reported = True
    LOG.warning(
        "network is disconnected; cancelling the refresh"
    )
    push_alert("warning", "network disconnected; refresh cancelled")
    CANCEL_REFRESH.set()
    kill_temporary_processes()
    return True


def network_watch_loop(stop_event: threading.Event) -> None:
    """cancel a refresh promptly if all network interfaces go down."""
    while not stop_event.wait(1.0):
        if network_is_disconnected():
            cancel_refresh_for_network()
            return


def add_links(links: list, cfg: Settings | None = None) -> tuple:
    """add new, unblocked configs that pass the add filters.

    returns (links given, newly added, new but filtered out). configs
    that are already in the list are never touched by the filters.
    """
    added = 0
    filtered = 0
    with STATE_LOCK:
        rules = (cfg or settings).add_filters
        existing = {config.key for config in configs}
        blocked = {item.key for item in blocked_configs}
        rejected: set = set()  # filtered keys, so duplicates count once
        for link in links:
            config = make_config(link)
            if config is None:
                continue
            if config.key in existing or config.key in blocked:
                continue
            if config.key in rejected:
                continue
            if not rules.allows(config):
                rejected.add(config.key)
                filtered += 1
                continue
            configs.append(config)
            existing.add(config.key)
            added += 1
        if added:
            bump_rev()
    return len(links), added, filtered


def fetch_source_text(url: str, cfg: Settings, via: tuple | None) -> str:
    """download a source; 'via' is a socks (host, port) or None."""
    result = fetch(
        url,
        via,
        None,
        cfg.source_timeout_sec,
        cfg.max_redirects,
        cfg.verify_tls,
        SOURCE_MAX_BYTES,
        cfg.user_agent,
    )
    if not 200 <= result.status <= 299:
        raise FetchError(f"http status {result.status}")
    return result.body.decode("utf-8", errors="replace")


def fetch_through_active(url: str, cfg: Settings) -> str | None:
    """download a source through the currently active config."""
    with STATE_LOCK:
        link = active_link
    if not link:
        LOG.info("no active config to fetch %s through", url)
        return None
    try:
        with temporary_proxy(outbound_from_link(link, cfg)) as port:
            return fetch_source_text(url, cfg, ("127.0.0.1", port))
    except (FetchError, ShareLinkError) as error:
        LOG.warning("fetching %s through the active config failed: %s",
                    url, error)
        return None


def load_source(
    source: Source, cfg: Settings, quiet: bool = False
) -> bool:
    """read one source, add its configs and report whether it was read."""
    if source.kind == "file":
        try:
            with open(source.target, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as error:
            if not quiet:
                LOG.warning("source file %s: %s", source.target, error)
            return False
    else:
        # direct connection first, then through the active config
        text: str | None = None  # type: ignore[no-redef]
        try:
            text = fetch_source_text(source.target, cfg, None)
        except FetchError as error:
            LOG.info("direct fetch of %s failed (%s)", source.target, error)
            text = fetch_through_active(source.target, cfg)
        if text is None:
            LOG.warning("source %s is unavailable", source.target)
            return False
    found, added, filtered = add_links(extract_share_links(text), cfg)
    LOG.info(
        "source %s: %d valid links, %d new%s",
        source.target,
        found,
        added,
        f", {filtered} skipped by the add filters" if filtered else "",
    )
    return True


def consecutive_failures(config: Config) -> int:
    """count the failed checks at the end of the recorded history."""
    count = 0
    for passed in reversed(config.recent_checks):
        if passed:
            break
        count += 1
    return count


def should_prune_config(config: Config, cfg: Settings) -> bool:
    """true when a config reached the failure limit and is not protected."""
    limit = cfg.max_consecutive_fails
    return (
        limit > 0
        and config.key != active_key
        and not config.pinned
        and len(config.recent_checks) >= limit
        and consecutive_failures(config) >= limit
    )


def prune_failed_configs(cfg: Settings) -> int:
    """remove configs at the consecutive-failure limit, except protected."""
    with STATE_LOCK:
        doomed = [item for item in configs if should_prune_config(item, cfg)]
        if doomed:
            doomed_ids = {id(item) for item in doomed}
            configs[:] = [
                item for item in configs if id(item) not in doomed_ids
            ]
            bump_rev()
        return len(doomed)


def update_config_score(
    config: Config,
    cfg: Settings,
    check_result: tuple | None = None,
    speed: float | None = None,
    speed_test_passed: bool | None = None,
) -> None:
    """record check results and the outcome of the latest speed test."""
    if check_result is not None:
        ok, check_time = check_result
        advance_config_window(config, cfg)
        config.checked = True
        if not ok:
            config.window_failed = True

        config.check_time = check_time if ok else 999.0
        if not ok:
            config.speed = 0.0
            config.speed_test_passed = False
            config.speed_test_attempted = True
        prune_failed_configs(cfg)

    if speed_test_passed is not None:
        config.speed_test_attempted = True
        if config.checked and config.check_time >= 999.0:
            config.speed = 0.0
            config.speed_test_passed = False
        else:
            config.speed_test_passed = speed_test_passed
            if not speed_test_passed:
                config.speed = 0.0
            elif speed is not None:
                config.speed = speed


def check_task(config: Config, cfg: Settings) -> None:
    """one unit of the parallel check loop."""
    global refresh_done
    if aborted():
        return
    try:
        outcome = check_config_link(config.share_link, cfg)
    except Exception:  # never let one config break the whole refresh
        LOG.exception("unexpected error while checking a config")
        outcome = (False, 999.0)
    if outcome is None:
        return
    with STATE_LOCK:
        refresh_done += 1
        update_config_score(config, cfg, check_result=outcome)
        bump_rev()


def config_check_state(config: Config) -> tuple:
    """snapshot all state changed by checks or speed tests."""
    return (
        list(config.recent_checks),
        config.window_started_at,
        config.window_failed,
        config.check_time,
        config.speed,
        config.speed_test_passed,
        config.speed_test_attempted,
        config.checked,
    )


def restore_config_check_state(config: Config, state: tuple) -> None:
    """restore one config to a snapshot from config_check_state()."""
    (
        config.recent_checks,
        config.window_started_at,
        config.window_failed,
        config.check_time,
        config.speed,
        config.speed_test_passed,
        config.speed_test_attempted,
        config.checked,
    ) = state


def restore_if_all_failed(
    snapshot: list, previous_states: dict
) -> bool:
    """restore the pre-refresh check state if every sample failed."""
    with STATE_LOCK:
        if any(item.check_time < 999.0 for item in snapshot):
            return False
        text = (
            f"all {len(snapshot)} samples failed the check, "
            "restoring their check times, histories and speed test results."
        )
        blocked = {item.key for item in blocked_configs}
        for item in snapshot:
            restore_config_check_state(item, previous_states[id(item)])

            # failures may have removed it from the list, put it back
            if (
                item not in configs
                and item.key not in blocked
                and find_config(item.key) is None
            ):
                configs.append(item)
        bump_rev()
    LOG.warning(text)
    push_alert("info", text)
    return True


def run_checks(
    cfg: Settings,
    selected: list | None = None,
    phase: str = "checking",
) -> tuple:
    """check configs in parallel (pool size = max_concurrent_checks).

    when selected is omitted, max_checks_per_refresh may limit the sample.
    returns (selected configs, whether every full-refresh sample failed).
    """
    global refresh_phase, refresh_done, refresh_total
    with STATE_LOCK:
        snapshot = list(configs) if selected is None else list(selected)
        limit = cfg.max_checks_per_refresh
        if selected is None and 0 < limit < len(snapshot):
            LOG.info("checking a random sample of %d of %d configs",
                     limit, len(snapshot))
            snapshot = random.sample(snapshot, limit)
        previous_states = {
            id(item): config_check_state(item) for item in snapshot
        }
        refresh_phase = phase
        refresh_done, refresh_total = 0, len(snapshot)
        bump_rev()
    with ThreadPoolExecutor(max_workers=cfg.max_concurrent_checks) as pool:
        futures = [pool.submit(check_task, item, cfg) for item in snapshot]
        for future in futures:
            future.result()
    all_failed = False
    if selected is None and snapshot and not aborted():
        all_failed = restore_if_all_failed(snapshot, previous_states)
    return snapshot, all_failed


def speed_task(config: Config, cfg: Settings) -> None:
    """one unit of the speed test loop."""
    global refresh_done
    if aborted():
        return
    try:
        speed_test_config(config, cfg)
    except Exception:
        LOG.exception("unexpected error during a speed test")
    with STATE_LOCK:
        refresh_done += 1
        bump_rev()


def run_speed_tests(
    cfg: Settings,
    checked: list,
    limit: int | None = None,
    phase: str = "speed testing",
) -> None:
    """speed test the best scoring configs that passed this refresh."""
    global refresh_phase, refresh_done, refresh_total
    if limit is None:
        limit = cfg.top_configs_to_speed_test_after_refresh
    if limit <= 0:
        return
    with STATE_LOCK:
        passed = [c for c in checked if c.check_time < 999.0]
        passed.sort(key=lambda item: -item.score())
        candidates = passed[:limit]
        refresh_phase = phase
        refresh_done, refresh_total = 0, len(candidates)
        bump_rev()
    with ThreadPoolExecutor(max_workers=cfg.max_concurrent_checks) as pool:
        futures = [pool.submit(speed_task, item, cfg) for item in candidates]
        for future in futures:
            future.result()


def manual_check(
    key: str, with_speed: bool, notify: bool = True
) -> bool | None:
    """check (and maybe speed test) a single config from the table menu."""
    with STATE_LOCK:
        config = find_config(key)
        if config is None:
            return
        cfg = settings
        name, link = config.name, config.share_link
    try:
        outcome = check_config_link(link, cfg)
        if outcome is None:
            return
        ok, seconds = outcome
        with STATE_LOCK:
            update_config_score(
                config, cfg, check_result=(ok, seconds)
            )
            bump_rev()
        if not ok:
            if notify:
                push_alert("info", f"{name}: check failed")
            return False
        text = f"{name}: check passed in {seconds * 1000:.0f} ms"
        if with_speed:
            if speed_test_config(config, cfg):
                text += ", " + format_speed(config.speed)
            else:
                text += ", speed test failed"
        if notify:
            push_alert("info", text)
        return True
    except Exception:
        LOG.exception("manual check failed")
        return None


def manual_check_many(keys: list, with_speed: bool) -> None:
    """check a selected batch with the configured concurrency limit."""
    with STATE_LOCK:
        cfg = settings
        wanted = set(keys)
        found = [
            config.key for config in configs
            if config.key in wanted
        ]
    if not found:
        return
    passed = 0
    with ThreadPoolExecutor(max_workers=cfg.max_concurrent_checks) as pool:
        futures = [
            pool.submit(manual_check, key, with_speed, False)
            for key in found
        ]
        for future in futures:
            if future.result():
                passed += 1
    push_alert(
        "info",
        f"checked {len(found)} configs: {passed} passed, "
        f"{len(found) - passed} failed",
    )


def finish_refresh(cfg: Settings, all_failed: bool = False) -> None:
    """prune, sort and pick the active config."""
    with STATE_LOCK:
        advance_all_check_windows(cfg)
        prune_failed_configs(cfg)
        configs.sort(
            key=lambda item: (-item.score(), item.check_time)
        )
        wanted = auto_select and not all_failed
        # only switch to a config whose latest check actually passed
        best = next(
            (c for c in configs if c.checked and c.check_time < 999.0),
            None,
        )
        bump_rev()
    switched = False
    if wanted and best is not None:
        try:
            switched = activate_config(best.key)
        except KeyError:
            switched = False
        if not switched:
            with STATE_LOCK:
                still_selected = active_key == best.key
            if still_selected:
                deactivate_config()
            LOG.warning(
                "could not activate the highest-scoring config '%s' "
                "after refresh",
                best.name,
            )
    if not switched:
        with STATE_LOCK:
            orphan = active_key is not None and find_config(active_key) is None
        if orphan:
            deactivate_config()
    with STATE_LOCK:
        prune_failed_configs(cfg)
        configs.sort(
            key=lambda item: (-item.score(), item.check_time)
        )
        working = (
            0 if all_failed
            else sum(1 for c in configs if c.check_time < 999.0)
        )
        total = len(configs)
    LOG.info("refresh finished: %d configs, %d working", total, working)


def run_refresh() -> None:
    """run a refresh without overlapping another scoring operation."""
    with REFRESH_LOCK:
        run_refresh_locked()


def run_refresh_locked() -> None:
    """one full refresh: sources, checks, prune, select."""
    global refresh_running, refresh_phase, refresh_done, refresh_total
    global network_outage_reported
    CANCEL_REFRESH.clear()
    with STATE_LOCK:
        cfg = settings
        network_outage_reported = False
        refresh_running = True
        refresh_phase = "reading sources"
        refresh_done = refresh_total = 0
        bump_rev()
    if network_is_disconnected():
        cancel_refresh_for_network()
        with STATE_LOCK:
            refresh_running = False
            refresh_phase = ""
            bump_rev()
        if not STOP.is_set():
            CANCEL_REFRESH.clear()
        flush_state()
        return
    watch_stop = threading.Event()
    threading.Thread(
        target=network_watch_loop, args=(watch_stop,), daemon=True
    ).start()
    LOG.info("refresh started")
    try:
        # the local file is always included, then the listed sources
        sources_read = [
            load_source(
                Source("file", LOCAL_CONFIGS_PATH), cfg, quiet=True
            )
        ]
        for source in cfg.sources:
            if aborted():
                return
            sources_read.append(load_source(source, cfg))
        if aborted():
            return
        with STATE_LOCK:
            available = len(configs)
        if not any(sources_read):
            if available:
                LOG.warning(
                    "all refresh sources failed; continuing with %d "
                    "existing configs",
                    available,
                )
            else:
                LOG.warning(
                    "all refresh sources failed and no configs are available"
                )
        if not available:
            LOG.info("no configs available; skipping checks and speed tests")
            finish_refresh(cfg)
            return
        checked, all_failed = run_checks(cfg)
        if aborted():
            return
        if not all_failed:
            run_speed_tests(cfg, checked)
            if aborted():
                return
        finish_refresh(cfg, all_failed=all_failed)
    finally:
        watch_stop.set()
        with STATE_LOCK:
            refresh_running = False
            refresh_phase = ""
            bump_rev()
        if not STOP.is_set():
            CANCEL_REFRESH.clear()
        flush_state()


def request_refresh(clear: bool = False) -> bool:
    """ask the scheduler to refresh now; false if one is already running."""
    global refresh_requested
    with STATE_LOCK:
        if clear:
            CANCEL_REFRESH.set()
            kill_temporary_processes()
            configs.clear()
            bump_rev()
        elif refresh_running:
            return False
        refresh_requested = True
    WAKE.set()
    return True


def cancel_refresh() -> bool:
    """stop the refresh that is running; false if none is running."""
    with STATE_LOCK:
        if not refresh_running:
            return False
        CANCEL_REFRESH.set()
    # kill temporary xray processes so in-flight checks end right away
    kill_temporary_processes()
    return True


def clear_failing_configs() -> int:
    """remove configs at the configured consecutive-failure limit."""
    return prune_failed_configs(settings)


def recheck_active() -> None:
    """recheck the active config or find one when the proxy is inactive."""
    with STATE_LOCK:
        link, key, name = active_link, active_key, active_name
        cfg = settings
        busy = refresh_running
        select_best = auto_select
        best = (
            max(configs, key=lambda item: item.score())
            if not link and configs else None
        )
    if busy:
        if not link and select_best and best is not None:
            try:
                started = activate_config(best.key)
            except KeyError:
                started = False
            if not started:
                deactivate_config()
                LOG.warning(
                    "could not activate the best-scoring config '%s' "
                    "during refresh",
                    best.name,
                )
        return

    if not link:
        if best is not None:
            LOG.info(
                "no active config; checking the best-scoring config '%s'",
                best.name,
            )
            result = check_config_link(best.share_link, cfg)
            if result is None:
                return
            with STATE_LOCK:
                update_config_score(best, cfg, check_result=result)
                bump_rev()
            if result[0]:
                try:
                    started = activate_config(best.key)
                except KeyError:
                    started = False
                if started:
                    return
                deactivate_config()
                LOG.warning(
                    "the best-scoring config '%s' passed its check but "
                    "could not be activated",
                    best.name,
                )
            else:
                LOG.warning(
                    "the best-scoring config '%s' failed its check", best.name
                )
        LOG.info("no working config is active, starting a refresh")
        push_alert("info", "no working config is active, refreshing")
        request_refresh()
        return

    outcome = check_config_link(link, cfg)
    if outcome is None:
        return
    with STATE_LOCK:
        active_config = find_config(key)
        if active_config is not None:
            update_config_score(
                active_config, cfg, check_result=outcome
            )
            bump_rev()
        if outcome[0]:
            LOG.info("the active config '%s' is still working", name)
            return
        LOG.warning("the active config '%s' has stopped working", name)
        others = [
            item
            for item in configs
            if item.key != key and item.checked and item.check_time < 999.0
        ]
        best = (
            max(others, key=lambda item: item.score())
            if others else None
        )

    # try the best other config that passed its last check
    if best is not None:
        result = check_config_link(best.share_link, cfg)
        if result is None:
            return
        with STATE_LOCK:
            update_config_score(best, cfg, check_result=result)
            bump_rev()
        if result[0]:
            try:
                started = activate_config(best.key)
            except KeyError:
                started = False
            if started:
                with STATE_LOCK:
                    prune_failed_configs(cfg)
                return
            deactivate_config()
            LOG.warning("could not activate replacement config '%s'", best.name)
    LOG.info("no working replacement found, starting a refresh")
    push_alert("info", "active config failed, refreshing")
    request_refresh()


def recheck_loop() -> None:
    """background thread running recheck_active() on its own interval."""
    last_s = stable_clock_s()
    while not STOP.wait(1.0):
        with STATE_LOCK:
            interval_s = (
                settings.recheck_active_config_interval_min * SEC_PER_MIN
            )
        if stable_clock_s() - last_s < interval_s:
            continue
        try:
            recheck_active()
        except Exception:
            LOG.exception("recheck of the active config failed")
        last_s = stable_clock_s()


def scheduler_loop() -> None:
    """run refreshes at startup, on request, and every interval.

    all timing uses stable_clock_s(), which ignores wall-clock changes and
    keeps counting while a phone sleeps. waits stay at a few seconds at
    most so requests and setting changes are noticed quickly.
    """
    global refresh_requested, last_refresh_end
    while not STOP.is_set():
        now_s = stable_clock_s()
        with STATE_LOCK:
            interval_s = settings.refresh_interval_min * SEC_PER_MIN
            due_s = (
                last_refresh_end + interval_s
                if last_refresh_end is not None else 0.0
            )
            requested = refresh_requested
        if requested or now_s >= due_s:
            with STATE_LOCK:
                refresh_requested = False
            try:
                run_refresh()
            except Exception:
                LOG.exception("refresh failed")
            # the interval timer restarts once the refresh is finished
            with STATE_LOCK:
                last_refresh_end = stable_clock_s()
                bump_rev()
            continue
        WAKE.wait(min(5.0, max(0.0, due_s - now_s)))
        WAKE.clear()


# control panel http server and api (step 5 and 8)

README_PATH: str = os.path.join(SCRIPT_DIR, "README.md")
# images that README.md refers to by a relative path are served from here
README_FILES_PREFIX: str = "/readme-files/"
README_IMAGE_TYPES: dict = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".avif": "image/avif",
    ".svg": "image/svg+xml",
}
SESSION_COOKIE: str = "v2tired_session"
MAX_SESSIONS: int = 64
sessions: dict = {}  # login token -> login time, oldest first
SESSIONS_LOCK: threading.Lock = threading.Lock()
panel_server: http.server.ThreadingHTTPServer | None = None


class ApiError(Exception):
    """an error reported to the browser as json."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status: int = status


def keys_from_body(body: dict) -> list:
    """return unique config keys from a body's 'keys' or single 'key'."""
    raw = body.get("keys")
    if raw is None:
        raw = [body.get("key", "")]
    if not isinstance(raw, list):
        return []
    keys: list = []
    seen: set = set()
    for value in raw:
        key = str(value)
        if key and key not in seen:
            seen.add(key)
            keys.append(key)
    return keys


def socks_share_link(cfg: Settings) -> str:
    """a share link of the exposed socks proxy, e.g. socks://h:p#v2tired."""
    host = cfg.socks_host
    if host in ("0.0.0.0", "::", ""):
        host = guess_lan_ip()
    if ":" in host:
        host = f"[{host}]"
    userinfo = ""
    if cfg.socks_username:
        raw = f"{cfg.socks_username}:{cfg.socks_password}".encode("utf-8")
        userinfo = base64.b64encode(raw).decode("ascii").rstrip("=") + "@"
    return f"socks://{userinfo}{host}:{cfg.socks_port}#{APP_NAME}"


def status_payload() -> dict:
    """small, frequently polled summary of the program state."""
    # read before taking STATE_LOCK: the lock order is MAIN_XRAY_LOCK first
    xray_running = main_xray_running()
    with STATE_LOCK:
        cfg = settings
        if advance_all_check_windows(cfg):
            bump_rev()
        now_ts = time.time()

        # last_refresh_end is on the stable clock, the browser wants epoch
        last_ts = next_ts = None
        if last_refresh_end is not None:
            last_ts = now_ts - (stable_clock_s() - last_refresh_end)
            if not refresh_running:
                next_ts = last_ts + cfg.refresh_interval_min * SEC_PER_MIN
        return {
            "rev": state_rev,
            "now": now_ts,
            "refreshing": refresh_running,
            "phase": refresh_phase,
            "done": refresh_done,
            "total": refresh_total,
            "last_refresh_ts": last_ts,
            "next_refresh_ts": next_ts,
            "auto_select": auto_select,
            "max_consecutive_fails": cfg.max_consecutive_fails,
            "active_key": active_key,
            "active_name": active_name,
            "xray_running": xray_running,
            "socks_addr": f"{cfg.socks_host}:{cfg.socks_port}",
            "socks_link": socks_share_link(cfg),
            "count": len(configs),
            "alerts": list(alerts),
            "boot_id": BOOT_ID,
        }


def api_status(_query: dict) -> dict:
    return status_payload()


def api_configs(_query: dict) -> dict:
    with STATE_LOCK:
        if advance_all_check_windows(settings):
            bump_rev()
        rows = [
            {
                "key": item.key,
                "name": item.name,
                "share_link": item.share_link,
                "score": round(item.score(), 4),
                "check_time": round(item.check_time, 3),
                "speed": round(item.speed, 1),
                "speed_test_passed": item.speed_test_passed,
                "speed_test_attempted": item.speed_test_attempted,
                "consecutive_fails": consecutive_failures(item),
                "checked": item.checked,
                "pinned": item.pinned,
            }
            for item in configs
        ]
        return {"rev": state_rev, "configs": rows}



def api_logs(query: dict) -> dict:
    try:
        after = int(query.get("after", "0"))
    except ValueError:
        after = 0
    lines, last = RING.since(after)
    return {"lines": lines, "last": last}


def api_activate(body: dict) -> dict:
    try:
        started = activate_config(str(body.get("key", "")))
    except KeyError:
        raise ApiError("config not found", 404) from None
    return {"ok": started}


def api_pin(body: dict) -> dict:
    with STATE_LOCK:
        keys = set(keys_from_body(body))
        found = [
            config for config in configs if config.key in keys
        ]
        if not found:
            raise ApiError("config not found", 404)
        pinned = body.get("pinned")
        for config in found:
            config.pinned = (
                bool(pinned) if pinned is not None
                else not config.pinned
            )
        bump_rev()
        return {
            "ok": True,
            "count": len(found),
            "pinned": found[0].pinned,
        }


def api_remove(body: dict) -> dict:
    keys = keys_from_body(body)
    removed = sum(remove_config(key, block=False) for key in keys)
    if not removed:
        raise ApiError("config not found", 404)
    return {"ok": True, "count": removed}


def api_block(body: dict) -> dict:
    keys = keys_from_body(body)
    removed = sum(remove_config(key, block=True) for key in keys)
    if not removed:
        raise ApiError("config not found", 404)
    return {"ok": True, "count": removed}


def api_refresh(_body: dict) -> dict:
    return {"ok": request_refresh(clear=False)}


def api_clear_refresh(_body: dict) -> dict:
    return {"ok": request_refresh(clear=True)}


def api_cancel_refresh(_body: dict) -> dict:
    return {"ok": cancel_refresh()}


def api_clear_failing(_body: dict) -> dict:
    return {"ok": True, "removed": clear_failing_configs()}


def api_auto_select(body: dict) -> dict:
    global auto_select
    with STATE_LOCK:
        auto_select = bool(body.get("value"))
        bump_rev()
    return {"ok": True}


def api_quit(_body: dict) -> dict:
    LOG.info("quit requested from the control panel")
    threading.Timer(0.3, request_stop).start()
    return {"ok": True}


def api_unblock(body: dict) -> dict:
    with STATE_LOCK:
        if body.get("all"):
            blocked_configs.clear()
        else:
            key = str(body.get("key", ""))
            blocked_configs[:] = [b for b in blocked_configs if b.key != key]
        bump_rev()
    return {"ok": True}


def api_check(body: dict) -> dict:
    """check (and maybe speed test) selected configs in the background."""
    wanted = set(keys_from_body(body))
    with STATE_LOCK:
        found = [
            config.key for config in configs if config.key in wanted
        ]
        if not found:
            raise ApiError("config not found", 404)
    with_speed = bool(body.get("speed"))
    target = manual_check_many if len(found) > 1 else manual_check
    if len(found) > 1:
        args = (found, with_speed)
    else:
        args = (found[0], with_speed)
    threading.Thread(
        target=target, args=args, daemon=True
    ).start()
    return {"ok": True, "count": len(found)}


def api_search(body: dict) -> dict:
    """regex search for the panel, using the same engine as the filters.

    matches the pattern anywhere in the name or the share link and returns
    the keys of the matching configs (scope "configs") or local configs
    (scope "local").
    """
    try:
        pattern = compile_regex(str(body.get("pattern", "")))
    except re.error as error:
        return {"ok": False, "error": f"invalid regular expression: {error}"}
    if body.get("scope") == "local":
        items = [
            (row["key"], row["name"], row["share_link"])
            for row in local_entries()
        ]
    else:
        with STATE_LOCK:
            items = [
                (item.key, item.name, item.share_link) for item in configs
            ]
    # matched outside the lock, a slow pattern must not block the state
    keys = [
        key
        for key, name, link in items
        if pattern.search(name) or pattern.search(link)
    ]
    return {"ok": True, "keys": keys}


def api_local_list(_query: dict) -> dict:
    return {"configs": local_entries()}


def api_local_add(body: dict) -> dict:
    links = extract_share_links(str(body.get("text", "")))
    if not links:
        raise ApiError("no valid share links found")
    try:
        added = local_add(links)
    except OSError as error:
        raise ApiError(f"cannot write local-configs.txt: {error}") from error
    _, _, filtered = add_links(links)
    return {
        "ok": True,
        "found": len(links),
        "added": added,
        "filtered": filtered,
    }


def api_local_remove(body: dict) -> dict:
    try:
        removed = local_remove(set(keys_from_body(body)))
    except OSError as error:
        raise ApiError(f"cannot write local-configs.txt: {error}") from error
    if not removed:
        raise ApiError("config not found in local-configs.txt", 404)
    return {"ok": True, "count": removed}


def api_local_check(body: dict) -> dict:
    """check selected local configs, like api_check does for the list.

    like activate_local, a local config that is missing from the config
    list joins it first, so that it can be checked.
    """
    wanted = set(keys_from_body(body))
    rows = [row for row in local_entries() if row["key"] in wanted]
    if not rows:
        raise ApiError("config not found in local-configs.txt", 404)
    with STATE_LOCK:
        added = False
        for row in rows:
            config = make_config(row["share_link"])
            if config is not None and find_config(config.key) is None:
                configs.append(config)
                added = True
        if added:
            bump_rev()
    return api_check(body)


def api_local_activate(body: dict) -> dict:
    try:
        return {"ok": activate_local(str(body.get("key", "")))}
    except KeyError:
        raise ApiError("config not found", 404) from None


def api_local_from_configs(body: dict) -> dict:
    """copy working (or all) configs into local-configs.txt."""
    everything = body.get("mode") == "all"
    with STATE_LOCK:
        links = [
            item.share_link
            for item in configs
            if everything or (item.checked and item.check_time < 999.0)
        ]
    try:
        added = local_add(links)
    except OSError as error:
        raise ApiError(f"cannot write local-configs.txt: {error}") from error
    return {"ok": True, "added": added, "total": len(links)}


def api_readme(_query: dict) -> dict:
    """the text of README.md next to the script, for the readme page."""
    try:
        with open(README_PATH, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        raise ApiError("README.md not found next to v2tired.py", 404) from None
    return {"name": os.path.basename(README_PATH), "text": text}


def api_settings_get(_query: dict) -> dict:
    try:
        with open(CONFIG_PATH, encoding="utf-8") as handle:
            config_text = handle.read()
    except OSError:
        config_text = DEFAULT_CONFIG_TEXT
    with STATE_LOCK:
        return {
            "config_toml": config_text,
            "config_name": os.path.basename(CONFIG_PATH),
            "version": VERSION,
            "blocked": [
                {"key": b.key, "name": b.name, "share_link": b.share_link}
                for b in blocked_configs
            ],
        }


def make_panel_server(cfg: Settings) -> http.server.ThreadingHTTPServer:
    """create (and bind) the control panel server."""

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        address_family = (
            socket.AF_INET6 if ":" in cfg.panel_host else socket.AF_INET
        )

    return Server((cfg.panel_host, cfg.panel_port), PanelHandler)


def apply_settings(new: Settings, new_server: Any, current_token: str) -> str:
    """switch to new settings, restarting what needs restarting."""
    global settings, panel_server
    with STATE_LOCK:
        old = settings
        advance_all_check_windows(old)
        settings = new
        for config in configs:
            if new.n_recorded_windows:
                del config.recent_checks[:-new.n_recorded_windows]
            else:
                config.recent_checks.clear()
        prune_failed_configs(new)
        bump_rev()
    notes: list = []

    # new password: everybody except the saving browser must log in again
    if new.panel_password != old.panel_password:
        with SESSIONS_LOCK:
            sessions.clear()
            if current_token and new.panel_password:
                sessions[current_token] = time.monotonic()

    # proxy settings changed: restart xray
    proxy_changed = (
        new.socks_host, new.socks_port, new.socks_username,
        new.socks_password, new.direct_domains, new.direct_ips,
        new.blocked_domains, new.blocked_ips,
        new.xray,
    ) != (
        old.socks_host, old.socks_port, old.socks_username,
        old.socks_password, old.direct_domains, old.direct_ips,
        old.blocked_domains, old.blocked_ips,
        old.xray,
    )
    if proxy_changed and not restart_main_xray():
        notes.append("xray could not restart, check the logs")

    # new listen address: serve there and retire the old server
    if new_server is not None:
        retired = panel_server
        panel_server = new_server
        threading.Thread(target=new_server.serve_forever, daemon=True).start()
        if retired is not None:
            threading.Timer(1.0, retired.shutdown).start()
        notes.append(
            f"control panel moved to {new.panel_host}:{new.panel_port}"
        )
    WAKE.set()  # let the scheduler re-read the refresh interval
    return "; ".join(notes)


def api_settings_config(body: dict, token: str) -> dict:
    """validate and apply a new config.toml text."""
    text = str(body.get("text", ""))
    try:
        new = parse_settings_text(text)
    except ConfigError as error:
        raise ApiError(str(error)) from error
    new_server = None
    old = settings
    if (new.panel_host, new.panel_port) != (old.panel_host, old.panel_port):
        try:
            new_server = make_panel_server(new)
        except OSError as error:
            raise ApiError(
                f"cannot listen on the new panel address: {error}"
            ) from error
    try:
        write_text_atomic(CONFIG_PATH, text)
    except OSError as error:
        raise ApiError(f"cannot write config.toml: {error}") from error
    note = apply_settings(new, new_server, token)
    return {"ok": True, "note": note}


GET_ROUTES: dict = {
    "/api/status": api_status,
    "/api/configs": api_configs,
    "/api/logs": api_logs,
    "/api/settings": api_settings_get,
    "/api/local": api_local_list,
    "/api/readme": api_readme,
}
POST_ROUTES: dict = {
    "/api/activate": api_activate,
    "/api/pin": api_pin,
    "/api/remove": api_remove,
    "/api/block": api_block,
    "/api/refresh": api_refresh,
    "/api/clear_refresh": api_clear_refresh,
    "/api/cancel_refresh": api_cancel_refresh,
    "/api/clear_failing": api_clear_failing,
    "/api/auto_select": api_auto_select,
    "/api/quit": api_quit,
    "/api/unblock": api_unblock,
    "/api/check": api_check,
    "/api/search": api_search,
    "/api/local/add": api_local_add,
    "/api/local/remove": api_local_remove,
    "/api/local/check": api_local_check,
    "/api/local/activate": api_local_activate,
    "/api/local/from_configs": api_local_from_configs,
}


class PanelHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, format: str, *args: Any) -> None:
        LOG.debug("panel: " + format, *args)

    # helpers
    def send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        cookie: str = "",
        cache: str = "no-store",
        locked_down: bool = False,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", cache)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if cookie:
                self.send_header("Set-Cookie", cookie)
            if locked_down:
                # a file opened on its own (e.g. an svg) must not run code
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; sandbox",
                )
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # the client disconnected before the response was sent
            return

    def send_json(self, status: int, data: dict, cookie: str = "") -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_bytes(status, body, "application/json", cookie)

    def send_font(self, relative: str) -> None:
        """serve one of the known font files (whitelist, no traversal)."""
        if relative not in FONT_FILES or not relative.endswith(".ttf"):
            self.send_json(404, {"error": "not found"})
            return
        try:
            path = os.path.join(FONTS_DIR, *relative.split("/"))
            with open(path, "rb") as handle:
                body = handle.read()
        except OSError:
            self.send_json(404, {"error": "font not available"})
            return
        self.send_bytes(
            200, body, "font/ttf", cache="public, max-age=86400"
        )

    def send_readme_file(self, relative: str) -> None:
        """serve an image of the readme page (whitelist, no traversal)."""
        name = urllib.parse.unquote(relative)
        kind = README_IMAGE_TYPES.get(os.path.splitext(name)[1].lower())
        try:
            root = os.path.realpath(SCRIPT_DIR)
            path = os.path.realpath(os.path.join(root, *name.split("/")))
            inside = os.path.commonpath([root, path]) == root
            if kind is None or not inside:
                raise OSError("not an image of the script directory")
            with open(path, "rb") as handle:
                body = handle.read()
        except (OSError, ValueError):
            self.send_json(404, {"error": "not found"})
            return
        self.send_bytes(200, body, kind, locked_down=True)

    def session_token(self) -> str:
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == SESSION_COOKIE:
                return value
        return ""

    def is_authorized(self) -> bool:
        if not settings.panel_password:
            return True
        token = self.session_token()
        with SESSIONS_LOCK:
            return bool(token) and token in sessions

    # request handling
    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path in ("/", "/index.html"):
            self.send_bytes(200, INDEX_HTML.encode("utf-8"), "text/html")
            return
        if parsed.path == "/favicon.svg":
            self.send_bytes(
                200,
                FAVICON_SVG.encode("utf-8"),
                "image/svg+xml",
                cache="public, max-age=86400",
            )
            return
        if parsed.path.startswith("/fonts/"):
            self.send_font(parsed.path[len("/fonts/"):])
            return
        if parsed.path.startswith(README_FILES_PREFIX):
            if not self.is_authorized():
                self.send_json(401, {"error": "login required"})
                return
            self.send_readme_file(parsed.path[len(README_FILES_PREFIX):])
            return
        handler = GET_ROUTES.get(parsed.path)
        if handler is None:
            self.send_json(404, {"error": "not found"})
            return
        if not self.is_authorized():
            self.send_json(401, {"error": "login required"})
            return
        query = dict(urllib.parse.parse_qsl(parsed.query))
        try:
            self.send_json(200, handler(query))
        except ApiError as error:
            self.send_json(error.status, {"error": str(error)})
        except Exception:
            LOG.exception("api error on %s", parsed.path)
            self.send_json(500, {"error": "internal error"})

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > 4 * 1024 * 1024:
            # the unread body would corrupt the next keep-alive request
            self.close_connection = True
            status = 400 if length < 0 else 413
            self.send_json(status, {"error": "bad or oversized request"})
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("body must be an object")
        except ValueError:
            self.send_json(400, {"error": "bad json"})
            return

        # login is the only unauthenticated endpoint
        if path == "/api/login":
            self.handle_login(body)
            return
        if not self.is_authorized():
            self.send_json(401, {"error": "login required"})
            return
        try:
            if path == "/api/settings/config":
                result = api_settings_config(body, self.session_token())
            elif path in POST_ROUTES:
                result = POST_ROUTES[path](body)
            else:
                self.send_json(404, {"error": "not found"})
                return
            self.send_json(200, result)
        except ApiError as error:
            self.send_json(error.status, {"error": str(error)})
        except Exception:
            LOG.exception("api error on %s", path)
            self.send_json(500, {"error": "internal error"})

    def handle_login(self, body: dict) -> None:
        expected = settings.panel_password
        given = str(body.get("password", ""))
        if expected and not hmac.compare_digest(
            given.encode("utf-8"), expected.encode("utf-8")
        ):
            time.sleep(0.7)  # slows down password guessing
            self.send_json(401, {"error": "wrong password"})
            return
        token = secrets.token_urlsafe(32)
        with SESSIONS_LOCK:
            sessions[token] = time.monotonic()
            while len(sessions) > MAX_SESSIONS:  # drop the oldest login
                del sessions[next(iter(sessions))]
        cookie = f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict"
        self.send_json(200, {"ok": True}, cookie)


# startup and shutdown

def request_stop() -> None:
    """ask every loop to finish (signal handlers and the quit button)."""
    STOP.set()
    CANCEL_REFRESH.set()
    WAKE.set()
    kill_temporary_processes()


def handle_signal(_signum: int, _frame: Any) -> None:
    if STOP.is_set():
        # second interrupt: leave immediately
        kill_all_processes()
        os._exit(130)
    LOG.info("shutting down (press ctrl+c again to force)")
    # run in a thread: signal handlers must not take locks themselves
    threading.Thread(target=request_stop, daemon=True).start()


def warn_about_exposure(cfg: Settings) -> None:
    """warn when the panel is reachable by others with a weak password."""
    exposed = cfg.panel_host not in ("127.0.0.1", "::1", "localhost")
    if exposed and cfg.panel_password in ("", "admin"):
        LOG.warning(
            "the control panel listens on %s with a default or empty "
            "password, change it in config.toml",
            cfg.panel_host,
        )
    exposed = cfg.socks_host not in ("127.0.0.1", "::1", "localhost")
    if exposed and not cfg.socks_username:
        LOG.warning(
            "the socks proxy listens on %s without authentication",
            cfg.socks_host,
        )


def positive_int(text: str) -> int:
    """argparse type for integers of at least 1."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid integer: {text}") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return value


def build_argument_parser() -> argparse.ArgumentParser:
    """build the command-line parser, including the generated help page."""
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description=(
            "keep a SOCKS proxy running through the best working V2Ray "
            "config. v2tired gathers share links from files and URLs, "
            "checks and scores them, switches configs when needed, and "
            "provides a web control panel."
        ),
        epilog=(
            "IMPORTANT NOTICE: if you want to route this device's traffic through v2tired, "
            "make sure v2tired is excluded and not routed through itself! for "
            "example, use direct connections for 'python', 'python3', 'py', "
            "and 'xray'. on Android, tell your VPN to bypass the Termux app."
        ),
    )
    parser.add_argument(
        "-c",
        "--config",
        metavar="FILE",
        default=CONFIG_PATH,
        help="use FILE instead of the default config.toml",
    )
    parser.add_argument(
        "-l",
        "--log-level",
        metavar="LEVEL",
        choices=list(LOG_LEVELS),
        default="info",
        help="log verbosity: one of error, warn, info, debug (default: info)",
    )
    parser.add_argument(
        "-L",
        "--log-file",
        metavar="FILE",
        default="./log.txt",
        help=("write logs to FILE, or use none to disable file logging "
              "(default: ./log.txt)"),
    )
    parser.add_argument(
        "-m",
        "--log-lines",
        metavar="N",
        type=positive_int,
        default=2048,
        help="keep at most N lines in the log file (default: 2048)",
    )
    parser.add_argument(
        "--update-xray",
        action="store_true",
        help="force download and install the latest Xray release before starting",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    global settings, panel_server, CONFIG_PATH
    args = build_argument_parser().parse_args(argv)
    CONFIG_PATH = os.path.abspath(os.path.expanduser(args.config))
    check_environment()  # step 0
    settings = load_settings_file()  # step 3
    log_file = (
        None if args.log_file.lower() == "none"
        else os.path.abspath(os.path.expanduser(args.log_file))
    )
    setup_logging(args.log_level, log_file, args.log_lines)
    ensure_xray(force=args.update_xray)  # step 1
    ensure_fonts()
    load_state()
    warn_about_exposure(settings)

    # control panel (step 5)
    try:
        panel_server = make_panel_server(settings)
    except OSError as error:
        print(f"{APP_NAME}: cannot start the control panel: {error}")
        return 1
    threading.Thread(target=panel_server.serve_forever, daemon=True).start()
    LOG.info(
        "control panel: http://%s:%d/", settings.panel_host,
        settings.panel_port,
    )

    # background threads, signals, and the xray process of the saved config
    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)
    threading.Thread(target=saver_loop, daemon=True).start()
    threading.Thread(target=monitor_loop, daemon=True).start()
    threading.Thread(target=recheck_loop, daemon=True).start()
    restart_main_xray()

    # step 2: run until stopped
    try:
        scheduler_loop()
    except KeyboardInterrupt:
        request_stop()

    # clean shutdown
    LOG.info("stopping")
    stop_main_xray()
    kill_all_processes()
    flush_state(force=True)
    if panel_server is not None:
        panel_server.shutdown()
    return 0


# the control panel web page (one self-contained document)

FAVICON_SVG: str = """<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="64" height="64" viewBox="0 0 64 64">
  <g id="Layer_1" data-name="Layer 1">
    <rect x="0" y="0" width="64" height="64" fill="#000000"/>
    <circle cx="32" cy="32" r="32" fill="#ffffff"/>
    <circle cx="18" cy="21" r="6" fill="#000000"/>
    <circle cx="46" cy="21" r="6" fill="#000000"/>
    <circle cx="32" cy="49" r="6" fill="#000000"/>
    <polygon points="18,21 46,21 32,49" fill="none" stroke="#000000" stroke-width="3" stroke-miterlimit="10"/>
  </g>
</svg>"""

INDEX_HEAD: str = r"""<!doctype html>
<html lang="en" data-palette="flamingo">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>v2tired</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <style>
    @font-face {
      font-family: "Lato"; font-weight: 400; font-style: normal;
      font-display: swap; src: url("/fonts/Lato/Lato-Regular.ttf");
    }
    @font-face {
      font-family: "Lato"; font-weight: 700; font-style: normal;
      font-display: swap; src: url("/fonts/Lato/Lato-Bold.ttf");
    }
    @font-face {
      font-family: "Space Mono"; font-weight: 400; font-style: normal;
      font-display: swap;
      src: url("/fonts/SpaceMono/SpaceMono-Regular.ttf");
    }
    @font-face {
      font-family: "Space Mono"; font-weight: 700; font-style: normal;
      font-display: swap; src: url("/fonts/SpaceMono/SpaceMono-Bold.ttf");
    }
    :root {
      --sans: "Lato", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      --mono: "Space Mono", ui-monospace, Menlo, Consolas, monospace;
      /* flamingo: light blue (primary) and light pink */
      --paper: #ffe0ec; --card: #fff6fa; --ink: #2a2140; --pop: #a8d8ff;
      --on-pop: #2a2140; --tint: #ffc6dc; --pop2: #1d5ea8; --mute: #7a6a8a;
      --veil: rgba(42, 33, 64, 0.55); --focus: #1d5ea8;
      --shadow-ink: var(--ink);
      --bd: 3px; --shadow: 3px 3px 0 var(--shadow-ink);
    }
    [data-palette="penguin"] {
      --paper: #e6edf3; --card: #f8fafc; --ink: #10151c; --pop: #d96a0b;
      --on-pop: #ffffff; --tint: #cbd6e0; --pop2: #a85d00; --mute: #5a6775;
      --veil: rgba(16, 21, 28, 0.55); --focus: #d96a0b;
    }
    [data-palette="chicken"] {
      --paper: #ffeecb; --card: #fffaf0; --ink: #2b1240; --pop: #ff6a3d;
      --on-pop: #fffaf0; --tint: #ffd9a0; --pop2: #b02e0c; --mute: #75607f;
      --veil: rgba(43, 18, 64, 0.55); --focus: #ff6a3d;
    }
    [data-palette="panda"] {
      --paper: #efefef; --card: #ffffff; --ink: #141414; --pop: #555555;
      --on-pop: #ffffff; --tint: #d6d6d6; --pop2: #333333; --mute: #707070;
      --veil: rgba(20, 20, 20, 0.55); --focus: #8c8c8c;
    }
    [data-palette="raven"] {
      --paper: #000000; --card: #10141d; --ink: #e2e8f0; --pop: #2646eb;
      --on-pop: #ffffff; --tint: #14213b; --pop2: #5b82ff; --mute: #9aa8bb;
      --veil: rgba(0, 0, 0, 0.90); --focus: #5b82ff;
      --shadow-ink: #303030;
    }
    * { box-sizing: border-box; border-radius: 0; }
    html { -webkit-text-size-adjust: 100%; }
    body {
      margin: 0; background: var(--paper); color: var(--ink);
      font: 15px/1.4 var(--sans);
    }
    [hidden] { display: none !important; }
    h1, h2 { margin: 0; font-weight: 700; }
    h1 { font-size: 22px; }
    h2 { font-size: 16px; }
    ::selection { background: var(--pop); color: var(--on-pop); }

    /* buttons */
    .btn {
      font: inherit; font-weight: 700; color: var(--ink);
      background: var(--card); border: var(--bd) solid var(--ink);
      box-shadow: var(--shadow); padding: 4px 12px; min-height: 40px;
      display: inline-flex; align-items: center; justify-content: center;
      gap: 8px; cursor: pointer; user-select: none;
      -webkit-user-select: none; -webkit-touch-callout: none;
      touch-action: manipulation;
    }
    .btn:hover { background: var(--tint); transform: translate(-1px, -1px);
      box-shadow: 4px 4px 0 var(--shadow-ink); }
    .btn:active { background: var(--pop); color: var(--on-pop);
      transform: translate(3px, 3px); box-shadow: 0 0 0 var(--shadow-ink); }
    .btn:focus-visible, summary:focus-visible, .logo:focus-visible {
      outline: 3px solid var(--pop2); outline-offset: 2px; }
    .btn.icon { padding: 0; width: 40px; }
    .btn.on { background: var(--pop); color: var(--on-pop); }
    .btn.wide { width: 100%; }
    .ic { width: 20px; height: 20px; fill: none; stroke: currentColor;
      stroke-width: 2.4; stroke-linecap: square; stroke-linejoin: miter;
      flex: none; }

    /* toolbar */
    #bar {
      position: sticky; top: 0; z-index: 20; display: flex;
      align-items: center; justify-content: space-between;
      padding: 10px 16px; background: var(--pop); color: var(--on-pop);
      border-bottom: var(--bd) solid var(--ink);
    }
    .logo {
      font: inherit; font-family: var(--sans); font-size: 26px;
      font-weight: 700; letter-spacing: -1px; color: inherit;
      background: none; border: 0; padding: 0; cursor: pointer;
      user-select: none; -webkit-user-select: none;
    }
    .logo:hover { text-decoration: underline; text-decoration-thickness: 3px; }
    .logo:active { transform: translateY(2px); }
    .bar-actions { display: flex; gap: 12px; }
    #searchbar {
      display: flex; gap: 12px; padding: 12px 16px; background: var(--tint);
      border-bottom: var(--bd) solid var(--ink);
    }
    input[type=text], input[type=password] {
      font: inherit; flex: 1; min-width: 0; padding: 8px 10px;
      background: var(--card); color: var(--ink);
      border: var(--bd) solid var(--ink);
    }
    input:focus, textarea:focus { outline: none; }
    input[type=text]:focus, input[type=password]:focus,
    textarea.mono:focus { border-color: var(--focus); }
    #strip {
      display: flex; flex-wrap: wrap; gap: 4px 20px; padding: 10px 16px;
      font-weight: 700; border-bottom: var(--bd) solid var(--ink);
      background: var(--card);
    }
    #strip .grow { flex: 1; }
    .strip-link {
      font: inherit; font-weight: 700; color: inherit; background: none;
      border: 0; padding: 0; cursor: pointer; text-align: left;
      text-decoration: underline dotted; text-underline-offset: 3px;
      -webkit-touch-callout: none; user-select: none;
      -webkit-user-select: none;
    }
    .strip-link:hover { background: var(--tint); }
    .strip-link:active { background: var(--pop); color: var(--on-pop); }
    #progress { height: 6px; background: var(--ink); }
    #progress i { display: block; height: 100%; background: var(--pop); }
    main { max-width: 1040px; margin: 0 auto; padding: 18px 16px 80px; }

    /* config table */
    .table-wrap { background: var(--card); border: var(--bd) solid var(--ink);
      box-shadow: var(--shadow); overflow-x: auto; }
    table { width: 100%; border-collapse: separate; border-spacing: 0;
      table-layout: fixed; }
    th {
      text-align: left; padding: 10px 12px; background: var(--ink);
      color: var(--paper); cursor: pointer; user-select: none;
      white-space: nowrap;
    }
    th.plain { cursor: default; }
    th .ic { width: 12px; height: 12px; margin-left: 6px; fill: currentColor;
      stroke: none; }
    td { padding: 8px 12px; border-bottom: 2px solid var(--ink);
      vertical-align: middle; }
    td.num { font-variant-numeric: tabular-nums; white-space: nowrap; }
    .name-cell { display: flex; align-items: flex-start; gap: 7px;
      min-width: 0; }
    .name-cell .clamp { flex: 1; min-width: 0; }
    .pinned-mark { display: inline-flex; flex: 0 0 auto;
      color: currentColor; }
    .pinned-mark .ic { width: 16px; height: 16px; }
    .clamp { overflow: hidden; overflow-wrap: anywhere; display: -webkit-box;
      -webkit-line-clamp: 2; -webkit-box-orient: vertical; }
    tr.active td { background: var(--pop); color: var(--on-pop); }
    tr.selected td { background: var(--tint); }
    tr.active.selected td { background: var(--pop); }
    td.muted > span { opacity: 0.65; }
    th.act-col, td.act-col { position: sticky; right: 0; z-index: 1;
      box-shadow: inset 2px 0 0 var(--ink); }
    td.act-col { background: var(--card); }
    col.w-name { width: auto; }
    col.w-select { width: 42px; }
    col.w-score { width: 84px; } col.w-time { width: 104px; }
    col.w-speed { width: 112px; } col.w-act { width: 282px; }
    col.w-lact { width: 170px; }
    .narrow-only { display: none; }
    .acts { display: inline-flex; gap: 8px; justify-content: flex-end; }
    .act-cell { display: flex; gap: 8px; justify-content: flex-end; }
    .select-col { width: 42px; text-align: center; }
    .nb-check {
      appearance: none; -webkit-appearance: none;
      display: inline-grid; place-content: center;
      width: 22px; height: 22px; margin: 0; padding: 0;
      background: var(--card); color: var(--on-pop);
      border: var(--bd) solid var(--ink);
      box-shadow: 2px 2px 0 var(--shadow-ink);
      cursor: pointer; vertical-align: middle;
    }
    .nb-check::after {
      content: ""; width: 6px; height: 11px;
      border: solid currentColor; border-width: 0 3px 3px 0;
      transform: rotate(45deg) scale(0); opacity: 0;
    }
    .nb-check:checked { background: var(--pop); color: var(--on-pop); }
    .nb-check:checked::after {
      transform: rotate(45deg); opacity: 1; margin-top: -2px;
    }
    .nb-check:indeterminate { background: var(--tint); color: var(--ink); }
    .nb-check:indeterminate::after {
      width: 11px; height: 3px; border: 0; background: currentColor;
      transform: none; opacity: 1; margin: 0;
    }
    .nb-check:hover { transform: translate(-1px, -1px);
      box-shadow: 3px 3px 0 var(--shadow-ink); }
    .nb-check:active { transform: translate(2px, 2px);
      box-shadow: 0 0 0 var(--shadow-ink); }
    .nb-check:focus-visible {
      outline: 3px solid var(--pop2); outline-offset: 2px;
    }
    th .nb-check { box-shadow: 2px 2px 0 var(--pop2); }
    th .nb-check:hover { box-shadow: 3px 3px 0 var(--pop2); }
    th .nb-check:active { box-shadow: 0 0 0 var(--pop2); }
    .selection-bar {
      display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
      margin-bottom: 12px; padding: 8px 10px; background: var(--card);
      border: var(--bd) solid var(--ink); box-shadow: var(--shadow);
    }
    .selection-bar .grow { flex: 1; }
    .acts .btn, .row-more { min-height: 34px; width: 34px; padding: 0;
      border-width: 2px; box-shadow: 2px 2px 0 var(--shadow-ink); }
    .acts .btn:active, .row-more:active { transform: translate(2px, 2px);
      box-shadow: 0 0 0 var(--shadow-ink); }
    .empty { padding: 28px 16px; text-align: center; font-weight: 700; }
    .more { margin-top: 18px; display: flex; justify-content: center; }

    /* menus, tooltips, toasts, dialogs */
    .menu {
      position: fixed; z-index: 60; background: var(--card);
      border: var(--bd) solid var(--ink); box-shadow: var(--shadow);
      min-width: 230px; max-width: calc(100vw - 16px);
    }
    .menu button {
      display: flex; width: 100%; align-items: center; gap: 10px;
      padding: 11px 12px; font: inherit; font-weight: 700; color: var(--ink);
      background: none; border: 0; border-bottom: 2px solid var(--ink);
      text-align: left; cursor: pointer;
    }
    .menu button:last-child { border-bottom: 0; }
    .menu button:hover { background: var(--pop); color: var(--on-pop); }
    .menu button:active { background: var(--ink); color: var(--paper); }
    #tip {
      position: fixed; z-index: 100; pointer-events: none; font-size: 13px;
      font-weight: 700; padding: 4px 8px; background: var(--ink);
      color: var(--paper); max-width: 260px;
    }
    #toasts { position: fixed; z-index: 90; left: 0; right: 0; bottom: 16px;
      display: flex; flex-direction: column; align-items: center; gap: 10px;
      pointer-events: none; padding: 0 12px; }
    .toast {
      pointer-events: auto; display: flex; align-items: center; gap: 12px;
      background: var(--card); border: var(--bd) solid var(--ink);
      box-shadow: var(--shadow); padding: 8px 8px 8px 14px; font-weight: 700;
      max-width: 560px;
    }
    .toast.bad { background: var(--pop); color: var(--on-pop); }
    .toast .btn { color: var(--ink); }
    .overlay { position: fixed; inset: 0; z-index: 70; background: var(--veil);
      display: flex; align-items: center; justify-content: center;
      padding: 14px; }
    .sheet { background: var(--card); border: var(--bd) solid var(--ink);
      box-shadow: 5px 5px 0 var(--shadow-ink); width: 100%; max-width: 760px;
      max-height: 100%; display: flex; flex-direction: column; }
    .sheet-head { display: flex; align-items: center; gap: 12px;
      justify-content: space-between; padding: 10px 12px;
      border-bottom: var(--bd) solid var(--ink); background: var(--pop);
      color: var(--on-pop); }
    .sheet-head .btn { color: var(--ink); }
    .sheet-body { padding: 14px; overflow: auto; display: flex;
      flex-direction: column; gap: 14px; }
    .sheet.tall { height: 100%; max-width: 1000px; }
    pre.logs { margin: 0; padding: 12px; overflow: auto; flex: 1;
      font: 12.5px/1.5 var(--mono); white-space: pre; }
    pre.logs .log-warning { color: chocolate; font-weight: 700; }
    pre.logs .log-error { color: crimson; font-weight: 700; }
    [data-palette="raven"] pre.logs .log-warning { color: darkorange; }
    [data-palette="raven"] pre.logs .log-error { color: indianred; }
    .row { display: flex; gap: 12px; flex-wrap: wrap; }

    /* settings */
    .page-head { display: flex; align-items: center; gap: 14px;
      margin-bottom: 18px; }
    .card { background: var(--card); border: var(--bd) solid var(--ink);
      box-shadow: var(--shadow); padding: 14px; margin: 0 0 22px; }
    .card-head { display: flex; align-items: center;
      justify-content: space-between; gap: 12px; margin-bottom: 12px; }
    .card-tools { display: flex; gap: 10px; }
    .hint { color: var(--mute); font-size: 13px; margin: 0 0 10px; }
    .error { margin-top: 12px; padding: 10px 12px; background: var(--pop);
      color: var(--on-pop); border: var(--bd) solid var(--ink);
      font-weight: 700; overflow-wrap: anywhere; }
    .swatches { display: flex; gap: 12px; flex-wrap: wrap; }
    .swatch { gap: 10px; }
    .swatch i { width: 18px; height: 22px; border: 2px solid var(--ink);
      display: inline-block; }
    .swatch i + i { margin-left: -10px; }
    summary { cursor: pointer; font-weight: 700; padding: 2px 0; }
    .blocked-row { display: flex; align-items: center; gap: 12px;
      justify-content: space-between; padding: 8px 0;
      border-bottom: 2px solid var(--ink); }
    .blocked-row span { overflow-wrap: anywhere; min-width: 0; }
    .local-search { margin-bottom: 12px; display: flex; gap: 12px; }
    input[type=text].bad, input[type=text].bad:focus {
      border-color: var(--pop); }
    textarea.mono, .editor textarea, .editor pre {
      font: 13px/1.5 var(--mono); tab-size: 2; letter-spacing: 0;
      padding: 10px; margin: 0; white-space: pre; border: 0;
    }
    textarea.mono { width: 100%; min-height: 150px; resize: vertical;
      background: var(--card); color: var(--ink);
      border: var(--bd) solid var(--ink); white-space: pre; }
    .editor { position: relative; border: var(--bd) solid var(--ink);
      background: var(--card); height: 360px; overflow: hidden; }
    .editor:focus-within { border-color: var(--focus); }
    .editor pre, .editor textarea { position: absolute; inset: 0;
      width: 100%; height: 100%; overflow: auto; }
    .editor pre { pointer-events: none; overflow: hidden; color: var(--ink); }
    .editor textarea { background: transparent; color: transparent;
      caret-color: var(--ink); resize: none; }
    .tk-c { color: var(--mute); }
    .tk-s { color: var(--pop2); }
    .tk-n { color: var(--pop2); font-weight: 700; }
    .tk-k { font-weight: 700; }
    .tk-h { background: var(--pop); color: var(--on-pop); font-weight: 700; }

    /* markdown (README.md page) */
    .md { overflow-wrap: anywhere; }
    .md > :first-child { margin-top: 0; }
    .md > :last-child { margin-bottom: 0; }
    .md h1, .md h2, .md h3, .md h4, .md h5, .md h6 {
      margin: 1.5em 0 0.6em; line-height: 1.25; scroll-margin-top: 76px; }
    .md h1 { font-size: 26px; padding-bottom: 6px;
      border-bottom: var(--bd) solid var(--ink); }
    .md h2 { font-size: 21px; padding-bottom: 4px;
      border-bottom: 2px solid var(--ink); }
    .md h3 { font-size: 18px; } .md h4 { font-size: 16px; }
    .md h5, .md h6 { font-size: 14px; }
    .md p, .md ul, .md ol, .md pre, .md blockquote, .md .table-wrap,
    .md .md-alert { margin: 0 0 14px; }
    .md ul, .md ol { padding-left: 26px; }
    .md li > ul, .md li > ol { margin: 4px 0 0; }
    .md li + li { margin-top: 4px; }
    .md li.task { list-style: none; margin-left: -26px; }
    .md li.task .nb-check { width: 20px; height: 20px; margin-right: 8px;
      pointer-events: none; }
    .md a { color: var(--pop2); font-weight: 700;
      text-underline-offset: 3px; }
    .md a:hover { background: var(--tint); }
    .md code { font: 0.9em var(--mono); background: var(--tint);
      padding: 1px 5px; }
    .md pre { background: var(--paper); border: 2px solid var(--ink);
      padding: 12px; overflow-x: auto; }
    .md pre code { font: 13px/1.5 var(--mono); background: none; padding: 0;
      overflow-wrap: normal; white-space: pre; }
    .md blockquote { padding: 4px 14px; border-left: 6px solid var(--pop);
      background: var(--paper); }
    .md blockquote > :first-child, .md .md-alert > :nth-child(2) {
      margin-top: 0; }
    .md blockquote > :last-child, .md .md-alert > :last-child {
      margin-bottom: 0; }
    .md .md-alert { padding: 8px 14px; border: 2px solid var(--ink);
      border-left: 8px solid var(--alert, var(--pop2));
      background: var(--paper); }
    .md .md-alert-title { margin: 0 0 6px; font-weight: 700;
      text-transform: uppercase; font-size: 13px; letter-spacing: 0.5px;
      color: var(--alert, var(--pop2)); }
    .md .md-warning { --alert: chocolate; }
    .md .md-caution { --alert: crimson; }
    [data-palette="raven"] .md .md-warning { --alert: darkorange; }
    [data-palette="raven"] .md .md-caution { --alert: indianred; }
    .md hr { border: 0; border-top: var(--bd) solid var(--ink);
      margin: 22px 0; }
    .md img { max-width: 100%; height: auto; }
    .md table { table-layout: auto; width: max-content; min-width: 100%; }
    .md th { cursor: default; white-space: normal; }
    .md tbody tr:last-child td { border-bottom: 0; }

    /* narrow screens */
    @media (max-width: 760px) {
      .acts { display: none; }
      col.w-name { width: 150px; }
      col.w-act { width: 56px; } col.w-score { width: 70px; }
      col.w-lact { width: 56px; } .narrow-only { display: inline-flex; }
      col.w-time { width: 90px; } col.w-speed { width: 96px; }
      td, th { padding: 8px; }
      table.main-table { min-width: 462px; }
      table.main-table.selecting { min-width: 504px; }
    }
    @media (max-width: 560px) {
      .wide-only { display: none !important; }
    }
    @media (prefers-reduced-motion: reduce) { * { transition: none; } }
  </style>
</head>
<body>
<script>
"""

INDEX_JS: str = r"""
"use strict";

// inline icons (square caps, no rounded corners)
const ICONS = {
    copy: '<rect x="8" y="8" width="13" height="13"/><path d="M4 16V4h12"/>',
    toggle_off: '<rect x="2" y="7" width="20" height="10"/>' +
        '<rect x="5" y="10" width="5" height="4" fill="currentColor"/>',
    toggle_on: '<rect x="2" y="7" width="20" height="10"/>' +
        '<rect x="14" y="10" width="5" height="4" fill="currentColor"/>',
    pin: '<path d="M8 3h8l-1 7 4 4H5l4-4z"/><path d="M12 14v7"/>',
    pin_on: '<path d="M8 3h8l-1 7 4 4H5l4-4z" fill="currentColor"/>' +
        '<path d="M12 14v7"/>',
    trash: '<path d="M4 6h16M9 6V3h6v3M6 6l1 15h10l1-15M10 10v7M14 10v7"/>',
    block: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
    search: '<circle cx="10" cy="10" r="6"/><path d="M15 15l6 6"/>',
    dots: '<rect x="10" y="3" width="4" height="4" fill="currentColor"/>' +
        '<rect x="10" y="10" width="4" height="4" fill="currentColor"/>' +
        '<rect x="10" y="17" width="4" height="4" fill="currentColor"/>',
    refresh: '<path d="M20 12a8 8 0 1 1-3-6.2M20 4v5h-5"/>',
    sweep: '<path d="M20 12a8 8 0 1 1-3-6.2M20 4v5h-5"/>' +
        '<path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/>',
    bolt: '<path d="M13 2L5 14h6l-1 8 8-12h-6z"/>',
    sliders: '<path d="M4 7h16M4 17h16"/>' +
        '<rect x="14" y="4" width="4" height="6" fill="currentColor"/>' +
        '<rect x="6" y="14" width="4" height="6" fill="currentColor"/>',
    save: '<path d="M4 4h13l3 3v13H4z"/><path d="M8 4v6h8V4M8 20v-6h8v6"/>',
    x: '<path d="M5 5l14 14M19 5L5 19"/>',
    terminal: '<rect x="3" y="4" width="18" height="16"/>' +
        '<path d="M7 9l3 3-3 3M12 16h5"/>',
    undo: '<path d="M9 14L4 9l5-5M4 9h10a6 6 0 0 1 0 12h-3"/>',
    power: '<path d="M12 3v9M6.5 7a8 8 0 1 0 11 0"/>',
    back: '<path d="M15 5l-7 7 7 7"/>',
    up: '<path d="M6 15l6-7 6 7z"/>',
    down: '<path d="M6 9l6 7 6-7z"/>',
    check: '<path d="M4 12l5 5 11-11"/>',
    select: '<rect x="3" y="3" width="18" height="18"/>' +
        '<path d="M7 12l3 3 7-8"/>',
    plus: '<path d="M12 4v16M4 12h16"/>',
    doc: '<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>'
};

const LOCAL_START_LIMIT = 3;

const S = {
    rev: -1, status: null, configs: [], sort_key: "score", sort_dir: -1,
    query: "", regex: false, regex_hit: null, regex_seq: 0,
    regex_timer: null, search_open: false, view: "table", limit: 100,
    seen_alert: null, boot_id: null, offset_s: 0, polling: false,
    menu_anchor: null,
    log_after: 0, log_timer: null, log_selecting: false, offline: false,
    log_session: 0, log_loading: false,
    local: {
        rows: [], query: "", regex: false, regex_hit: null,
        regex_seq: 0, regex_timer: null, limit: LOCAL_START_LIMIT,
        selected: new Set(), selecting: false
    },
    table_html: null, selected: new Set(), selecting: false
};

const $ = (selector) => document.querySelector(selector);

// the two lists with a selection mode: the configs of the home page and the
// local configs of the settings. both keep their selection in state.selected
// and state.selecting, and share the selection code below. buttons and menu
// items carry data-scope to say which list they belong to.
const SCOPES = {
    main: {
        name: "main", state: S, items: () => S.configs,
        rows: () => visible_configs(), render: () => render_table(),
        check_api: "check", remove_api: "remove", remove_note: "",
        reload: () => {}
    },
    local: {
        name: "local", state: S.local, items: () => S.local.rows,
        rows: () => visible_local(), render: () => render_local(),
        check_api: "local/check", remove_api: "local/remove",
        remove_note: " from local-configs.txt", reload: () => load_local()
    }
};

function scope_of(element) {
    return SCOPES[element.dataset.scope] || SCOPES.main;
}

function esc(text) {
    const map = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;",
        "'": "&#39;"};
    return String(text).replace(/[&<>"']/g, (ch) => map[ch]);
}

function icon(name) {
    return '<svg class="ic" viewBox="0 0 24 24" aria-hidden="true">' +
        ICONS[name] + "</svg>";
}

function btn(action, icon_name, tip, cls, attrs) {
    return '<button class="btn ' + (cls || "") + '" data-action="' + action +
        '" data-tip="' + esc(tip) + '" aria-label="' + esc(tip) + '" ' +
        (attrs || "") + ">" + icon(icon_name) + "</button>";
}

// api helper: json in, json out, login screen on 401
const API_GET_TIMEOUT_MS = 15000;

async function api(path, body) {
    const options = body === undefined ? {} : {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body)
    };

    // a stalled read must not block the polling loops that wait for it
    let timer = null;
    if (body === undefined) {
        const abort = new AbortController();
        options.signal = abort.signal;
        timer = setTimeout(() => abort.abort(), API_GET_TIMEOUT_MS);
    }
    try {
        const response = await fetch("/api/" + path, options);
        if (response.status === 401) {
            show_login();
            throw new Error("auth");
        }
        const data = await response.json();
        if (!response.ok) {
            throw new Error(data.error || "request failed");
        }
        return data;
    } finally {
        clearTimeout(timer);
    }
}

async function act(path, body, done_text) {
    try {
        const data = await api(path, body);
        if (done_text) {
            toast(done_text);
        }
        poll();
        return data;
    } catch (error) {
        if (error.message !== "auth") {
            toast(error.message, {bad: true});
        }
        return null;
    }
}

// toasts
function toast(text, options) {
    const opts = options || {};
    const box = document.createElement("div");
    box.className = "toast" + (opts.bad ? " bad" : "");
    box.innerHTML = "<span>" + esc(text) + "</span>";
    if (opts.action) {
        const action = document.createElement("button");
        action.className = "btn";
        action.textContent = opts.label;
        action.onclick = () => {
            box.remove();
            opts.action();
        };
        box.appendChild(action);
    }
    const close = document.createElement("button");
    close.className = "btn icon";
    close.innerHTML = icon("x");
    close.setAttribute("data-tip", "dismiss");
    close.onclick = () => box.remove();
    box.appendChild(close);
    $("#toasts").appendChild(box);
    setTimeout(() => box.remove(), opts.action ? 12000 : 5000);
}

function handle_alerts(alerts, boot_id) {
    // a new boot id means v2tired restarted and its alert ids start over,
    // so whatever it queued since is new to this page
    if (S.boot_id !== null && boot_id !== S.boot_id) {
        S.seen_alert = 0;
    }
    S.boot_id = boot_id;
    const newest = alerts.length ? alerts[alerts.length - 1].id : 0;
    if (S.seen_alert === null) {
        S.seen_alert = newest;
        return;
    }
    for (const item of alerts) {
        if (item.id <= S.seen_alert) {
            continue;
        }
        if (item.kind === "xray_failed") {
            toast(item.text, {bad: true, action: show_logs,
                label: "show logs"});
        } else if (item.kind === "info") {
            toast(item.text);
        } else {
            toast(item.text, {bad: true});
        }
    }
    S.seen_alert = newest;
}

// clipboard (the async api needs https, so keep a fallback)
async function copy_text(text) {
    try {
        if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(text);
            return true;
        }
    } catch (error) {
        // fall through to the legacy path
    }
    const area = document.createElement("textarea");
    area.value = text;
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try {
        ok = document.execCommand("copy");
    } catch (error) {
        ok = false;
    }
    area.remove();
    return ok;
}

// tooltips: hover on desktop, press and hold on touch screens
let press_timer = null;
let long_pressed = false;

function show_tip(target) {
    const tip = $("#tip");
    tip.textContent = target.dataset.tip;
    tip.hidden = false;
    const box = target.getBoundingClientRect();
    const width = tip.offsetWidth;
    let left = box.left + box.width / 2 - width / 2;
    left = Math.max(6, Math.min(left, window.innerWidth - width - 6));
    let top = box.top - tip.offsetHeight - 8;
    if (top < 6) {
        top = box.bottom + 8;
    }
    tip.style.left = left + "px";
    tip.style.top = top + "px";
}

function hide_tip() {
    $("#tip").hidden = true;
}

document.addEventListener("pointerover", (event) => {
    const target = event.target.closest("[data-tip]");
    if (target && event.pointerType === "mouse") {
        show_tip(target);
    }
});
document.addEventListener("pointerout", (event) => {
    if (event.pointerType === "mouse") {
        hide_tip();
    }
});
document.addEventListener("touchstart", (event) => {
    const target = event.target.closest("[data-tip]");
    if (!target) {
        return;
    }
    long_pressed = false;
    clearTimeout(press_timer);
    press_timer = setTimeout(() => {
        long_pressed = true;
        show_tip(target);
    }, 450);
}, {passive: true});
function end_press() {
    clearTimeout(press_timer);
    if (long_pressed) {
        setTimeout(hide_tip, 1400);
    }
}
document.addEventListener("touchend", end_press);
document.addEventListener("touchcancel", () => {
    clearTimeout(press_timer);
    hide_tip();
});
document.addEventListener("touchmove", () => clearTimeout(press_timer),
    {passive: true});
document.addEventListener("contextmenu", (event) => {
    if (event.target.closest("[data-tip]")) {
        event.preventDefault();
    }
});

// popup menus (icon and text items)
function close_menu() {
    const menu = $("#menu");
    if (menu) {
        menu.remove();
    }
    S.menu_anchor = null;
}

function open_menu(anchor, items) {
    close_menu();
    const menu = document.createElement("div");
    menu.className = "menu";
    menu.id = "menu";
    menu.innerHTML = items.map((item) => {
        return '<button data-action="' + item.action + '" data-key="' +
            esc(item.key || "") + '" data-name="' + esc(item.name || "") +
            '" data-label="' + esc(item.id || "") + '" data-scope="' +
            esc(item.scope || "") + '">' +
            icon(item.icon) + "<span>" + esc(item.label) + "</span></button>";
    }).join("");
    document.body.appendChild(menu);
    const box = anchor.getBoundingClientRect();
    let left = box.right - menu.offsetWidth;
    const limit = window.innerWidth - menu.offsetWidth - 8;
    left = Math.max(8, Math.min(left, limit));
    let top = box.bottom + 8;
    if (top + menu.offsetHeight > window.innerHeight - 8) {
        top = Math.max(8, box.top - menu.offsetHeight - 8);
    }
    menu.style.left = left + "px";
    menu.style.top = top + "px";
    S.menu_anchor = anchor;
}

function fmt_clock(total) {
    const pad = (value) => String(value).padStart(2, "0");
    const hours = Math.floor(total / 3600);
    const minutes = Math.floor((total % 3600) / 60);
    const seconds = total % 60;
    return (hours > 0 ? pad(hours) + ":" : "") + pad(minutes) + ":" +
        pad(seconds);
}

function refresh_label() {
    const status = S.status;
    if (!status) {
        return "refresh";
    }
    if (status.refreshing) {
        const progress = status.total ?
            " " + status.done + "/" + status.total : "";
        return "refreshing: " + status.phase + progress;
    }
    if (!status.last_refresh_ts) {
        return "refresh";
    }
    const now = Date.now() / 1000 + S.offset_s;
    const ago = Math.floor((now - status.last_refresh_ts) / 60);
    const left = Math.max(0, Math.round(status.next_refresh_ts - now));
    return "refresh (" + ago + " m ago, next: " + fmt_clock(left) + ")";
}

function main_menu_items() {
    const items = [];
    if (window.matchMedia("(max-width: 560px)").matches) {
        items.push({action: "toggle-search", icon: "search",
            label: "search"});
    }
    items.push({action: "refresh", icon: "refresh", id: "refresh",
        label: refresh_label()});
    items.push({action: "clear-refresh", icon: "sweep",
        label: "clear and refresh"});
    items.push({action: "clear-failing", icon: "trash",
        label: "clear failing configs"});
    items.push({action: "select-configs", icon: "select",
        label: S.selecting ? "cancel selection" : "select configs"});
    items.push({action: "make-local-working", icon: "check",
        label: "make working configs local"});
    items.push({action: "make-local-all", icon: "save",
        label: "make all configs local"});
    const on = S.status && S.status.auto_select;
    items.push({action: "auto-select", icon: "bolt",
        label: "auto select highest score: " + (on ? "on" : "off")});
    items.push({action: "show-logs", icon: "terminal",
        label: "show logs"});
    items.push({action: "show-readme", icon: "doc",
        label: "show README.md"});
    items.push({action: "settings", icon: "sliders", label: "settings"});
    items.push({action: "quit", icon: "power", label: "shutdown"});
    return items;
}

function selection_menu_items(scope) {
    const items = [
        {action: "check-selected", icon: "check", label: "check selected"},
        {action: "check-speed-selected", icon: "bolt",
            label: "check + speed test selected"},
        {action: "copy-selected", icon: "copy",
            label: "copy selected share links"}
    ];

    // pinning and blocking belong to the config list, not to the file
    const main = scope === SCOPES.main;
    const selected = selected_items(scope);
    const all_pinned = selected.length > 0 &&
        selected.every((item) => item.pinned);
    if (main) {
        items.push({action: all_pinned ? "unpin-selected" : "pin-selected",
            icon: all_pinned ? "pin_on" : "pin",
            label: all_pinned ? "unpin selected" : "pin selected"});
    }
    items.push({action: "remove-selected", icon: "trash",
        label: "remove selected"});
    if (main) {
        items.push({action: "block-selected", icon: "block",
            label: "block selected"});
    }
    return items.map((item) => Object.assign(item, {scope: scope.name}));
}

function row_menu_items(key) {
    const config = S.configs.find((item) => item.key === key);
    const pinned = config && config.pinned;
    const narrow = window.matchMedia("(max-width: 760px)").matches;
    const checks = [
        {action: "check", icon: "check", key: key, label: "check"},
        {action: "check-speed", icon: "bolt", key: key,
            label: "check + speed test"}
    ];
    if (!narrow) {
        return checks;
    }
    return [
        {action: "copy", icon: "copy", key: key, label: "copy share link"},
        {action: "activate", icon: "toggle_on", key: key,
            label: "set as active"},
        {action: "pin", icon: pinned ? "pin_on" : "pin", key: key,
            label: pinned ? "unpin" : "pin"}
    ].concat(checks, [
        {action: "remove", icon: "trash", key: key, label: "remove"},
        {action: "block", icon: "block", key: key,
            label: "block (remove & never add)"}
    ]);
}

function local_menu_items(key) {
    return [
        {action: "local-copy", icon: "copy", key: key,
            label: "copy share link"},
        {action: "local-activate", icon: "toggle_on", key: key,
            label: "set as active"},
        {action: "local-remove", icon: "trash", key: key, label: "remove"}
    ];
}

// modal helpers
function close_overlay() {
    const overlay = $("#overlay");
    if (overlay) {
        overlay.remove();
    }
    if (S.log_timer) {
        clearInterval(S.log_timer);
        S.log_timer = null;
    }
}

function open_overlay(html) {
    close_overlay();
    const overlay = document.createElement("div");
    overlay.className = "overlay";
    overlay.id = "overlay";
    overlay.innerHTML = html;
    document.body.appendChild(overlay);
    return overlay;
}

function confirm_box(text, yes_label, on_yes) {
    const overlay = open_overlay(
        '<div class="sheet" style="max-width:420px">' +
        '<div class="sheet-head"><h2>please confirm</h2></div>' +
        '<div class="sheet-body"><div>' + esc(text) + "</div>" +
        '<div class="row"><button class="btn" id="confirm-yes">' +
        esc(yes_label) + '</button><button class="btn" ' +
        'data-action="close-overlay">cancel</button></div></div></div>');
    overlay.querySelector("#confirm-yes").onclick = () => {
        close_overlay();
        on_yes();
    };
}

function input_box(title, label, initial, ok_label, on_ok) {
    const overlay = open_overlay(
        '<div class="sheet" style="max-width:420px">' +
        '<div class="sheet-head"><h2>' + esc(title) + "</h2></div>" +
        '<div class="sheet-body"><div>' + esc(label) + "</div>" +
        '<input type="text" id="input-value" inputmode="decimal" ' +
        'autocomplete="off" value="' + esc(initial) + '">' +
        '<div class="row"><button class="btn" id="input-ok">' +
        esc(ok_label) + '</button><button class="btn" ' +
        'data-action="close-overlay">cancel</button></div></div></div>');
    const input = overlay.querySelector("#input-value");
    const submit = () => {
        const value = input.value.trim();
        if (value === "" || !Number.isFinite(Number(value))) {
            toast("enter a number", {bad: true});
            return;
        }
        close_overlay();
        on_ok(Number(value));
    };
    overlay.querySelector("#input-ok").onclick = submit;
    input.onkeydown = (event) => {
        if (event.key === "Enter") {
            submit();
        }
    };
    input.focus();
    input.select();
}

function show_refresh_dialog() {
    const status = S.status;
    const progress = status.total ?
        " (" + status.done + "/" + status.total + ")" : "";
    const overlay = open_overlay(
        '<div class="sheet" style="max-width:460px">' +
        '<div class="sheet-head"><h2>refresh is running</h2></div>' +
        '<div class="sheet-body"><div>' + esc(status.phase) + progress +
        ". cancel it, or let it continue?</div>" +
        '<div class="row"><button class="btn" id="cancel-refresh">' +
        'cancel refresh</button><button class="btn" ' +
        'data-action="close-overlay">let it continue</button></div>' +
        "</div></div>");
    overlay.querySelector("#cancel-refresh").onclick = async () => {
        close_overlay();
        const data = await act("cancel_refresh", {});
        if (data) {
            toast(data.ok ? "cancelling the refresh" :
                "the refresh had already finished");
        }
    };
}

function show_login() {
    if ($("#login")) {
        return;
    }
    const overlay = open_overlay(
        '<div class="sheet" id="login" style="max-width:380px">' +
        '<div class="sheet-head"><h2>v2tired</h2></div>' +
        '<div class="sheet-body"><div>enter the control panel password</div>' +
        '<input type="password" id="login-pass" ' +
        'autocomplete="current-password">' +
        '<div id="login-error" class="error" hidden></div>' +
        '<button class="btn" id="login-go">log in</button></div></div>');
    const input = overlay.querySelector("#login-pass");
    const submit = async () => {
        try {
            const response = await fetch("/api/login", {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({password: input.value})
            });
            if (response.ok) {
                close_overlay();
                S.rev = -1;
                poll();
                return;
            }
            const error = $("#login-error");
            error.textContent = "wrong password";
            error.hidden = false;
        } catch (error) {
            toast("cannot reach the server", {bad: true});
        }
    };
    overlay.querySelector("#login-go").onclick = submit;
    input.onkeydown = (event) => {
        if (event.key === "Enter") {
            submit();
        }
    };
    input.focus();
}

// logs
function log_line_html(line) {
    const match = new RegExp(
        "^(\\d{4}-\\d{2}-\\d{2}  " +
        "\\d{2}:\\d{2}:\\d{2} [+-]\\d{4}  )" +
        "(WARN|ERROR)(\\s+.*)$"
    ).exec(line);
    if (!match) {
        return esc(line);
    }
    const level = match[2] === "WARN" ? "warning" : "error";
    return '<span class="log-' + level + '">' + esc(line) + "</span>";
}

function logs_are_selected() {
    const pre = $("#logs");
    if (!pre) {
        return false;
    }
    if (S.log_selecting) {
        return true;
    }
    const selection = window.getSelection();
    return Boolean(selection && !selection.isCollapsed &&
        pre.contains(selection.anchorNode));
}

async function load_logs() {
    // one request at a time: on a slow connection overlapping requests ask
    // for the same lines and each one would append them again
    if (S.log_loading || logs_are_selected()) {
        return;
    }
    const session = S.log_session;
    S.log_loading = true;
    try {
        const data = await api("logs?after=" + S.log_after);
        const pre = $("#logs");

        // drop an answer meant for a logs window that was closed or reopened
        if (!pre || session !== S.log_session) {
            return;
        }
        if (data.last < S.log_after) {
            // v2tired restarted and numbers its log lines from 1 again
            pre.textContent = "";
            S.log_after = 0;
            return;
        }
        if (data.lines.length) {
            const stick = pre.scrollHeight - pre.scrollTop -
                pre.clientHeight < 40;
            pre.innerHTML += data.lines.map(log_line_html).join("\n") +
                "\n";
            if (pre.textContent.length > 400000) {
                pre.innerHTML = pre.textContent.slice(-300000)
                    .split("\n").map(log_line_html).join("\n");
            }
            if (stick) {
                pre.scrollTop = pre.scrollHeight;
            }
        }
        S.log_after = data.last;
    } catch (error) {
        // the login screen handles auth errors
    } finally {
        // a window that was reopened meanwhile owns the flag now
        if (session === S.log_session) {
            S.log_loading = false;
        }
    }
}

function show_logs() {
    S.log_session += 1;
    S.log_loading = false;
    S.log_after = 0;
    S.log_selecting = false;
    const overlay = open_overlay(
        '<div class="sheet tall"><div class="sheet-head"><h2>logs</h2>' +
        btn("close-overlay", "x", "close") + '</div>' +
        '<pre class="logs" id="logs"></pre></div>');
    overlay.addEventListener("click", (event) => {
        if (event.target === overlay) {
            close_overlay();
        }
    });
    const pre = $("#logs");
    pre.addEventListener("pointerdown", () => {
        S.log_selecting = true;
        window.addEventListener("pointerup", () => {
            S.log_selecting = false;
        }, {once: true});
    });
    load_logs();
    S.log_timer = setInterval(load_logs, 1000);
}

// config table
function fmt_time(config) {
    if (!config.checked) {
        return "N/A";
    }
    if (config.check_time >= 999) {
        return "failed";
    }
    return Math.round(config.check_time * 1000) + " ms";
}

function speed_status(config) {
    const check_failed = config.checked && config.check_time >= 999;
    const speed_failed = config.speed_test_attempted &&
        !config.speed_test_passed;
    if (check_failed || speed_failed) {
        return "failed";
    }
    if (!config.speed_test_attempted || !(config.speed > 0)) {
        return "na";
    }
    return "ok";
}

function fmt_speed(config) {
    const state = speed_status(config);
    if (state === "failed") {
        return "failed";
    }
    if (state === "na") {
        return "N/A";
    }
    const units = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"];
    let value = config.speed;
    let index = 0;
    while (value >= 1024 && index < units.length - 1) {
        value /= 1024;
        index++;
    }
    return value.toFixed(2) + " " + units[index];
}

function sort_value(config) {
    if (S.sort_key === "speed") {
        const state = speed_status(config);
        if (state === "ok") {
            return config.speed;
        }
        return state === "na" ? 0 : -1;
    }
    if (S.sort_key === "name") {
        return config.name.toLowerCase();
    }
    if (S.sort_key === "time") {
        return config.checked ? config.check_time : 1e9;
    }
    return config.score;
}

// builds the search test for a config row (name or share link). plain
// mode is a case-insensitive substring search. regex mode is evaluated by
// the server (api_search) with the same engine as the filters in
// config.toml, and the rows it returned are shown. state is S or S.local.
function make_matcher(state) {
    const text = state.regex ? state.query : state.query.trim();
    if (!text) {
        return {test: () => true, error: ""};
    }
    if (state.regex) {
        const hit = state.regex_hit;
        if (!hit) {
            return {test: () => true, error: ""};  // first answer pending
        }
        // while a newer answer is on its way, keep showing the last one
        return {
            test: (item) => !hit.error && hit.keys.has(item.key),
            error: hit.error
        };
    }
    const lowered = text.toLowerCase();
    return {
        test: (item) => item.name.toLowerCase().includes(lowered) ||
            item.share_link.toLowerCase().includes(lowered),
        error: ""
    };
}

// asks the server which rows match the regex of state (S or S.local)
async function run_regex(state, scope) {
    const seq = ++state.regex_seq;
    if (!state.regex || !state.query) {
        state.regex_hit = null;
        return;
    }
    const query = state.query;
    let data = null;
    try {
        data = await api("search", {pattern: query, scope: scope});
    } catch (error) {
        return;
    }
    if (seq !== state.regex_seq) {
        return;  // a newer search replaced this one
    }
    state.regex_hit = {
        query: query, error: data.error || "", keys: new Set(data.keys || [])
    };
    if (scope === "local") {
        render_local();
    } else {
        render_table();
    }
}

// waits for a pause in typing before asking the server
function schedule_regex(state, scope) {
    clearTimeout(state.regex_timer);
    state.regex_timer = setTimeout(() => run_regex(state, scope), 150);
}

function set_regex_button(button, enabled) {
    button.classList.toggle("on", enabled);
    button.setAttribute("aria-pressed", enabled ? "true" : "false");
}

function regex_button_html(action, enabled) {
    return '<button class="btn icon' + (enabled ? " on" : "") +
        '" data-action="' + action + '" data-tip="regex search" ' +
        'aria-label="regex search" aria-pressed="' + enabled + '">.*' +
        "</button>";
}

function visible_configs() {
    const matcher = make_matcher(S);
    const search_box = $("#search");
    if (search_box) {
        search_box.classList.toggle("bad", !!matcher.error);
        search_box.title = matcher.error;
    }
    let rows = S.configs.filter(matcher.test);
    const direction = S.sort_dir;
    const active_key = S.status && S.status.active_key;
    return rows.map((item, index) => [item, index]).sort((a, b) => {
        const left_active = a[0].key === active_key;
        const right_active = b[0].key === active_key;
        if (left_active !== right_active) {
            return left_active ? -1 : 1;
        }

        // selected configs stay on top until they get unselected
        const left_selected = S.selected.has(a[0].key);
        const right_selected = S.selected.has(b[0].key);
        if (left_selected !== right_selected) {
            return left_selected ? -1 : 1;
        }
        if (a[0].pinned !== b[0].pinned) {
            return a[0].pinned ? -1 : 1;
        }
        const left = sort_value(a[0]);
        const right = sort_value(b[0]);
        if (left < right) {
            return -direction;
        }
        if (left > right) {
            return direction;
        }
        return a[1] - b[1];
    }).map((pair) => pair[0]);
}

function selected_items(scope) {
    return scope.items().filter((item) => scope.state.selected.has(item.key));
}

function selected_keys(scope) {
    return Array.from(scope.state.selected);
}

// selects or unselects keys, and leaves the selection mode when none is left
function set_selected(state, keys, on) {
    keys.forEach((key) => {
        if (on) {
            state.selected.add(key);
        } else {
            state.selected.delete(key);
        }
    });
    if (!state.selected.size) {
        state.selecting = false;
    }
}

// forgets selected keys that are gone from items (after a reload)
function prune_selection(state, items) {
    const had_selected = state.selected.size > 0;
    const keys = new Set(items.map((item) => item.key));
    state.selected = new Set(
        Array.from(state.selected).filter((key) => keys.has(key))
    );
    if (had_selected && !state.selected.size) {
        state.selecting = false;
    }
}

function selection_bar_html(scope, rows) {
    const state = scope.state;
    const count = state.selected.size;
    if (!state.selecting || !count) {
        return "";
    }
    const all_shown = rows.length > 0 &&
        rows.every((item) => state.selected.has(item.key));
    const attrs = 'data-scope="' + scope.name + '"';
    return '<div class="selection-bar"><span><b>' + count +
        "</b> selected</span>" +
        '<span class="grow"></span>' +
        btn("selection-menu", "dots", "selected actions", "", attrs) +
        '<button class="btn" data-action="select-visible" ' + attrs + ">" +
        (all_shown ? "unselect all matching" : "select all matching") +
        "</button>" +
        btn("clear-selection", "x", "clear selection", "icon", attrs) +
        "</div>";
}

// the checkbox cell of a row and the select-all cell of the table head
function select_cell_html(scope, key) {
    return '<td class="select-col"><input type="checkbox" ' +
        'class="nb-check" data-action="select-row" data-scope="' +
        scope.name + '" data-key="' + esc(key) + '" ' +
        (scope.state.selected.has(key) ? "checked " : "") +
        'aria-label="select config"></td>';
}

function select_head_html(scope, rows) {
    const all_selected = rows.length > 0 &&
        rows.every((item) => scope.state.selected.has(item.key));
    return '<th class="plain select-col"><input type="checkbox" ' +
        'class="nb-check" data-action="select-visible" data-scope="' +
        scope.name + '" ' + (all_selected ? "checked " : "") +
        'aria-label="select all shown"></th>';
}

// the select-all checkbox shows a dash when only some rows are selected
function mark_partial_selection(scope, container, rows) {
    const box = container.querySelector("input[data-action=select-visible]");
    if (box) {
        const picked = rows.filter((item) =>
            scope.state.selected.has(item.key)).length;
        box.indeterminate = picked > 0 && picked < rows.length;
    }
}

function row_html(config) {
    const active = S.status && config.key === S.status.active_key;
    const selected = S.selected.has(config.key);
    const pinned = config.pinned;
    const time = fmt_time(config);
    const speed = fmt_speed(config);
    const speed_state = speed_status(config);
    const classes = [
        active ? "active" : "",
        selected ? "selected" : ""
    ].filter(Boolean).join(" ");
    return '<tr data-key="' + esc(config.key) + '"' +
        (classes ? ' class="' + classes + '"' : "") + ">" +
        (S.selecting ? select_cell_html(SCOPES.main, config.key) : "") +
        "<td>" +
        '<div class="name-cell">' +
        (pinned ? '<span class="pinned-mark" aria-label="pinned">' +
            icon("pin") + "</span>" : "") +
        '<div class="clamp">' + esc(config.name) +
        "</div></div></td>" +
        '<td class="num">' + config.score.toFixed(2) + "</td>" +
        '<td class="num' + (config.checked ? "" : " muted") + '">' +
        '<span>' + time + "</span></td>" +
        '<td class="num' + (speed_state === "na" ? " muted" : "") + '">' +
        '<span>' + speed + "</span></td>" +
        '<td class="act-col"><div class="act-cell"><div class="acts">' +
        btn("copy", "copy", "copy share link") +
        btn("activate", active ? "toggle_on" : "toggle_off",
            active ? "active" : "set as active", active ? "on" : "") +
        btn("pin", pinned ? "pin_on" : "pin",
            pinned ? "unpin" : "pin",
        pinned ? "on" : "") +
        btn("remove", "trash", "remove") +
        btn("block", "block", "block: remove & never add") +
        "</div>" + btn("row-menu", "dots", "more actions", "row-more") +
        "</div></td></tr>";
}

function head_html(key, label, cls) {
    const arrow = S.sort_key === key ?
        icon(S.sort_dir < 0 ? "down" : "up") : "";
    return '<th class="' + (cls || "") + '" data-action="sort" ' +
        'data-name="' + key + '">' + label + arrow + "</th>";
}

function render_table() {
    if (S.view !== "table") {
        return;
    }
    const rows = visible_configs();
    const shown = rows.slice(0, S.limit);
    let html = selection_bar_html(SCOPES.main, rows);
    if (!rows.length) {
        html += '<div class="empty">' + (S.configs.length ?
            (make_matcher(S).error || "no configs match your search") :
            "no configs yet. add share links to your sources, then refresh") +
            "</div>";
    } else {
        html += '<div class="table-wrap"><table class="main-table' +
            (S.selecting ? " selecting" : "") + '">' +
            "<colgroup>" +
            (S.selecting ? '<col class="w-select">' : "") +
            '<col class="w-name"><col class="w-score">' +
            '<col class="w-time"><col class="w-speed">' +
            '<col class="w-act"></colgroup>' +
            "<thead><tr>" +
            (S.selecting ? select_head_html(SCOPES.main, rows) : "") +
            head_html("name", "name") + head_html("score", "score") +
            head_html("time", "check time") + head_html("speed", "speed") +
            '<th class="plain act-col"></th></tr></thead><tbody>' +
            shown.map(row_html).join("") + "</tbody></table></div>";
        if (rows.length > shown.length) {
            html += '<div class="more"><button class="btn" ' +
                'data-action="more">show more (' +
                (rows.length - shown.length) + " left)</button></div>";
        }
    }
    // keep the horizontal scroll position and skip identical renders
    const previous = $("#view .table-wrap");
    if (previous && html === S.table_html) {
        return;
    }
    const scroll_left = previous ? previous.scrollLeft : 0;
    $("#view").innerHTML = html;
    S.table_html = html;
    mark_partial_selection(SCOPES.main, $("#view"), rows);
    const wrap = $("#view .table-wrap");
    if (wrap && scroll_left) {
        wrap.scrollLeft = scroll_left;
    }
}

function render_strip() {
    const status = S.status;
    if (!status) {
        return;
    }
    const name = status.active_name || "none";
    let right = status.count + " configs";
    if (status.refreshing) {
        right = status.phase + (status.total ?
            " " + status.done + "/" + status.total : "");
    }
    const down = status.active_name && !status.xray_running;
    const percent = status.refreshing && status.total ?
        Math.round(100 * status.done / status.total) : 0;
    $("#strip").innerHTML = '<span>active: ' + esc(name) +
        (down ? " (xray stopped)" : "") + "</span>" +
        '<button class="strip-link" data-action="copy-socks" ' +
        'data-tip="copy socks share link">socks: ' +
        esc(status.socks_addr) + '</button><span class="grow"></span><span>' +
        esc(right) + "</span>";
    $("#progress").style.display = status.refreshing ? "block" : "none";
    $("#progress i").style.width = percent + "%";
    const item = document.querySelector('#menu [data-label="refresh"] span');
    if (item) {
        item.textContent = refresh_label();
    }
}

// polling
async function poll() {
    if (S.polling) {
        return;
    }
    S.polling = true;
    try {
        const status = await api("status");
        S.offset_s = status.now - Date.now() / 1000;
        S.status = status;
        S.offline = false;
        handle_alerts(status.alerts, status.boot_id);
        if (status.rev !== S.rev) {
            const data = await api("configs");
            S.configs = data.configs;
            S.rev = data.rev;
            prune_selection(S, S.configs);
            render_table();
            if (S.regex && S.query) {
                run_regex(S, "configs");  // new configs may match
            }
        }
        render_strip();
    } catch (error) {
        if (error.message !== "auth" && !S.offline) {
            S.offline = true;
            toast("connection lost, retrying", {bad: true});
        }
    } finally {
        S.polling = false;
    }
}

// toml syntax highlighting for the settings editor
const TOML_TOKENS = new RegExp(
    '("(?:[^"\\\\\\n]|\\\\.)*"?|\'[^\'\\n]*\'?)' +   // 1 string
    "|(#.*)" +                                        // 2 comment
    "|(^[ \\t]*\\[\\[?[^\\]\\n]*\\]?\\]?)" +          // 3 section header
    "|(^[ \\t]*[A-Za-z0-9_.-]+(?=[ \\t]*=))" +        // 4 key
    "|(\\b(?:true|false)\\b|-?\\b\\d[\\d_]*(?:\\.\\d+)?(?:[eE][+-]?\\d+)?\\b)",
    "gm");

function highlight_toml(text) {
    let out = "";
    let last = 0;
    TOML_TOKENS.lastIndex = 0;
    let match;
    while ((match = TOML_TOKENS.exec(text)) !== null) {
        if (match[0] === "") {
            TOML_TOKENS.lastIndex++;
            continue;
        }
        const classes = [null, "tk-s", "tk-c", "tk-h", "tk-k", "tk-n"];
        let which = 1;
        while (match[which] === undefined) {
            which++;
        }
        out += esc(text.slice(last, match.index));
        out += '<span class="' + classes[which] + '">' + esc(match[0]) +
            "</span>";
        last = match.index + match[0].length;
    }
    return out + esc(text.slice(last)) + "\n ";
}

function setup_editor() {
    const area = $("#cfg-text");
    const pre = $("#cfg-hl");
    const sync = () => {
        pre.scrollTop = area.scrollTop;
        pre.scrollLeft = area.scrollLeft;
    };
    area.addEventListener("input", () => {
        pre.innerHTML = highlight_toml(area.value);
        sync();
    });
    area.addEventListener("scroll", sync);
    pre.innerHTML = highlight_toml(area.value);
}

// settings page
function blocked_html(blocked) {
    if (!blocked.length) {
        return '<p class="hint">no blocked configs</p>';
    }
    return blocked.map((item) =>
        '<div class="blocked-row"><span>' + esc(item.name) + "</span>" +
        btn("unblock", "undo", "unblock", "", 'data-key="' +
            esc(item.key) + '"') + "</div>").join("") +
        '<p><button class="btn" data-action="unblock-all">' +
        icon("undo") + "unblock all</button></p>";
}

async function show_settings() {
    let data;
    try {
        data = await api("settings");
    } catch (error) {
        return;
    }
    S.view = "settings";
    S.table_html = null;
    location.hash = "settings";
    window.scrollTo(0, 0);
    const palette = document.documentElement.dataset.palette;
    const swatch = (name, main, paper) =>
        '<button class="btn swatch' + (palette === name ? " on" : "") +
        '" data-action="palette" data-name="' + name + '"><i style="' +
        'background:' + main + '"></i><i style="background:' + paper +
        '"></i>' + name + "</button>";
    let html = '<div class="page-head">' +
        btn("back", "back", "back to configs") + "<h1>settings</h1></div>" +
        '<section class="card"><h2>palette</h2><div class="row" ' +
        'style="margin-top:12px">' + swatch("flamingo", "#a8d8ff", "#ffe0ec") +
        swatch("penguin", "#d96a0b", "#e6edf3") +
        swatch("chicken", "#ff6a3d", "#ffeecb") +
        swatch("panda", "#555555", "#efefef") +
        swatch("raven", "#2646eb", "#000000") + "</div></section>" +
        '<section class="card"><div class="card-head">' +
        "<h2>local configs</h2>" + '<div class="card-tools">' +
        btn("select-configs", "select", "select configs", "",
            'id="local-select" data-scope="local" aria-pressed="false"') +
        btn("local-add", "plus", "add share links") +
        btn("local-search", "search", "search local configs") +
        "</div></div>" + '<p class="hint">always included in every ' +
        "refresh. stored in local-configs.txt</p>" +
        '<div class="local-search" id="local-search" hidden>' +
        '<input type="text" id="local-query" autocomplete="off" ' +
        'placeholder="search by name or share link">' +
        regex_button_html("local-toggle-regex", false) + "</div>" +
        '<div id="local-box"></div></section>' +
        '<section class="card"><div class="card-head"><h2>' +
        esc(data.config_name) + "</h2>" +
        btn("save-config", "save", "save " + data.config_name) + "</div>" +
        '<p class="hint">routing rules are under [socks]. changes apply ' +
        'immediately. invalid files are not saved.</p>' +
        '<div class="editor"><pre id="cfg-hl" ' +
        'aria-hidden="true"></pre><textarea id="cfg-text" ' +
        'spellcheck="false" wrap="off" autocapitalize="off" ' +
        'autocomplete="off"></textarea></div>' +
        '<div id="cfg-error" class="error" hidden></div></section>' +
        "<div style=\"height:22px\"></div>";
    html += '<details class="card"><summary>blocked configs (' +
        data.blocked.length + ")</summary><div style=" +
        '"margin-top:12px" id="blocked-box">' + blocked_html(data.blocked) +
        "</div></details>";
    html += (
        '<p class="hint" style="text-align:center;font-size:11px;' +
        'margin:12px 0">v2tired v' + esc(data.version) + '</p>'
    );
    S.local.query = "";  // the search box above was just rebuilt, empty
    S.local.regex = false;
    S.local.regex_hit = null;
    S.local.regex_seq++;  // ignore answers that are still on their way
    S.local.selected = new Set();
    S.local.selecting = false;
    $("#view").innerHTML = html;
    $("#cfg-text").value = data.config_toml;
    setup_editor();
    $("#local-query").addEventListener("input", (event) => {
        S.local.query = event.target.value;
        S.local.limit = LOCAL_START_LIMIT;
        render_local();
        if (S.local.regex) {
            schedule_regex(S.local, "local");
        }
    });
    load_local();
}

// local configs (local-configs.txt)
async function load_local() {
    try {
        const data = await api("local");
        S.local.rows = data.configs;
    } catch (error) {
        return;
    }
    prune_selection(S.local, S.local.rows);
    render_local();
    if (S.local.regex && S.local.query) {
        run_regex(S.local, "local");
    }
}

function local_row_html(item) {
    const active = S.status && item.key === S.status.active_key;
    const selected = S.local.selected.has(item.key);
    const classes = [
        active ? "active" : "",
        selected ? "selected" : ""
    ].filter(Boolean).join(" ");
    return '<tr data-key="' + esc(item.key) + '"' +
        (classes ? ' class="' + classes + '"' : "") + ">" +
        (S.local.selecting ? select_cell_html(SCOPES.local, item.key) : "") +
        "<td>" +
        '<div class="clamp">' + esc(item.name) + "</div></td>" +
        '<td class="act-col"><div class="act-cell"><div class="acts">' +
        btn("local-copy", "copy", "copy share link") +
        btn("local-activate", active ? "toggle_on" : "toggle_off",
            active ? "active" : "set as active", active ? "on" : "") +
        btn("local-remove", "trash", "remove") + "</div>" +
        btn("local-row-menu", "dots", "more actions",
            "row-more narrow-only") + "</div></td></tr>";
}

// the local configs that match the search, selected ones first
function visible_local() {
    const matcher = make_matcher(S.local);
    const query_box = $("#local-query");
    if (query_box) {
        query_box.classList.toggle("bad", !!matcher.error);
        query_box.title = matcher.error;
    }
    const rows = S.local.rows.filter(matcher.test);
    const picked = (item) => S.local.selected.has(item.key);
    return rows.filter(picked).concat(
        rows.filter((item) => !picked(item))
    );
}

function render_local() {
    const box = $("#local-box");
    if (!box) {
        return;
    }

    // the toggle button of the settings shows whether the mode is on
    const toggle = $("#local-select");
    const label = S.local.selecting ? "cancel selection" : "select configs";
    toggle.classList.toggle("on", S.local.selecting);
    toggle.setAttribute("aria-pressed", S.local.selecting ? "true" : "false");
    toggle.dataset.tip = label;
    toggle.setAttribute("aria-label", label);

    const rows = visible_local();
    let html = selection_bar_html(SCOPES.local, rows);
    if (!rows.length) {
        box.innerHTML = html + '<div class="empty">' + (S.local.rows.length ?
            (make_matcher(S.local).error || "no matches") :
            "no local configs") + "</div>";
        return;
    }
    const shown = rows.slice(0, S.local.limit);
    html += '<div class="table-wrap"><table><colgroup>' +
        (S.local.selecting ? '<col class="w-select">' : "") +
        '<col><col class="w-lact"></colgroup><thead><tr>' +
        (S.local.selecting ? select_head_html(SCOPES.local, rows) : "") +
        '<th class="plain">name</th><th class="plain act-col"></th>' +
        "</tr></thead>" +
        "<tbody>" + shown.map(local_row_html).join("") +
        "</tbody></table></div>";
    if (rows.length > shown.length) {
        html += '<div class="more"><button class="btn" ' +
            'data-action="local-more">show more (' +
            (rows.length - shown.length) + " left)</button></div>";
    }
    const previous = box.querySelector(".table-wrap");
    const scroll_left = previous ? previous.scrollLeft : 0;
    box.innerHTML = html;
    mark_partial_selection(SCOPES.local, box, rows);
    const wrap = box.querySelector(".table-wrap");
    if (wrap && scroll_left) {
        wrap.scrollLeft = scroll_left;
    }
}

function show_add_dialog() {
    const overlay = open_overlay(
        '<div class="sheet" style="max-width:640px"><div class="sheet-head">' +
        "<h2>add local configs</h2>" + btn("close-overlay", "x", "close") +
        '</div><div class="sheet-body"><div>one share link per line</div>' +
        '<textarea class="mono" id="add-text" spellcheck="false" ' +
        'wrap="off" placeholder="vless://...\nvmess://..."></textarea>' +
        '<div class="row"><button class="btn" id="add-go">' + icon("plus") +
        'add</button><button class="btn" data-action="close-overlay">' +
        "cancel</button></div></div></div>");
    overlay.querySelector("#add-go").onclick = async () => {
        try {
            const data = await api("local/add",
                {text: $("#add-text").value});
            close_overlay();
            toast("added " + data.added + " of " + data.found + " links" +
                (data.filtered ? ", " + data.filtered +
                " skipped by the add filters in config.toml" : ""));
            load_local();
            poll();
        } catch (error) {
            if (error.message !== "auth") {
                toast(error.message, {bad: true});
            }
        }
    };
    overlay.querySelector("#add-text").focus();
}

async function make_local(mode) {
    const data = await act("local/from_configs", {mode: mode});
    if (data) {
        toast(data.added + " of " + data.total +
            " configs added to local configs");
    }
}

function show_table() {
    S.view = "table";
    if (location.hash) {
        history.replaceState(null, "", location.pathname);
    }
    render_table();
    render_strip();
}

async function save_config() {
    const error_box = $("#cfg-error");
    error_box.hidden = true;
    try {
        const data = await api("settings/config",
            {text: $("#cfg-text").value});
        toast("saved, changes applied" + (data.note ? ": " + data.note : ""));
        poll();
    } catch (error) {
        if (error.message !== "auth") {
            error_box.textContent = error.message;
            error_box.hidden = false;
        }
    }
}

// markdown (the README.md page). a small renderer for what readmes use:
// headings, paragraphs, nested and task lists, tables, code blocks, quotes,
// github alerts, rules, links, images and emphasis. raw html is never passed
// through, it is shown as text. urls are checked before they reach an href.
const MD_FILES = "/readme-files/";
const MD_ALERTS = {
    note: "Note", tip: "Tip", important: "Important",
    warning: "Warning", caution: "Caution"
};
const MD_FENCE = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const MD_HEADING = /^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$/;
const MD_RULE = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
const MD_ITEM = /^( {0,3})([-*+]|\d{1,9}[.)])(?:( +)(.*)|)$/;
const MD_DELIM =
    /^ {0,3}\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$/;
const MD_ESCAPABLE = /\\([!-\/:-@\[-`{-~])/g;
const md_decoder = document.createElement("textarea");

// turns html entities (&amp; and so on) into the text they stand for
function md_decode(text) {
    md_decoder.innerHTML = text;
    return md_decoder.value;
}

function md_indent(line) {
    return line.length - line.trimStart().length;
}

function md_is_delimiter(line) {
    return line.includes("|") && MD_DELIM.test(line);
}

function md_is_fence(line) {
    const match = MD_FENCE.exec(line);
    return Boolean(match) && !(match[1][0] === "`" && match[2].includes("`"));
}

// true for a line that ends a paragraph or a lazy continuation line
function md_starts_block(line) {
    if (MD_HEADING.test(line) || MD_RULE.test(line) ||
        /^ {0,3}>/.test(line) || md_is_fence(line)) {
        return true;
    }

    // only a bullet or "1." with some text can interrupt a paragraph
    const item = MD_ITEM.exec(line);
    return Boolean(item) && Boolean(item[4]) && item[4].trim() !== "" &&
        (!/\d/.test(item[2]) || parseInt(item[2], 10) === 1);
}

// checks a link or image address. returns null when it is not allowed.
// relative image paths are served from the folder of README.md.
function md_url(dest, image) {
    const url = dest.trim().replace(MD_ESCAPABLE, "$1");
    if (url.startsWith("#")) {
        return image ? null : {href: url, anchor: url.slice(1)};
    }
    const scheme = /^([a-z][a-z0-9+.-]*):/i.exec(url);
    if (scheme) {
        const name = scheme[1].toLowerCase();
        if (name === "http" || name === "https" ||
            (name === "mailto" && !image)) {
            return {href: url};
        }
        if (image && /^data:image\/(png|jpe?g|gif|webp);base64,/i.test(url)) {
            return {href: url};
        }
        return null;
    }
    if (url.startsWith("//")) {
        return {href: url};
    }
    if (image && url) {
        return {href: MD_FILES + url.replace(/^(?:\.?\/)+/, "")
            .replace(/ /g, "%20")};
    }
    return null;
}

function md_restore(text, stash) {
    // stashed pieces can hold other stashed pieces, so repeat
    while (text.includes("\u0000")) {
        text = text.replace(/\u0000(\d+)\u0000/g, (all, index) =>
            stash[Number(index)]);
    }
    return text;
}

function md_ref_key(label) {
    return label.trim().replace(/\s+/g, " ").toLowerCase();
}

// index of the "]" that closes the "[" at open, or -1
function md_find_close(text, open) {
    let depth = 0;
    for (let i = open; i < text.length; i++) {
        if (text[i] === "\\") {
            i++;
        } else if (text[i] === "[") {
            depth++;
        } else if (text[i] === "]") {
            depth--;
            if (depth === 0) {
                return i;
            }
        }
    }
    return -1;
}

// reads (destination "title") at text[pos]. returns null when it is not one
function md_link_tail(text, pos) {
    if (text[pos] !== "(") {
        return null;
    }
    let i = pos + 1;
    const skip = () => {
        while (i < text.length && /\s/.test(text[i])) {
            i++;
        }
    };
    skip();
    let dest = "";
    if (text[i] === "<") {
        const end = text.indexOf(">", i);
        if (end < 0 || text.slice(i, end).includes("\n")) {
            return null;
        }
        dest = text.slice(i + 1, end);
        i = end + 1;
    } else {
        let depth = 0;
        while (i < text.length && !/\s/.test(text[i])) {
            if (text[i] === "(") {
                depth++;
            } else if (text[i] === ")") {
                if (depth === 0) {
                    break;
                }
                depth--;
            }
            dest += text[i];
            i++;
        }
    }
    skip();
    let title = "";
    if (text[i] === '"' || text[i] === "'" || text[i] === "(") {
        const closer = text[i] === "(" ? ")" : text[i];
        const end = text.indexOf(closer, i + 1);
        if (end < 0) {
            return null;
        }
        title = text.slice(i + 1, end);
        i = end + 1;
        skip();
    }
    if (text[i] !== ")") {
        return null;
    }
    return {dest: dest, title: title, end: i + 1};
}

// html of one link or image
function md_link_html(found, image, ctx, stash) {
    const inner = md_inline(found.label, ctx, stash);
    const url = md_url(found.dest, image);
    const title = found.title ? ' title="' + esc(found.title) + '"' : "";
    if (image) {
        const alt = md_restore(inner, stash).replace(/<[^>]*>/g, "");
        if (!url) {
            return alt;
        }
        return '<img src="' + esc(url.href) + '" alt="' + alt + '"' +
            title + ' loading="lazy">';
    }
    if (!url) {
        return inner;  // relative links lead nowhere in the panel
    }
    if (url.anchor !== undefined) {
        let slug = url.anchor;
        try {
            slug = decodeURIComponent(slug);
        } catch (error) {
            // keep the text as written
        }
        return '<a href="#' + esc(url.anchor) + '" data-action="md-anchor" ' +
            'data-anchor="' + esc(slug.toLowerCase()) + '"' + title + ">" +
            inner + "</a>";
    }
    return '<a href="' + esc(url.href) + '" target="_blank" ' +
        'rel="noopener noreferrer"' + title + ">" + inner + "</a>";
}

// finds [text](url), [text][ref], [text] and the same with a leading !
function md_links(text, ctx, keep, stash) {
    let out = "";
    let i = 0;
    while (i < text.length) {
        const image = text[i] === "!" && text[i + 1] === "[";
        if (text[i] !== "[" && !image) {
            out += text[i];
            i++;
            continue;
        }
        const open = image ? i + 1 : i;
        const close = md_find_close(text, open);
        let found = null;
        if (close > 0) {
            const label = text.slice(open + 1, close);
            const tail = md_link_tail(text, close + 1);
            if (tail) {
                found = {label: label, dest: tail.dest, title: tail.title,
                    end: tail.end};
            } else {
                // reference style: [text][ref], [text][] or just [text]
                let ref = label;
                let end = close + 1;
                if (text[end] === "[" && text.indexOf("]", end) > 0) {
                    const close_ref = text.indexOf("]", end);
                    ref = text.slice(end + 1, close_ref) || label;
                    end = close_ref + 1;
                }
                const def = ctx.refs[md_ref_key(ref)];
                if (def) {
                    found = {label: label, dest: def.dest, title: def.title,
                        end: end};
                }
            }
        }
        if (!found) {
            out += text[i];
            i++;
            continue;
        }
        out += keep(md_link_html(found, image, ctx, stash));
        i = found.end;
    }
    return out;
}

// where a bare url ends: trailing punctuation belongs to the sentence
function md_url_end(url) {
    let end = url.length;
    while (end > 0) {
        const head = url.slice(0, end);
        const last = head[end - 1];
        const opened = (head.match(/\(/g) || []).length;
        const closed = (head.match(/\)/g) || []).length;
        if (/[.,:;"'!?*_~]/.test(last) || (last === ")" && closed > opened)) {
            end--;
        } else {
            break;
        }
    }
    return end;
}

// inline markdown to html. stash holds finished pieces (code, links) behind
// placeholders so that later steps cannot touch them. it is shared with the
// calls for link texts, and only the outermost call puts the pieces back.
function md_inline(text, ctx, stash) {
    const outermost = !stash;
    stash = stash || [];
    const keep = (html) => {
        stash.push(html);
        return "\u0000" + (stash.length - 1) + "\u0000";
    };
    text = text.replace(/\u0000/g, "");

    // code spans
    const span = /(`+)(?!`)([\s\S]*?[^`])\1(?!`)/g;
    text = text.replace(span, (all, ticks, code) => {
        let body = code.replace(/\n/g, " ");
        if (body.startsWith(" ") && body.endsWith(" ") && body.trim()) {
            body = body.slice(1, -1);
        }
        return keep("<code>" + esc(body) + "</code>");
    });

    // comments vanish, <br> stays, <https://...> becomes a link
    text = text.replace(/<!--[\s\S]*?-->/g, "");
    text = text.replace(/<br\s*\/?>/gi, () => keep("<br>"));
    text = text.replace(/<((?:https?|mailto):[^\s<>]+)>/gi, (all, url) =>
        keep('<a href="' + esc(url) + '" target="_blank" ' +
            'rel="noopener noreferrer">' + esc(url) + "</a>"));
    text = md_links(text, ctx, keep, stash);

    // escapes, entities and hard line breaks
    text = text.replace(MD_ESCAPABLE, (all, char) => keep(esc(char)));
    text = text.replace(
        /&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z][a-zA-Z0-9]{1,31});/g,
        (entity) => keep(esc(md_decode(entity))));
    text = text.replace(/(?: {2,}|\\)\n/g, () => keep("<br>") + "\n");

    // bare urls
    text = text.replace(/(^|[\s(])((?:https?:\/\/|www\.)[^\s<]+)/g,
        (all, lead, found) => {
            const end = md_url_end(found);
            const url = found.slice(0, end);
            const href = url.startsWith("www.") ? "https://" + url : url;
            return lead + keep('<a href="' + esc(href) + '" target="_blank" ' +
                'rel="noopener noreferrer">' + esc(url) + "</a>") +
                found.slice(end);
        });

    // emphasis, on the escaped text
    text = esc(text);
    text = text.replace(/\*\*\*(\S(?:[\s\S]*?\S)?)\*\*\*/g,
        "<strong><em>$1</em></strong>");
    text = text.replace(/\*\*(\S(?:[\s\S]*?\S)?)\*\*/g,
        "<strong>$1</strong>");
    text = text.replace(/(^|[^\w])__(\S(?:[\s\S]*?\S)?)__(?!\w)/g,
        "$1<strong>$2</strong>");
    text = text.replace(/\*(\S(?:[\s\S]*?\S)?)\*/g, "<em>$1</em>");
    text = text.replace(/(^|[^\w])_(\S(?:[\s\S]*?\S)?)_(?!\w)/g,
        "$1<em>$2</em>");
    text = text.replace(/~~(\S(?:[\s\S]*?\S)?)~~/g, "<del>$1</del>");
    return outermost ? md_restore(text, stash) : text;
}

// an id for a heading, like github: lower case, no punctuation, - for space
function md_slug(html, ctx) {
    const plain = md_decode(html.replace(/<[^>]*>/g, ""));
    const slug = plain.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, "")
        .trim().replace(/\s/g, "-");
    const seen = ctx.slugs[slug] || 0;
    ctx.slugs[slug] = seen + 1;
    return seen ? slug + "-" + seen : slug;
}

function md_heading_html(level, text, ctx) {
    const html = md_inline(text, ctx);
    return "<h" + level + ' id="md-' + md_slug(html, ctx) + '">' + html +
        "</h" + level + ">";
}

function md_code_html(code, lang) {
    // the toml highlighter of the settings editor doubles as a code theme
    const html = lang.toLowerCase() === "toml" ?
        highlight_toml(code).replace(/\n $/, "") : esc(code);
    return "<pre><code>" + html + "</code></pre>";
}

function md_quote_html(inner, ctx) {
    const alert = /^\[!(note|tip|important|warning|caution)\][ \t]*$/i
        .exec(inner[0] || "");
    if (!alert) {
        return "<blockquote>" + md_blocks(inner, ctx, false) +
            "</blockquote>";
    }
    const kind = alert[1].toLowerCase();
    return '<div class="md-alert md-' + kind + '"><p class="md-alert-title">' +
        MD_ALERTS[kind] + "</p>" + md_blocks(inner.slice(1), ctx, false) +
        "</div>";
}

// cells of a table row. \| is a pipe inside a cell
function md_split_row(line) {
    let text = line.trim();
    if (text.startsWith("|")) {
        text = text.slice(1);
    }
    const cells = [];
    let cell = "";
    for (let i = 0; i < text.length; i++) {
        if (text[i] === "\\" && text[i + 1] === "|") {
            cell += "|";
            i++;
        } else if (text[i] === "|") {
            cells.push(cell.trim());
            cell = "";
        } else {
            cell += text[i];
        }
    }
    if (cell.trim()) {
        cells.push(cell.trim());
    }
    return cells;
}

function md_table(lines, start, ctx) {
    const head = md_split_row(lines[start]);
    const marks = md_split_row(lines[start + 1]);
    if (head.length !== marks.length) {
        return null;
    }
    const aligns = marks.map((mark) => {
        if (mark.startsWith(":") && mark.endsWith(":")) {
            return "center";
        }
        return mark.endsWith(":") ? "right" : (mark.startsWith(":") ?
            "left" : "");
    });
    const cell = (tag, text, index) => "<" + tag +
        (aligns[index] ? ' style="text-align:' + aligns[index] + '"' : "") +
        ">" + md_inline(text, ctx) + "</" + tag + ">";
    const rows = [];
    let next = start + 2;
    while (next < lines.length && lines[next].trim() &&
        lines[next].includes("|") && !md_starts_block(lines[next])) {
        const cells = md_split_row(lines[next]);
        rows.push("<tr>" + head.map((_, index) =>
            cell("td", cells[index] || "", index)).join("") + "</tr>");
        next++;
    }
    const html = '<div class="table-wrap"><table><thead><tr>' +
        head.map((text, index) => cell("th", text, index)).join("") +
        "</tr></thead><tbody>" + rows.join("") + "</tbody></table></div>";
    return {html: html, next: next};
}

// true when a list item holds blocks that are separated by blank lines
function md_item_is_loose(body) {
    let fenced = false;
    for (let i = 0; i < body.length; i++) {
        if (md_is_fence(body[i])) {
            fenced = !fenced;
        }
        if (fenced || body[i].trim()) {
            continue;
        }
        let next = i + 1;
        while (next < body.length && !body[next].trim()) {
            next++;
        }
        if (next < body.length && md_indent(body[next]) === 0 &&
            !MD_ITEM.test(body[next])) {
            return true;
        }
    }
    return false;
}

function md_item_html(body, loose, ctx) {
    let task = "";
    let cls = "";
    const box = /^\[([ xX])\][ \t]+/.exec(body[0]);
    if (box) {
        body[0] = body[0].slice(box[0].length);
        task = '<input type="checkbox" class="nb-check" disabled' +
            (box[1] === " " ? "" : " checked") + ">";
        cls = ' class="task"';
    }
    return "<li" + cls + ">" + task + md_blocks(body, ctx, !loose) + "</li>";
}

function md_list(lines, start, ctx) {
    const first = MD_ITEM.exec(lines[start]);
    const ordered = /\d/.test(first[2]);
    const mark = ordered ? first[2].slice(-1) : first[2];
    const same = (match) => ordered ?
        /\d/.test(match[2]) && match[2].slice(-1) === mark :
        match[2] === mark;
    const bodies = [];
    let loose = false;
    let i = start;
    while (i < lines.length && !MD_RULE.test(lines[i])) {
        const match = MD_ITEM.exec(lines[i]);
        if (!match || !same(match)) {
            break;
        }

        // the text after the marker starts the item, later lines are part
        // of it while they are indented to that column
        const pad = match[3] ? match[3].length : 1;
        const gap = pad > 4 ? 1 : pad;
        const width = match[1].length + match[2].length + gap;
        const body = [" ".repeat(pad - gap) + (match[4] || "")];
        i++;
        while (i < lines.length) {
            const line = lines[i];
            if (!line.trim()) {
                let next = i;
                while (next < lines.length && !lines[next].trim()) {
                    next++;
                }
                if (next < lines.length && md_indent(lines[next]) >= width) {
                    for (; i < next; i++) {
                        body.push("");
                    }
                    continue;
                }
                break;
            }
            if (md_indent(line) >= width) {
                body.push(line.slice(width));
            } else if (body[body.length - 1].trim() &&
                !md_starts_block(line) && !MD_ITEM.test(line)) {
                body.push(line.trimStart());  // lazy continuation
            } else {
                break;
            }
            i++;
        }
        loose = loose || md_item_is_loose(body);
        bodies.push(body);

        // blank lines between two items make the list loose
        let next = i;
        while (next < lines.length && !lines[next].trim()) {
            next++;
        }
        const sibling = next < lines.length && MD_ITEM.exec(lines[next]);
        if (next > i && sibling && same(sibling) &&
            !MD_RULE.test(lines[next])) {
            loose = true;
            i = next;
        }
    }
    const items = bodies.map((body) => md_item_html(body, loose, ctx));
    const number = parseInt(first[2], 10);
    const open = !ordered ? "<ul>" : (number === 1 ? "<ol>" :
        '<ol start="' + number + '">');
    return {html: open + items.join("") + (ordered ? "</ol>" : "</ul>"),
        next: i};
}

// block level markdown (lines of one container) to html. tight drops the
// <p> around paragraphs, for the items of a list without blank lines
function md_blocks(lines, ctx, tight) {
    const out = [];
    let i = 0;
    while (i < lines.length) {
        const line = lines[i];
        if (!line.trim()) {
            i++;
            continue;
        }

        // html comments are dropped
        if (/^ {0,3}<!--/.test(line)) {
            while (i < lines.length && !lines[i].includes("-->")) {
                i++;
            }
            i++;
            continue;
        }

        // fenced code
        if (md_is_fence(line)) {
            const fence = MD_FENCE.exec(line);
            const indent = md_indent(line);
            const closer = new RegExp("^ {0,3}" + fence[1][0] + "{" +
                fence[1].length + ",}[ \\t]*$");
            const lang = fence[2].trim().split(/\s+/)[0];
            const strip = new RegExp("^ {0," + indent + "}");
            const code = [];
            i++;
            while (i < lines.length && !closer.test(lines[i])) {
                code.push(lines[i].replace(strip, ""));
                i++;
            }
            i++;
            out.push(md_code_html(code.join("\n"), lang));
            continue;
        }

        const heading = MD_HEADING.exec(line);
        if (heading) {
            out.push(md_heading_html(heading[1].length, heading[2] || "",
                ctx));
            i++;
            continue;
        }
        if (MD_RULE.test(line)) {
            out.push("<hr>");
            i++;
            continue;
        }

        // quotes, with lazy continuation lines
        if (/^ {0,3}>/.test(line)) {
            const inner = [];
            while (i < lines.length) {
                const next = lines[i];
                if (/^ {0,3}>/.test(next)) {
                    inner.push(next.replace(/^ {0,3}> ?/, ""));
                } else if (next.trim() && inner.length &&
                    inner[inner.length - 1].trim() &&
                    !md_starts_block(next)) {
                    inner.push(next);
                } else {
                    break;
                }
                i++;
            }
            out.push(md_quote_html(inner, ctx));
            continue;
        }

        if (MD_ITEM.test(line)) {
            const list = md_list(lines, i, ctx);
            out.push(list.html);
            i = list.next;
            continue;
        }
        if (line.includes("|") && i + 1 < lines.length &&
            md_is_delimiter(lines[i + 1])) {
            const table = md_table(lines, i, ctx);
            if (table) {
                out.push(table.html);
                i = table.next;
                continue;
            }
        }

        // indented code
        if (/^ {4}/.test(line)) {
            const code = [];
            while (i < lines.length &&
                (/^ {4}/.test(lines[i]) || !lines[i].trim())) {
                code.push(lines[i].slice(4));
                i++;
            }
            while (code.length && !code[code.length - 1].trim()) {
                code.pop();
            }
            out.push(md_code_html(code.join("\n"), ""));
            continue;
        }

        // a paragraph, or a heading when underlined (setext)
        const para = [line];
        let level = 0;
        i++;
        while (i < lines.length && lines[i].trim()) {
            const next = lines[i];
            const underline = /^ {0,3}(=+|-+)[ \t]*$/.exec(next);
            if (underline) {
                level = underline[1][0] === "=" ? 1 : 2;
                i++;
                break;
            }
            if (md_starts_block(next) || (next.includes("|") &&
                i + 1 < lines.length && md_is_delimiter(lines[i + 1]))) {
                break;
            }
            para.push(next);
            i++;
        }
        const text = para.map((item) => item.trimStart()).join("\n")
            .trimEnd();
        if (level) {
            out.push(md_heading_html(level, text, ctx));
        } else {
            out.push(tight ? md_inline(text, ctx) :
                "<p>" + md_inline(text, ctx) + "</p>");
        }
    }
    return out.join("\n");
}

// markdown text to html
function md_render(text) {
    const ctx = {refs: {}, slugs: {}};
    const lines = [];
    let fenced = false;
    const definition = new RegExp(
        "^ {0,3}\\[([^\\]]+)\\]:[ \\t]*(<[^>]*>|\\S+)" +
        "(?:[ \\t]+(\"[^\"]*\"|'[^']*'|\\([^)]*\\)))?[ \\t]*$");
    text.replace(/\r\n?/g, "\n").split("\n").forEach((raw) => {
        // tabs in the indent count as 4 spaces
        const line = raw.replace(/^[ \t]+/, (space) =>
            space.replace(/\t/g, "    "));
        if (md_is_fence(line)) {
            fenced = !fenced;
        }
        const match = fenced ? null : definition.exec(line);
        if (!match) {
            lines.push(line);
            return;
        }
        const dest = match[2].replace(/^<|>$/g, "");
        const title = (match[3] || "").slice(1, -1);
        ctx.refs[md_ref_key(match[1])] = {dest: dest, title: title};
    });
    return md_blocks(lines, ctx, false);
}

async function show_readme() {
    let data;
    try {
        data = await api("readme");
    } catch (error) {
        if (error.message !== "auth") {
            toast(error.message, {bad: true});
        }
        if (location.hash === "#readme" && S.view !== "readme") {
            history.replaceState(null, "", location.pathname);
        }
        return;
    }
    let body;
    try {
        body = md_render(data.text);
    } catch (error) {
        body = "<pre>" + esc(data.text) + "</pre>";  // show it unformatted
    }
    S.view = "readme";
    S.table_html = null;
    location.hash = "readme";
    window.scrollTo(0, 0);
    $("#view").innerHTML = '<div class="page-head">' +
        btn("back", "back", "back to configs") + "<h1>" + esc(data.name) +
        '</h1></div><article class="card md">' + body + "</article>";
}

// click handling through data-action attributes
function row_key(element) {
    if (element.dataset.key) {
        return element.dataset.key;
    }
    const row = element.closest("tr");
    return row ? row.dataset.key : "";
}

const ACTIONS = {
    "home": () => {
        close_overlay();
        show_table();
        window.scrollTo(0, 0);
    },
    "copy-socks": async () => {
        const link = S.status && S.status.socks_link;
        if (link && await copy_text(link)) {
            toast("socks share link copied: " + link);
        } else {
            toast("could not copy", {bad: true});
        }
    },
    "check": (el) => act("check", {key: row_key(el), speed: false},
        "checking..."),
    "check-speed": (el) => act("check", {key: row_key(el), speed: true},
        "checking and speed testing..."),
    "make-local-working": () => make_local("working"),
    "make-local-all": () => make_local("all"),
    "local-copy": async (el) => {
        const item = S.local.rows.find((row) => row.key === row_key(el));
        if (item && await copy_text(item.share_link)) {
            toast("share link copied");
        } else {
            toast("could not copy", {bad: true});
        }
    },
    "local-activate": async (el) => {
        await act("local/activate", {key: row_key(el)});
        render_local();
    },
    "local-remove": async (el) => {
        await act("local/remove", {key: row_key(el)});
        load_local();
    },
    "local-add": show_add_dialog,
    "local-search": () => {
        const box = $("#local-search");
        box.hidden = !box.hidden;
        if (!box.hidden) {
            $("#local-query").focus();
        }
    },
    "local-row-menu": (el) => open_menu(el, local_menu_items(row_key(el))),
    "local-more": () => {
        S.local.limit += 200;
        render_local();
    },
    "toggle-regex": (el) => {
        S.regex = !S.regex;
        S.regex_hit = null;
        set_regex_button(el, S.regex);
        S.limit = 100;
        render_table();
        run_regex(S, "configs");
    },
    "local-toggle-regex": (el) => {
        S.local.regex = !S.local.regex;
        S.local.regex_hit = null;
        set_regex_button(el, S.local.regex);
        S.local.limit = LOCAL_START_LIMIT;
        render_local();
        run_regex(S.local, "local");
    },
    "toggle-search": () => {
        S.search_open = !S.search_open;
        $("#searchbar").hidden = !S.search_open;
        if (S.search_open) {
            $("#search").focus();
        }
    },
    "clear-search": () => {
        $("#search").value = "";
        S.query = "";
        run_regex(S, "configs");  // drops the old answer
        S.search_open = false;
        $("#searchbar").hidden = true;
        render_table();
    },
    "main-menu": (el) => open_menu(el, main_menu_items()),
    "row-menu": (el) => open_menu(el, row_menu_items(row_key(el))),
    "copy": async (el) => {
        const config = S.configs.find((item) => item.key === row_key(el));
        if (config && await copy_text(config.share_link)) {
            toast("share link copied");
        } else {
            toast("could not copy", {bad: true});
        }
    },
    "select-row": (el) => {
        const scope = scope_of(el);
        set_selected(scope.state, [row_key(el)], el.checked);
        scope.render();
    },
    "select-visible": (el) => {
        const scope = scope_of(el);
        const rows = scope.rows();
        const all_selected = rows.length > 0 &&
            rows.every((item) => scope.state.selected.has(item.key));
        const select = el.tagName === "INPUT" ? el.checked : !all_selected;
        set_selected(scope.state, rows.map((item) => item.key), select);
        scope.render();
    },
    "clear-selection": (el) => {
        const scope = scope_of(el);
        scope.state.selected.clear();
        scope.state.selecting = false;
        scope.render();
    },
    "select-configs": (el) => {
        const scope = scope_of(el);
        scope.state.selecting = !scope.state.selecting;
        scope.state.selected.clear();
        scope.render();
    },
    "selection-menu": (el) => {
        const scope = scope_of(el);
        open_menu(el, selection_menu_items(scope));
    },
    "check-selected": (el) => {
        const scope = scope_of(el);
        const keys = selected_keys(scope);
        if (keys.length) {
            act(scope.check_api, {keys: keys, speed: false},
                "checking " + keys.length + " selected configs...");
        }
    },
    "check-speed-selected": (el) => {
        const scope = scope_of(el);
        const keys = selected_keys(scope);
        if (keys.length) {
            act(scope.check_api, {keys: keys, speed: true},
                "checking and speed testing " + keys.length + " configs...");
        }
    },
    "copy-selected": async (el) => {
        const links = selected_items(scope_of(el)).map(
            (item) => item.share_link);
        if (links.length && await copy_text(links.join("\n"))) {
            toast("copied " + links.length + " share links");
        } else {
            toast("could not copy", {bad: true});
        }
    },
    "pin-selected": async () => {
        const keys = selected_keys(SCOPES.main);
        if (!keys.length) {
            return;
        }
        await act("pin", {keys: keys, pinned: true},
            "pinned " + keys.length + " configs");
    },
    "unpin-selected": async () => {
        const keys = selected_keys(SCOPES.main);
        if (!keys.length) {
            return;
        }
        await act("pin", {keys: keys, pinned: false},
            "unpinned " + keys.length + " configs");
    },
    "remove-selected": (el) => {
        const scope = scope_of(el);
        const keys = selected_keys(scope);
        if (!keys.length) {
            return;
        }
        confirm_box("remove " + keys.length + " selected configs" +
            scope.remove_note + "?", "remove",
            async () => {
                const data = await act(scope.remove_api, {keys: keys});
                if (data) {
                    scope.state.selected.clear();
                    scope.state.selecting = false;
                    toast("removed " + data.count + " configs");
                    scope.reload();
                }
            });
    },
    "block-selected": () => {
        const keys = selected_keys(SCOPES.main);
        if (!keys.length) {
            return;
        }
        confirm_box("remove and block " + keys.length +
            " selected configs from future refreshes?", "block",
            async () => {
                const data = await act("block", {keys: keys});
                if (data) {
                    S.selected.clear();
                    S.selecting = false;
                    toast("blocked " + data.count + " configs");
                }
            });
    },
    "activate": (el) => act("activate", {key: row_key(el)}),
    "pin": (el) => act("pin", {key: row_key(el)}),
    "remove": (el) => act("remove", {key: row_key(el)}, "removed"),
    "block": (el) => act("block", {key: row_key(el)}, "blocked"),
    "sort": (el) => {
        const key = el.dataset.name;
        if (S.sort_key === key) {
            S.sort_dir = -S.sort_dir;
        } else {
            S.sort_key = key;
            S.sort_dir = key === "name" ? 1 : (key === "time" ? 1 : -1);
        }
        render_table();
    },
    "more": () => {
        S.limit += 200;
        render_table();
    },
    "refresh": async () => {
        if (S.status && S.status.refreshing) {
            show_refresh_dialog();
            return;
        }
        const data = await act("refresh", {});
        if (data && !data.ok) {
            toast("a refresh is already running");
        }
    },
    "clear-failing": () => {
        const limit = S.status && S.status.max_consecutive_fails || 0;
        const active_key = S.status && S.status.active_key;
        const count = limit ? S.configs.filter((item) =>
            item.consecutive_fails >= limit &&
            item.key !== active_key).length : 0;
        if (!count) {
            toast(limit ? "no configs at the failure limit" :
                "consecutive-failure removal is disabled");
            return;
        }
        confirm_box("remove " + count + " configs with " + limit +
            " consecutive failed windows? the active config stays.",
            "remove", async () => {
                const data = await act("clear_failing", {});
                if (data) {
                    toast("removed " + data.removed + " failing configs");
                }
            });
    },
    "clear-refresh": () => confirm_box(
        "remove all configs and refresh from the sources?",
        "clear and refresh",
        () => act("clear_refresh", {}, "cleared, refreshing")),
    "auto-select": () => act("auto_select",
        {value: !(S.status && S.status.auto_select)}),
    "settings": show_settings,
    "back": show_table,
    "quit": () => confirm_box("shut down v2tired and the proxy?",
        "shutdown",
        async () => {
            await act("quit", {});
            document.body.innerHTML = "<main><h1>v2tired is shut down</h1>" +
                "</main>";
        }),
    "palette": (el) => {
        document.documentElement.dataset.palette = el.dataset.name;
        try {
            localStorage.setItem("v2tired_palette", el.dataset.name);
        } catch (error) {
            // storage may be unavailable
        }
        document.querySelectorAll("[data-action=palette]").forEach((item) =>
            item.classList.toggle("on", item === el));
    },
    "save-config": save_config,
    "unblock": async (el) => {
        await act("unblock", {key: el.dataset.key});
        show_settings();
    },
    "unblock-all": async () => {
        await act("unblock", {all: true});
        show_settings();
    },
    "show-logs": show_logs,
    "show-readme": show_readme,
    "md-anchor": (el, event) => {
        // scroll inside the page: the url hash names the page itself
        event.preventDefault();
        const target = document.getElementById("md-" + el.dataset.anchor);
        if (target) {
            target.scrollIntoView();
        }
    },
    "close-overlay": close_overlay
};

document.addEventListener("click", (event) => {
    if (long_pressed) {
        long_pressed = false;
        event.preventDefault();
        return;
    }
    const target = event.target.closest("[data-action]");
    const had_menu = !!$("#menu");
    const anchor = S.menu_anchor;
    close_menu();
    hide_tip();
    if (!target) {
        return;
    }
    const action = target.dataset.action;
    if (had_menu && target === anchor) {
        return;
    }
    if (ACTIONS[action]) {
        ACTIONS[action](target, event);
    }
});

document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
        close_menu();
        if (!$("#login")) {
            close_overlay();
        }
    }
});

// shows the page that the url hash names (settings, readme or the table)
function route() {
    const page = location.hash.slice(1) || "table";
    if (page === S.view) {
        return;
    }
    if (page === "settings") {
        show_settings();
    } else if (page === "readme") {
        show_readme();
    } else {
        show_table();
    }
}
window.addEventListener("hashchange", route);

// startup
function build_shell() {
    document.body.innerHTML =
        '<header id="bar"><button class="logo" data-action="home" ' +
        'data-tip="home">v2tired</button>' +
        '<div class="bar-actions">' +
        btn("toggle-search", "search", "search", "icon wide-only") +
        btn("main-menu", "dots", "menu", "icon") + "</div></header>" +
        '<div id="progress" style="display:none"><i style="width:0"></i>' +
        "</div>" +
        '<div id="searchbar" hidden><input type="text" id="search" ' +
        'placeholder="search by name or share link" autocomplete="off">' +
        regex_button_html("toggle-regex", false) +
        btn("clear-search", "x", "clear search", "icon") + "</div>" +
        '<div id="strip"></div><main id="view"></main>' +
        '<div id="toasts"></div><div id="tip" hidden></div>';
    $("#search").addEventListener("input", (event) => {
        S.query = event.target.value;
        S.limit = 100;
        render_table();
        if (S.regex) {
            schedule_regex(S, "configs");
        }
    });
}

function start() {
    try {
        let saved = localStorage.getItem("v2tired_palette");
        if (saved === "sunrise") {
            saved = "chicken";
        }
        if (saved) {
            document.documentElement.dataset.palette = saved;
        }
    } catch (error) {
        // storage may be unavailable
    }
    build_shell();
    poll().then(route);
    setInterval(poll, 1500);
    setInterval(() => {
        if (S.status) {
            render_strip();
        }
    }, 1000);
}

start();
"""
INDEX_HTML: str = INDEX_HEAD + INDEX_JS + "</script>\n</body>\n</html>\n"


if __name__ == "__main__":
    sys.exit(main())
