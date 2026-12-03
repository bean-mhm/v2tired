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

IS_WINDOWS: bool = sys.platform == "win32"
APP_NAME: str = "v2tired"
VERSION: str = "0.1"
MIN_PYTHON: tuple = (3, 8)
SCRIPT_DIR: str = os.path.dirname(os.path.abspath(__file__))
INDEX_PATH: str = os.path.join(SCRIPT_DIR, "index.html")
CONFIG_PATH: str = os.path.join(SCRIPT_DIR, "config.toml")
STATE_PATH: str = os.path.join(SCRIPT_DIR, "state.toml")
XRAY_DIR: str = os.path.join(SCRIPT_DIR, "xray-bin")
XRAY_BINARY_NAME: str = "xray.exe" if IS_WINDOWS else "xray"
XRAY_PATH: str = os.path.join(XRAY_DIR, XRAY_BINARY_NAME)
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


# windows helpers (harmless no-ops on the other platforms)

def replace_file(source: str, target: str) -> None:
    """os.replace that retries briefly on windows.

    windows refuses to replace a file while another handle holds it open
    (a reader of config.toml, an antivirus scan), so give it a few tries.
    """
    attempts = 20 if IS_WINDOWS else 1
    for attempt in range(attempts):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(0.05)


def popen_platform_options() -> dict:
    """extra Popen arguments that keep a child apart from our console.

    on posix a new session stops ctrl+c in the terminal from reaching
    xray. on windows a new process group and no console window do the same
    (and no console window pops up for every temporary xray).
    """
    if IS_WINDOWS:
        return {
            "creationflags": (
                subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore
                | subprocess.CREATE_NO_WINDOW  # type: ignore
            )
        }
    return {"start_new_session": True}


# used for short helper commands that only need to stay invisible
HIDE_WINDOW_OPTIONS: dict = (
    {"creationflags": subprocess.CREATE_NO_WINDOW}  # type: ignore
    if IS_WINDOWS else {}
)


def job_limit_structures() -> tuple:
    """ctypes layouts of the job object extended limit information.

    fixed-width types are used on purpose: DWORD is 32 bits on windows,
    and this keeps the layout (144 bytes on 64-bit) checkable anywhere.
    """
    import ctypes

    class IoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in (
                "ReadOperationCount", "WriteOperationCount",
                "OtherOperationCount", "ReadTransferCount",
                "WriteTransferCount", "OtherTransferCount",
            )
        ]

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    return BasicLimits, ExtendedLimits


class WindowsJob:
    """job object that kills every process in it once python is gone.

    xray children are added to it, so closing the console window or
    killing python never leaves an orphaned xray.exe holding the socks
    port. when anything here fails, xray simply runs without the job.
    """

    PROCESS_TERMINATE: int = 0x0001
    PROCESS_SET_QUOTA: int = 0x0100
    LIMIT_KILL_ON_JOB_CLOSE: int = 0x2000
    EXTENDED_LIMIT_INFORMATION: int = 9

    def __init__(self) -> None:
        import ctypes

        _basic, extended_type = job_limit_structures()
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        void_p, uint32 = ctypes.c_void_p, ctypes.c_uint32
        kernel32.CreateJobObjectW.restype = void_p
        kernel32.CreateJobObjectW.argtypes = [void_p, ctypes.c_wchar_p]
        kernel32.SetInformationJobObject.restype = ctypes.c_int
        kernel32.SetInformationJobObject.argtypes = [
            void_p, ctypes.c_int, void_p, uint32
        ]
        kernel32.OpenProcess.restype = void_p
        kernel32.OpenProcess.argtypes = [uint32, ctypes.c_int, uint32]
        kernel32.AssignProcessToJobObject.restype = ctypes.c_int
        kernel32.AssignProcessToJobObject.argtypes = [void_p, void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [void_p]
        self.kernel32: Any = kernel32

        # the job lives as long as this handle, which is never closed
        self.handle: Any = kernel32.CreateJobObjectW(None, None)
        if not self.handle:
            raise OSError("CreateJobObjectW failed")
        limits = extended_type()
        limits.BasicLimitInformation.LimitFlags = self.LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            self.handle,
            self.EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits),
            ctypes.sizeof(limits),
        )
        if not ok:
            raise OSError("SetInformationJobObject failed")

    def add_process(self, pid: int) -> bool:
        """put a running process into the job; false if that failed."""
        access = self.PROCESS_SET_QUOTA | self.PROCESS_TERMINATE
        process_handle = self.kernel32.OpenProcess(access, 0, pid)
        if not process_handle:
            return False
        try:
            return bool(
                self.kernel32.AssignProcessToJobObject(
                    self.handle, process_handle
                )
            )
        finally:
            self.kernel32.CloseHandle(process_handle)


WINDOWS_JOB: Any = None
WINDOWS_JOB_LOCK: threading.Lock = threading.Lock()
WINDOWS_JOB_FAILED: bool = False


def attach_to_windows_job(pid: int) -> None:
    """make sure a child process dies together with python (windows)."""
    global WINDOWS_JOB, WINDOWS_JOB_FAILED
    if not IS_WINDOWS:
        return
    with WINDOWS_JOB_LOCK:
        if WINDOWS_JOB is None and not WINDOWS_JOB_FAILED:
            try:
                WINDOWS_JOB = WindowsJob()
            except (ImportError, OSError, AttributeError) as error:
                WINDOWS_JOB_FAILED = True
                LOG.debug("windows job object unavailable: %s", error)
        job = WINDOWS_JOB
    if job is not None and not job.add_process(pid):
        LOG.debug("could not add xray (pid %d) to the job object", pid)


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

    windows has no such directory and no permission-free equivalent, so
    it is never reported as disconnected there.
    """
    if IS_WINDOWS:
        return False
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
    if IS_WINDOWS:
        return "windows"
    if is_termux():
        return "termux"
    for name in ("apt-get", "dnf", "pacman", "apk", "zypper"):
        if shutil.which(name):
            return name
    return "other"


# install commands per dependency, keyed by package manager
INSTALL_COMMANDS: dict = {
    "python": {
        "windows": "winget upgrade Python.Python.3.13 (or python.org)",
        "termux": "pkg upgrade python",
        "apt-get": "sudo apt-get install --only-upgrade python3",
        "dnf": "sudo dnf upgrade python3",
        "pacman": "sudo pacman -S python",
        "apk": "sudo apk add --upgrade python3",
        "zypper": "sudo zypper update python3",
        "other": "install python 3.8 or newer from your package manager",
    },
    "tomli": {
        "windows": "py -m pip install tomli",
        "termux": "pip install tomli",
        "apt-get": "sudo apt-get install python3-tomli",
        "dnf": "sudo dnf install python3-tomli",
        "pacman": "sudo pacman -S python-tomli",
        "apk": "sudo apk add py3-tomli",
        "zypper": "sudo zypper install python3-tomli",
        "other": "python3 -m pip install --user tomli",
    },
    "ssl": {
        "windows": "reinstall python from https://www.python.org/downloads/",
        "termux": "pkg install --reinstall python openssl",
        "apt-get": "sudo apt-get install --reinstall python3 libssl3",
        "dnf": "sudo dnf reinstall python3 openssl-libs",
        "pacman": "sudo pacman -S python openssl",
        "apk": "sudo apk add --force-overwrite python3 openssl",
        "zypper": "sudo zypper install --force python3 libopenssl3",
        "other": "reinstall python3 with ssl support",
    },
    "ca-certificates": {
        "windows": "run windows update to refresh root certificates",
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
    if IS_WINDOWS:
        # python loads the windows certificate store into its contexts
        stats = ssl.create_default_context().cert_store_stats()
        return stats.get("x509_ca", 0) > 0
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

    # platform: linux, termux and windows (python 3.13+ reports "android")
    supported = IS_WINDOWS or sys.platform.startswith(("linux", "android"))
    if not (supported or is_termux()):
        print(f"{APP_NAME}: only linux, windows and termux are supported")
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
        "x86": "32",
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

    # windows builds exist for x86, x86-64 and arm64
    if IS_WINDOWS:
        if arch not in ("32", "64", "arm64-v8a"):
            return ""
        return f"Xray-windows-{arch}.zip"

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
            **HIDE_WINDOW_OPTIONS,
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
    if IS_WINDOWS:
        system = "windows"
    else:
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
        wanted = {XRAY_BINARY_NAME, "geoip.dat", "geosite.dat", "LICENSE"}
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            for member in bundle.namelist():
                base = os.path.basename(member)
                if base not in wanted:
                    continue
                target = os.path.join(XRAY_DIR, base)
                with open(target + ".part", "wb") as handle:
                    handle.write(bundle.read(member))
                replace_file(target + ".part", target)
        if not IS_WINDOWS:
            os.chmod(XRAY_PATH, 0o755)
    except Exception as error:  # network, parsing or filesystem problems
        print(f"{APP_NAME}: could not download xray: {error}")
        link = direct_url or "https://github.com/XTLS/Xray-core/releases"
        print(
            f"  download the zip for your system manually from\n"
            f"  {link}\n"
            f"  and extract '{XRAY_BINARY_NAME}' and the .dat files into\n"
            f"  {XRAY_DIR}"
        )
        sys.exit(1)

    version_line = xray_version_line()
    if not version_line:
        print(f"{APP_NAME}: the downloaded xray binary does not run here")
        sys.exit(1)
    LOG.info("installed xray: %s", version_line)


# extra root certificates (windows only)
#
# python verifies TLS with the roots that are already in the Windows certificate
# store, but Windows installs many roots lazily, when its own APIs first need
# them. on a fresh install a site may therefore fail to verify in python. an
# extra bundle of mozilla's roots closes that gap. xray is not affected, it asks
# Windows to build the certificate chain.

CA_BUNDLE_PATH: str = os.path.join(SCRIPT_DIR, "cacert.pem")
CA_BUNDLE_MAX_AGE_S: float = 90 * 24 * 3600.0

# (bundle url, url of its sha256 digest or "" when there is none)
CA_BUNDLE_SOURCES: list = [
    ("https://curl.se/ca/cacert.pem", "https://curl.se/ca/cacert.pem.sha256"),
    (
        "https://raw.githubusercontent.com/certifi/python-certifi/"
        "master/certifi/cacert.pem",
        "",
    ),
]


def certifi_bundle_path() -> str:
    """path of the bundle of the optional certifi package, or ''."""
    try:
        path = importlib.import_module("certifi").where()
    except (ImportError, AttributeError, OSError):
        return ""
    return path if os.path.isfile(path) else ""


def extra_ca_file() -> str:
    """the extra root bundle to load on windows: certifi's, else ours."""
    if not IS_WINDOWS:
        return ""
    if certifi_bundle_path():
        return certifi_bundle_path()
    return CA_BUNDLE_PATH if os.path.isfile(CA_BUNDLE_PATH) else ""


def download_ca_bundle() -> bytes:
    """download and validate a root bundle from the first source that works.

    a source with a published sha256 digest must match it. every bundle
    must parse and contain certificates before it is accepted.
    """
    last_error: Exception = RuntimeError("no source")
    for bundle_url, digest_url in CA_BUNDLE_SOURCES:
        try:
            data = http_get_bytes(bundle_url, 30.0)
            if digest_url:
                digest_text = http_get_bytes(digest_url, 30.0).decode(
                    "ascii", "replace"
                )
                match = re.match(r"\s*([0-9a-fA-F]{64})", digest_text)
                if match is None:
                    raise RuntimeError("no sha256 digest published")
                if match.group(1).lower() != hashlib.sha256(data).hexdigest():
                    raise RuntimeError("sha256 digest mismatch")
            probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            probe.load_verify_locations(cadata=data.decode("ascii"))
            if probe.cert_store_stats().get("x509_ca", 0) < 10:
                raise RuntimeError("the bundle holds too few certificates")
            return data
        except (OSError, RuntimeError, ValueError, ssl.SSLError) as error:
            last_error = error
            LOG.debug("root bundle from %s failed: %s", bundle_url, error)
    raise RuntimeError(str(last_error))


def ensure_ca_bundle() -> None:
    """windows: fetch mozilla's root list once, and renew it when old.

    best effort: on failure the windows store alone is used, and an
    older bundle (if any) stays in place. certifi, when installed,
    replaces this download.
    """
    if not IS_WINDOWS or not settings.verify_tls or certifi_bundle_path():
        return
    try:
        age_s = time.time() - os.path.getmtime(CA_BUNDLE_PATH)
    except OSError:
        age_s = math.inf
    if age_s < CA_BUNDLE_MAX_AGE_S:
        return
    try:
        data = download_ca_bundle()
        with open(CA_BUNDLE_PATH + ".part", "wb") as handle:
            handle.write(data)
        replace_file(CA_BUNDLE_PATH + ".part", CA_BUNDLE_PATH)
    except (OSError, RuntimeError) as error:
        LOG.warning(
            "could not download extra root certificates (%s), using the "
            "windows certificate store only. if https fails with "
            "certificate errors, run 'py -m pip install certifi'",
            error,
        )
        return
    with TLS_LOCK:
        TLS_CONTEXTS.clear()  # rebuilt with the new bundle on next use
    LOG.info("installed extra root certificates: %s", CA_BUNDLE_PATH)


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
            replace_file(target + ".part", target)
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

        # build the utc offset by hand, because %z of strftime may print
        # a time zone name instead of +hhmm on windows
        offset_s = local_time.tm_gmtoff or 0
        sign = "-" if offset_s < 0 else "+"
        hours, remainder_s = divmod(abs(offset_s), 3600)
        offset_text = "%s%02d%02d" % (sign, hours, remainder_s // 60)
        template = datefmt or "%Y-%m-%d  %H:%M:%S %z"
        return time.strftime(template.replace("%z", offset_text), local_time)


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
        'listen_addr = "127.0.0.1:10505"  # 127.0.0.1: only this device, ',
        "                                 # 0.0.0.0: everything on LAN",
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
        "refresh_interval_min = 60",
        "recheck_interval_min = 1  # 0 disables rechecks",
        "crisis_timeout_min = 15",
        "crisis_check_urls = [",
        '  { url = "https://www.google.com/generate_204", '
        "status_code = 204 },",
        "]",
        "max_checks_per_refresh = 200",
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
    recheck_interval_min: float
    crisis_timeout_min: float
    crisis_check_urls: list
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
        "recheck_interval_min",
        "crisis_timeout_min",
        "crisis_check_urls",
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
        "recheck_interval_min": 1,
        "crisis_timeout_min": 15,
        "crisis_check_urls": [
            {
                "url": "https://www.google.com/generate_204",
                "status_code": 204,
            },
        ],
        "max_checks_per_refresh": 200,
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
    "recheck_active_config_interval_min": (
        "renamed to 'recheck_interval_min'"
    ),
    "recheck_active_config_interval_sec": (
        "renamed to 'recheck_interval_min' and now counts "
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
        configs, "configs", "recheck_interval_min", "float"
    )
    crisis_timeout = read_value(
        configs, "configs", "crisis_timeout_min", "float"
    )
    max_checks = read_value(
        configs, "configs", "max_checks_per_refresh", "int"
    )
    if recheck < 0:
        raise ConfigError(
            "[configs] 'recheck_interval_min' must be >= 0 "
            "(0 disables rechecks)"
        )
    if crisis_timeout <= 0:
        raise ConfigError(
            "[configs] 'crisis_timeout_min' must be positive"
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
    if workers < 1:
        raise ConfigError("[configs] 'max_concurrent_checks' must be >= 1")
    if top_n < 0:
        raise ConfigError(
            "[configs] 'top_configs_to_speed_test_after_refresh' must be >= 0"
        )

    # each check/speed-test list uses the same table format
    check_urls = parse_check_urls(configs, "check_urls")
    crisis_check_urls = parse_check_urls(
        configs, "crisis_check_urls"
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
        recheck_interval_min=recheck,
        crisis_timeout_min=crisis_timeout,
        crisis_check_urls=crisis_check_urls,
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
        replace_file(temp_path, path)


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
    # window had at least one check and none of them failed. a window with
    # no checks at all counts as failed.
    recent_checks: list = field(default_factory=list)
    # stable-clock start of the currently open refresh window
    window_started_at: float = field(
        default_factory=lambda: stable_clock_s()
    )
    window_checked: bool = False  # a check ran in the open window
    window_failed: bool = False  # a check failed in the open window
    # failed checks in a row, reset by a passed check (not window based)
    consecutive_fails: int = 0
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
crisis_until_s: float | None = None

# set (stable clock) from the first crisis refresh until a refresh is not a
# crisis: during this outage the window clock and history, and the failure
# counts, do not change
windows_frozen_since_s: float | None = None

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

# (windows has no resolv.conf, but xray uses the system resolver there)
NEEDS_BUILTIN_DNS: bool = (
    not IS_WINDOWS and not os.path.exists("/etc/resolv.conf")
)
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

    # xray on windows reads the system certificate store by itself
    if "SSL_CERT_FILE" not in env and not IS_WINDOWS:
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
                **popen_platform_options(),
            )
        except OSError as error:
            return f"cannot execute xray: {error}"
        attach_to_windows_job(self.process.pid)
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
            extra_file = extra_ca_file() if verify else ""
            if extra_file:
                try:
                    context.load_verify_locations(cafile=extra_file)
                except (OSError, ssl.SSLError) as error:
                    LOG.warning(
                        "cannot load extra root certificates %s: %s",
                        extra_file, error,
                    )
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


def check_direct_urls(urls: list, cfg: Settings) -> bool:
    """check every URL directly, without starting Xray or using SOCKS."""
    for item in urls:
        try:
            result = fetch(
                item.url,
                None,
                None,
                cfg.timeout_sec,
                cfg.max_redirects,
                cfg.verify_tls,
                CHECK_MAX_BYTES,
                cfg.user_agent,
            )
        except FetchError as error:
            LOG.debug("direct check failed: %s", error)
            return False
        if not verify_response(item, result):
            LOG.debug("direct check failed (verification): %s", item.url)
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
        changed = (
            bool(config.recent_checks)
            or config.window_checked
            or config.window_failed
        )
        config.recent_checks.clear()
        config.window_checked = False
        config.window_failed = False
        config.window_started_at = now_s
        return changed

    if windows_frozen_since_s is not None:
        return False  # the window clock is paused during an outage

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
    # the pending checks belong to the first elapsed window, which passed
    # only if it had checks and none failed. later elapsed windows had no
    # checks observed at all, so they count as failed.
    fresh = [config.window_checked and not config.window_failed]
    fresh.extend([False] * min(completed - 1, limit))
    config.recent_checks.extend(fresh)
    if len(config.recent_checks) > limit:
        del config.recent_checks[:-limit]
    config.window_checked = False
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


def thaw_windows_locked() -> bool:
    """end the outage freeze and resume the window clock (hold STATE_LOCK).

    the time spent frozen is not counted, so no window closes for it.
    """
    global windows_frozen_since_s
    if windows_frozen_since_s is None:
        return False
    now_s = stable_clock_s()
    paused_s = max(0.0, now_s - windows_frozen_since_s)
    for config in configs:
        # a config added during the outage only pauses since it was added
        open_s = max(0.0, now_s - config.window_started_at)
        config.window_started_at += min(paused_s, open_s)
    windows_frozen_since_s = None
    bump_rev()
    return True


def dump_state_locked() -> str:
    """serialize the persistent state (caller holds STATE_LOCK)."""
    lines = [
        "# v2tired state, managed automatically",
        "version = 1",
        "auto_select = " + toml_text(auto_select),
        "active_key = " + toml_text(active_key or ""),
        "active_name = " + toml_text(active_name),
        "active_link = " + toml_text(active_link),
    ]
    if windows_frozen_since_s is not None:
        lines.append(
            "windows_frozen_since = "
            + toml_text(float(windows_frozen_since_s))
        )
    lines.append("")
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
            "window_checked = " + toml_text(config.window_checked),
            "window_failed = " + toml_text(config.window_failed),
            "consecutive_fails = " + toml_text(config.consecutive_fails),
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
    global windows_frozen_since_s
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
            replace_file(STATE_PATH, backup)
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

            # old state files have no window_checked: treat their open
            # window as checked, like the old "empty window passes" rule
            config.window_checked = bool(item.get("window_checked", True))
            try:
                config.consecutive_fails = max(
                    0, int(item.get("consecutive_fails", 0))
                )
            except (TypeError, ValueError):
                pass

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

        # an outage was going on when the state was saved
        frozen = data.get("windows_frozen_since")
        windows_frozen_since_s = None
        if frozen is not None:
            now_s = stable_clock_s()
            try:
                frozen_s = float(frozen)
            except (TypeError, ValueError):
                frozen_s = now_s
            if not math.isfinite(frozen_s) or not 0 < frozen_s <= now_s:
                frozen_s = now_s
            windows_frozen_since_s = frozen_s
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
refresh_requested_by_recheck: bool = False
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
    """count the failed checks in a row, newest first."""
    return config.consecutive_fails


def should_prune_config(config: Config, cfg: Settings) -> bool:
    """true when a config reached the failure limit and is not protected."""
    limit = cfg.max_consecutive_fails
    return (
        limit > 0
        and config.key != active_key
        and not config.pinned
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
    in_refresh: bool = False,
) -> None:
    """record check results and the outcome of the latest speed test.

    during an outage the window history and failure count are frozen, so
    only checks of a refresh are recorded there. if that refresh is a
    crisis too, they are restored afterwards.
    """
    if check_result is not None:
        ok, check_time = check_result
        config.checked = True
        if in_refresh or windows_frozen_since_s is None:
            advance_config_window(config, cfg)
            config.window_checked = True
            if ok:
                config.consecutive_fails = 0
            else:
                config.window_failed = True
                config.consecutive_fails += 1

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
        update_config_score(
            config, cfg, check_result=outcome, in_refresh=True
        )
        bump_rev()


def config_window_state(config: Config) -> tuple:
    """snapshot the window history and failure streak of a config."""
    return (
        list(config.recent_checks),
        config.window_started_at,
        config.window_checked,
        config.window_failed,
        config.consecutive_fails,
    )


def restore_config_window_state(config: Config, state: tuple) -> None:
    """restore one config to a snapshot from config_window_state().

    check time, speed and the checked flag are left as they are.
    """
    (
        config.recent_checks,
        config.window_started_at,
        config.window_checked,
        config.window_failed,
        config.consecutive_fails,
    ) = state


def restore_if_crisis(
    snapshot: list, previous_states: dict
) -> bool:
    """restore the pre-refresh window state when a refresh is a crisis."""
    global windows_frozen_since_s
    with STATE_LOCK:
        if any(item.check_time < 999.0 for item in snapshot):
            return False
        text = (
            f"crisis: all {len(snapshot)} samples failed; restoring their "
            f"window histories and failure counts, which stay frozen until a "
            f"refresh is not a crisis."
        )

        # freeze now, so the saver loop cannot close windows meanwhile
        if windows_frozen_since_s is None:
            windows_frozen_since_s = stable_clock_s()
        blocked = {item.key for item in blocked_configs}
        for item in snapshot:
            restore_config_window_state(item, previous_states[id(item)])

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
    returns (selected configs, whether the refresh became a crisis).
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
            id(item): config_window_state(item) for item in snapshot
        }
        refresh_phase = phase
        refresh_done, refresh_total = 0, len(snapshot)
        bump_rev()
    with ThreadPoolExecutor(max_workers=cfg.max_concurrent_checks) as pool:
        futures = [pool.submit(check_task, item, cfg) for item in snapshot]
        for future in futures:
            future.result()
    crisis = False
    if selected is None and snapshot and not aborted():
        crisis = restore_if_crisis(snapshot, previous_states)
    return snapshot, crisis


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


def finish_refresh(cfg: Settings, crisis: bool = False) -> None:
    """prune, sort and pick the active config."""
    with STATE_LOCK:
        if not crisis and thaw_windows_locked():
            LOG.info("crisis is over, the window history resumes")
        advance_all_check_windows(cfg)
        prune_failed_configs(cfg)
        configs.sort(
            key=lambda item: (-item.score(), item.check_time)
        )
        wanted = auto_select and not crisis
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
            0 if crisis
            else sum(1 for c in configs if c.check_time < 999.0)
        )
        total = len(configs)
    LOG.info("refresh finished: %d configs, %d working", total, working)


def run_refresh(recheck_triggered: bool = False) -> None:
    """run a refresh without overlapping another scoring operation."""
    with REFRESH_LOCK:
        run_refresh_locked(recheck_triggered)


def run_refresh_locked(recheck_triggered: bool = False) -> None:
    """one full refresh: sources, checks, prune, select."""
    global refresh_running, refresh_phase, refresh_done, refresh_total
    global network_outage_reported
    CANCEL_REFRESH.clear()
    crisis_to_enter = False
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
        checked, crisis = run_checks(cfg)
        if aborted():
            return
        if not crisis:
            run_speed_tests(cfg, checked)
            if aborted():
                return
        finish_refresh(cfg, crisis=crisis)
        crisis_to_enter = crisis and recheck_triggered
    finally:
        watch_stop.set()
        with STATE_LOCK:
            refresh_running = False
            refresh_phase = ""
            bump_rev()
        if not STOP.is_set():
            CANCEL_REFRESH.clear()
        flush_state()
    if crisis_to_enter:
        enter_crisis(cfg)


def request_refresh(
    clear: bool = False, recheck_triggered: bool = False
) -> bool:
    """ask the scheduler to refresh now; false if one is already running."""
    global refresh_requested, refresh_requested_by_recheck
    with STATE_LOCK:
        if clear:
            CANCEL_REFRESH.set()
            kill_temporary_processes()
            configs.clear()
            bump_rev()
        elif refresh_running:
            return False
        refresh_requested = True
        if clear:
            refresh_requested_by_recheck = False
        else:
            refresh_requested_by_recheck = (
                refresh_requested_by_recheck or recheck_triggered
            )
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


def expire_crisis_if_needed() -> bool:
    """end crisis mode once its boot-time deadline has passed."""
    global crisis_until_s
    now_s = stable_clock_s()
    with STATE_LOCK:
        expired = (
            crisis_until_s is not None and now_s >= crisis_until_s
        )
        if expired:
            crisis_until_s = None
    if expired:
        LOG.info("crisis mode timed out")
    return expired


def enter_crisis(cfg: Settings) -> None:
    """mark a recheck-triggered all-failing refresh as a crisis."""
    global crisis_until_s
    timeout_min = cfg.crisis_timeout_min
    with STATE_LOCK:
        crisis_until_s = stable_clock_s() + timeout_min * SEC_PER_MIN
    LOG.warning(
        "entering crisis mode for %g minutes", timeout_min
    )


def recheck_active() -> None:
    """recheck the active config or find one when the proxy is inactive."""
    global crisis_until_s
    expire_crisis_if_needed()
    with STATE_LOCK:
        cfg = settings
        in_crisis = crisis_until_s is not None
        if not in_crisis:
            link, key, name = active_link, active_key, active_name
            busy = refresh_running
            select_best = auto_select
            active_config = find_config(key) if link else None

            # the latest check of the active config failed
            active_failed = (
                active_config is not None
                and active_config.checked
                and active_config.check_time >= 999.0
            )
            if not link:
                best = (
                    max(configs, key=lambda item: item.score())
                    if configs else None
                )
            elif busy and active_failed:
                # the failed active config must not pick itself again
                best = max(
                    (item for item in configs if item is not active_config),
                    key=lambda item: item.score(),
                    default=None,
                )
            else:
                best = None
    if in_crisis:
        crisis_check_passed = check_direct_urls(
            cfg.crisis_check_urls, cfg
        )
        expire_crisis_if_needed()
        if crisis_check_passed:
            with STATE_LOCK:
                was_in_crisis = crisis_until_s is not None
                if was_in_crisis:
                    crisis_until_s = None
                already_running = refresh_running
            if was_in_crisis:
                LOG.info("crisis is over")
                if not already_running:
                    request_refresh()
        return
    if busy:
        # no active config, or its latest check failed
        if (not link or active_failed) and select_best and best is not None:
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
        request_refresh(recheck_triggered=True)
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
    request_refresh(recheck_triggered=True)


def recheck_loop() -> None:
    """background thread running recheck_active() on its own interval."""
    last_s = stable_clock_s()
    while not STOP.wait(1.0):
        expire_crisis_if_needed()
        with STATE_LOCK:
            interval_s = (
                settings.recheck_interval_min * SEC_PER_MIN
            )
        if interval_s <= 0:
            continue
        if stable_clock_s() - last_s < interval_s:
            continue
        try:
            recheck_active()
        except Exception:
            LOG.exception("recheck of the active config failed")
        last_s = stable_clock_s()


# a blocking wait is not interrupted by ctrl+c on windows, so the main
# thread wakes up more often there to notice the signal quickly
MAIN_WAIT_MAX_S: float = 0.5 if IS_WINDOWS else 5.0


def scheduler_loop() -> None:
    """run refreshes at startup, on request, and every interval.

    all timing uses stable_clock_s(), which ignores wall-clock changes and
    keeps counting while a phone sleeps. waits stay at a few seconds at
    most so requests and setting changes are noticed quickly.
    """
    global refresh_requested, refresh_requested_by_recheck
    global last_refresh_end
    while not STOP.is_set():
        now_s = stable_clock_s()
        with STATE_LOCK:
            interval_s = settings.refresh_interval_min * SEC_PER_MIN
            due_s = (
                last_refresh_end + interval_s
                if last_refresh_end is not None else 0.0
            )
            requested = refresh_requested
            recheck_triggered = refresh_requested_by_recheck
        if requested or now_s >= due_s:
            with STATE_LOCK:
                refresh_requested = False
                refresh_requested_by_recheck = False
            try:
                run_refresh(recheck_triggered=recheck_triggered)
            except Exception:
                LOG.exception("refresh failed")
            # the interval timer restarts once the refresh is finished
            with STATE_LOCK:
                last_refresh_end = stable_clock_s()
                bump_rev()
            continue
        WAKE.wait(min(MAIN_WAIT_MAX_S, max(0.0, due_s - now_s)))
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
        # on windows SO_REUSEADDR would let a second instance bind the
        # same port instead of failing, so it stays off there
        allow_reuse_address = not IS_WINDOWS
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
            try:
                with open(INDEX_PATH, "rb") as handle:
                    body = handle.read()
            except OSError as error:
                LOG.error("could not read index.html: %s", error)
                self.send_bytes(
                    500, b"index.html is not available",
                    "text/plain; charset=utf-8"
                )
                return
            self.send_bytes(200, body, "text/html; charset=utf-8")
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
            "and 'xray' (with .exe on Windows). on Android, tell your VPN to "
            "bypass the Termux app."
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
    ensure_ca_bundle()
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
    if hasattr(signal, "SIGBREAK"):  # ctrl+break on windows
        signal.signal(signal.SIGBREAK, handle_signal)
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


# control panel favicon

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



if __name__ == "__main__":
    sys.exit(main())
