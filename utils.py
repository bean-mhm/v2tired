"""platform detection, process helpers and bundled asset management."""

from __future__ import annotations

import hashlib
import importlib
import io
import logging
import math
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from typing import Any, Callable

IS_WINDOWS: bool = sys.platform == "win32"
APP_NAME: str = "v2tired"
VERSION: str = "0.1"
MIN_PYTHON: tuple = (3, 8)
SCRIPT_DIR: str = os.path.dirname(os.path.abspath(__file__))
VAR_DIR: str = os.path.join(SCRIPT_DIR, "var")
INDEX_PATH: str = os.path.join(SCRIPT_DIR, "index.html")
SETTINGS_PATH: str = os.path.join(VAR_DIR, "settings.toml")
STATE_PATH: str = os.path.join(VAR_DIR, "state.toml")
LOCAL_CONFIGS_PATH: str = os.path.join(VAR_DIR, "local-configs.txt")
LOG_PATH: str = os.path.join(VAR_DIR, "log.txt")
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
SOURCE_MAX_BYTES: int = 32 * 1024**2
CHECK_MAX_BYTES: int = 2 * 1024**3
SEC_PER_MIN: float = 60.0

LOG: logging.Logger = logging.getLogger(APP_NAME)

# set by check_environment(), these modules are optional at import time
ssl: Any = None


# stable clock for all interval timing

def pick_stable_clock() -> Callable[[], float]:
    """return a clock that never jumps and keeps counting during sleep.

    CLOCK_BOOTTIME keeps running while a phone is suspended. the plain
    monotonic clock stops then, and the wall clock can be stepped
    forwards or backwards by the system, so neither is dependable for
    "run again in N minutes" on Android.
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


# Windows helpers (harmless no-ops on the other platforms)

def replace_file(source: str, target: str) -> None:
    """OS.replace that retries briefly on Windows.

    Windows refuses to replace a file while another handle holds it open
    (a reader of settings.toml, an antivirus scan), so give it a few tries.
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

    on POSIX a new session stops ctrl+c in the terminal from reaching
    Xray. on Windows a new process group and no console window do the same
    (and no console window pops up for every temporary Xray).
    """
    if IS_WINDOWS:
        return {
            "creationflags": (
                subprocess.CREATE_NEW_PROCESS_GROUP
                | subprocess.CREATE_NO_WINDOW
            )
        }
    return {"start_new_session": True}


# used for short helper commands that need to stay invisible
HIDE_WINDOW_OPTIONS: dict = (
    {"creationflags": subprocess.CREATE_NO_WINDOW}
    if IS_WINDOWS else {}
)


def job_limit_structures() -> tuple:
    """ctypes layouts of the job object extended limit information.

    fixed-width types are used on purpose: DWORD is 32 bits on Windows,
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
    """job object that kills every process in it once Python is gone.

    Xray children are added to it, so closing the console window or
    killing Python never leaves an orphaned Xray.exe holding the SOCKS
    port. when anything here fails, Xray simply runs without the job.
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
    """make sure a child process dies together with Python (Windows)."""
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


# environment detection and dependency checks

def is_termux() -> bool:
    """true when running inside Termux on Android."""
    prefix = os.environ.get("PREFIX", "")
    return "com.termux" in prefix or "TERMUX_VERSION" in os.environ


def is_android() -> bool:
    """true on any Android environment (Termux included)."""
    return (
        is_termux()
        or hasattr(sys, "getandroidapilevel")
        or "ANDROID_ROOT" in os.environ
    )


def _android_network_is_disconnected() -> bool:
    """inspect interface flags using Android's unprivileged socket ioctl."""
    try:
        import fcntl

        interfaces = socket.if_nameindex()
        if not interfaces:
            return True

        SIOCGIFFLAGS: int = 0x8913
        IFF_UP: int = 0x1
        IFF_LOOPBACK: int = 0x8
        IFF_RUNNING: int = 0x40
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            for _index, name in interfaces:
                request = struct.pack(
                    "16sH22x", name.encode("ascii")[:15], 0
                )
                try:
                    response = fcntl.ioctl(
                        probe.fileno(), SIOCGIFFLAGS, request
                    )
                except OSError:
                    return False
                flags = struct.unpack_from("H", response, 16)[0]
                if flags & IFF_LOOPBACK:
                    continue
                if flags & IFF_UP and flags & IFF_RUNNING:
                    return False
        return True
    except (ImportError, OSError, struct.error, UnicodeError):
        # inability to inspect an interface must not cancel a refresh
        return False


def _windows_network_is_disconnected() -> bool:
    """inspect adapter operational state through the Windows IP Helper API."""
    try:
        import ctypes

        class IpAdapterAddresses(ctypes.Structure):
            pass

        IpAdapterAddressesPointer = ctypes.POINTER(IpAdapterAddresses)
        IpAdapterAddresses._fields_ = [
            ("length", ctypes.c_uint32),
            ("if_index", ctypes.c_uint32),
            ("next", IpAdapterAddressesPointer),
            ("adapter_name", ctypes.c_void_p),
            ("first_unicast_address", ctypes.c_void_p),
            ("first_anycast_address", ctypes.c_void_p),
            ("first_multicast_address", ctypes.c_void_p),
            ("first_dns_server_address", ctypes.c_void_p),
            ("dns_suffix", ctypes.c_void_p),
            ("description", ctypes.c_void_p),
            ("friendly_name", ctypes.c_void_p),
            ("physical_address", ctypes.c_ubyte * 8),
            ("physical_address_length", ctypes.c_uint32),
            ("flags", ctypes.c_uint32),
            ("mtu", ctypes.c_uint32),
            ("if_type", ctypes.c_uint32),
            ("oper_status", ctypes.c_uint32),
        ]

        iphlpapi = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
        get_adapters = iphlpapi.GetAdaptersAddresses
        get_adapters.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        get_adapters.restype = ctypes.c_uint32

        # GAA_FLAG_INCLUDE_ALL_INTERFACES also returns adapters without an
        # address-family binding. 15 KiB is Microsoft's recommended buffer.
        GAA_FLAG_INCLUDE_ALL_INTERFACES: int = 0x0100
        ERROR_BUFFER_OVERFLOW: int = 111
        ERROR_NO_DATA: int = 232
        IF_TYPE_SOFTWARE_LOOPBACK: int = 24
        IF_OPER_STATUS_UP: int = 1
        buffer_size: int = 15 * 1024
        buffer = ctypes.create_string_buffer(buffer_size)
        size = ctypes.c_uint32(buffer_size)
        result: int = get_adapters(
            0, GAA_FLAG_INCLUDE_ALL_INTERFACES, None,
            ctypes.cast(buffer, ctypes.c_void_p),
            ctypes.byref(size),
        )
        if result == ERROR_BUFFER_OVERFLOW:
            if size.value == 0:
                return False
            buffer = ctypes.create_string_buffer(size.value)
            result = get_adapters(
                0, GAA_FLAG_INCLUDE_ALL_INTERFACES, None,
                ctypes.cast(buffer, ctypes.c_void_p),
                ctypes.byref(size),
            )
        if result == ERROR_NO_DATA:
            return True
        if result != 0:
            return False

        adapter = ctypes.cast(
            buffer, IpAdapterAddressesPointer
        )
        while adapter:
            current = adapter.contents
            if current.length < ctypes.sizeof(IpAdapterAddresses):
                return False
            if current.if_type != IF_TYPE_SOFTWARE_LOOPBACK:
                if current.oper_status == IF_OPER_STATUS_UP:
                    return False
            adapter = current.next
        return True
    except Exception:
        # unsupported or unavailable API: skip the outage check safely
        return False


def network_is_disconnected(net_dir: str = "/sys/class/net") -> bool:
    """detect a device with every non-loopback network interface down.

    Linux reads interface operational state from sysfs. Android uses
    SIOCGIFFLAGS, which Android permits to unprivileged apps. Windows uses
    GetAdaptersAddresses and its adapter operational status. These checks
    need no extra permissions; inspection failures return false.
    """
    if IS_WINDOWS:
        return _windows_network_is_disconnected()
    if is_android():
        return _android_network_is_disconnected()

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
    """check that Python can find a bundle of trusted root certificates."""
    if IS_WINDOWS:
        # Python loads the Windows certificate store into its contexts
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
    for path in directories:
        if not path or not os.path.isdir(path):
            continue
        try:
            if os.listdir(path):
                return True
        except OSError:
            continue
    return False


def check_environment() -> None:
    """verify Python, packages and the platform, or tell how to fix."""
    global ssl
    problems: list = []

    # platform: Linux, Termux and Windows (Python 3.13+ reports "Android")
    supported = IS_WINDOWS or sys.platform.startswith(("linux", "android"))
    if not (supported or is_termux()):
        print(f"{APP_NAME}: only linux, windows and termux are supported")
        sys.exit(1)

    # Python version
    if sys.version_info < MIN_PYTHON:
        problems.append(
            (
                "python %d.%d or newer is required (found %d.%d)"
                % (MIN_PYTHON + sys.version_info[:2]),
                install_hint("python"),
            )
        )

    # TOML parser: tomllib (Python 3.11+) or the tomli package
    for module_name in ("tomllib", "tomli"):
        try:
            importlib.import_module(module_name)
            break
        except ImportError:
            continue
    else:
        problems.append(
            ("python package 'tomli' is missing", install_hint("tomli"))
        )

    # SSL support and a root certificate bundle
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

    # Xray needs a known CPU architecture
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


# Xray binary

def xray_asset_name() -> str:
    """return the release asset name for this CPU, or '' if unknown."""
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

    # Windows builds exist for x86, x86-64 and arm64
    if IS_WINDOWS:
        if arch not in ("32", "64", "arm64-v8a"):
            return ""
        return f"Xray-windows-{arch}.zip"

    # Android builds exist for arm64 and amd64 only
    if is_android() and arch in ("arm64-v8a", "64"):
        arch = "arm64-v8a" if arch == "arm64-v8a" else "amd64"
        return f"Xray-android-{arch}.zip"
    return f"Xray-linux-{arch}.zip"


def xray_version_line() -> str:
    """return the first line of 'Xray version', or '' if it won't run."""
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


def download_headers(user_agent: str | None = None) -> dict:
    """request headers for release, certificate and font downloads."""
    return {"User-Agent": user_agent or DEFAULT_USER_AGENT}


def http_get_bytes(
    url: str, timeout_s: float = 60.0,
    user_agent: str | None = None,
) -> bytes:
    """plain HTTPS download used for releases (always verified)."""
    request = urllib.request.Request(
        url, headers=download_headers(user_agent)
    )
    with urllib.request.urlopen(request, timeout=timeout_s) as response:
        return response.read()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """make urllib report a redirect instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def resolve_xray_release(
    asset: str, user_agent: str | None = None
) -> tuple:
    """return (version tag, direct download URL) of the latest release.

    the 'latest/download' URL redirects to the versioned one, which also
    pins the archive and its digest to the same release.
    """
    request = urllib.request.Request(
        XRAY_DOWNLOAD_BASE + asset,
        headers=download_headers(user_agent),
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


def ensure_xray(
    force: bool = False, user_agent: str | None = None
) -> None:
    """download the Xray binary for this system unless already present."""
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
        # the 'latest/download' redirect needs no API call (no rate limit)
        tag, direct_url = resolve_xray_release(asset, user_agent)
        print(
            f"{APP_NAME}: downloading xray {tag} for {system}/"
            f"{platform.machine()} ({asset}) ..."
        )
        print(f"  direct link: {direct_url}")
        if version_line:
            print(f"  replacing the installed {version_line}")
        archive = http_get_bytes(direct_url, 300.0, user_agent)

        # verify the SHA-256 digest published with the release; an archive
        # that cannot be verified is never installed
        digest_text = http_get_bytes(
            direct_url + ".dgst", 30.0, user_agent
        ).decode(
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


# extra root certificates (Windows only)
#
# Python verifies TLS with the roots that are already in the Windows certificate
# store, but Windows installs many roots lazily, when its own APIs first need
# them. on a fresh install a site may therefore fail to verify in Python. an
# extra bundle of Mozilla's roots closes that gap. Xray is not affected, it asks
# Windows to build the certificate chain.

CA_BUNDLE_PATH: str = os.path.join(SCRIPT_DIR, "cacert.pem")
CA_BUNDLE_MAX_AGE_S: float = 90 * 24 * 3600.0

# (bundle URL, URL of its SHA-256 digest or "" when there is none)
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
    """the extra root bundle to load on Windows: certifi's, else ours."""
    if not IS_WINDOWS:
        return ""
    if certifi_bundle_path():
        return certifi_bundle_path()
    return CA_BUNDLE_PATH if os.path.isfile(CA_BUNDLE_PATH) else ""


def download_ca_bundle(user_agent: str | None = None) -> bytes:
    """download and validate a root bundle from the first source that works.

    a source with a published SHA-256 digest must match it. every bundle
    must parse and contain certificates before it is accepted.
    """
    last_error: Exception = RuntimeError("no source")
    for bundle_url, digest_url in CA_BUNDLE_SOURCES:
        try:
            data = http_get_bytes(bundle_url, 30.0, user_agent)
            if digest_url:
                digest_text = http_get_bytes(
                    digest_url, 30.0, user_agent
                ).decode(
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


def ensure_ca_bundle(
    verify_tls: bool, user_agent: str | None = None
) -> bool:
    """Windows: fetch Mozilla's root list once, and renew it when old.

    best effort: on failure the Windows store alone is used, and an
    older bundle (if any) stays in place. certifi, when installed,
    replaces this download.
    """
    if not IS_WINDOWS or not verify_tls or certifi_bundle_path():
        return False
    try:
        age_s = time.time() - os.path.getmtime(CA_BUNDLE_PATH)
    except OSError:
        age_s = math.inf
    if age_s < CA_BUNDLE_MAX_AGE_S:
        return False
    try:
        data = download_ca_bundle(user_agent)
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
        return False
    LOG.info("installed extra root certificates: %s", CA_BUNDLE_PATH)
    return True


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


def download_fonts(
    missing: list, user_agent: str | None = None
) -> None:
    """fetch font files; give up quietly after the first failure."""
    for relative, upstream in missing:
        target = os.path.join(FONTS_DIR, *relative.split("/"))
        try:
            data = http_get_bytes(
                FONT_BASE_URL + upstream, 8.0, user_agent
            )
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


def ensure_fonts(user_agent: str | None = None) -> None:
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
            target=download_fonts,
            args=(missing, user_agent), daemon=True
        ).start()
