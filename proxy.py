"""Xray process management, SOCKS transport and HTTP fetching."""

from __future__ import annotations

import atexit
import collections
import copy
import errno
import hashlib
import http.client
import importlib
import json
import logging
import os
import re
import select
import socket
import struct
import subprocess
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable

from utils import APP_NAME
from settings import (
    CheckUrl, Settings, convert_domain_line, convert_geosite_line,
    convert_ip_line,
)
from share_links import parse_share_link
from utils import (
    CHECK_MAX_BYTES, IS_WINDOWS, XRAY_DIR, XRAY_PATH,
    attach_to_windows_job, extra_ca_file, popen_platform_options,
)

LOG: logging.Logger = logging.getLogger(APP_NAME)
XRAY_LOG: logging.Logger = logging.getLogger(f"{APP_NAME}.xray")

XRAY_TIMESTAMP_RE: re.Pattern = re.compile(
    r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?\s*"
)
XRAY_LEVEL_PREFIX_RE: re.Pattern = re.compile(
    r"^\[(Debug|Info|Warning|Error)\]\s*"
)
XRAY_LOG_LEVELS: dict = {
    "Debug": logging.DEBUG,
    "Info": logging.INFO,
    "Warning": logging.WARNING,
    "Error": logging.ERROR,
}


def strip_xray_timestamp(line: str) -> str:
    """remove Xray's own timestamp; our formatter adds one."""
    return XRAY_TIMESTAMP_RE.sub("", line, count=1)


def parse_xray_log_line(line: str) -> tuple:
    """return an Xray log's severity and message without its prefix."""
    match = XRAY_LEVEL_PREFIX_RE.match(line)
    if match is None:
        return logging.DEBUG, line
    return XRAY_LOG_LEVELS[match.group(1)], line[match.end():]

# Xray configuration

# (Windows has no resolv.conf, but Xray uses the system resolver there)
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


LOCAL_GEOSITE_LINES: tuple = (
    "localhost",
    ".localhost",
    ".local",
    ".home.arpa",
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "[::]",
    "[::1]",
    "[fc00::]/7",
    "[fe80::]/10",
    "[ff00::]/8",
)


def load_geosite_entries(paths: list) -> tuple:
    """load geosite files and return deduplicated domain and IP matchers."""
    domains: list = []
    ips: list = []
    for path in paths:
        if path == "[local]":
            lines = LOCAL_GEOSITE_LINES
            source = "[local]"
        else:
            source = path
            try:
                with open(path, encoding="utf-8") as handle:
                    lines = handle.readlines()
            except (OSError, UnicodeError) as error:
                LOG.warning("cannot read geosite file %s: %s", path, error)
                continue

        for line_number, line in enumerate(lines, 1):
            try:
                domain, ip = convert_geosite_line(line)
            except ValueError as error:
                LOG.warning(
                    "ignoring geosite entry %s:%d (%s)",
                    source, line_number, error,
                )
                continue
            if domain is not None:
                domains.append(domain)
            if ip is not None:
                ips.append(ip)

    return (
        list(dict.fromkeys(domains)),
        list(dict.fromkeys(ips)),
    )


def guess_lan_ip() -> str:
    """best effort local address, used for SOCKS UDP replies."""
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
    """return (DNS block, routing rules, outbounds) for hosts without DNS."""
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
    """outbound that connects directly, resolving names with Xray's DNS."""
    return {
        "tag": "direct",
        "protocol": "freedom",
        "settings": {},
        "streamSettings": {"sockopt": {"domainStrategy": "UseIP"}},
    }


def xray_log_level(level_name: str) -> str:
    """map our log level onto Xray's (Xray 'info' logs every request)."""
    return {"info": "warning"}.get(level_name, level_name)


def apply_xray_extras(outbound: dict, cfg: Settings) -> dict:
    """return a copy of an outbound with optional [Xray] tweaks applied."""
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
    """parse a share link and apply the optional client-side Xray extras."""
    return apply_xray_extras(parse_share_link(link).outbound, cfg)


def build_main_config(
    outbound: dict, cfg: Settings, lists: dict,
    log_level: str = "info",
) -> dict:
    """Xray config for the long running process serving the SOCKS port."""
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
    for tag, domain_key, ip_key, geosite_key in (
        (
            "block", "blocked_domains", "blocked_ips",
            "blocked_geosites",
        ),
        (
            "direct", "direct_domains", "direct_ips",
            "direct_geosites",
        ),
    ):
        domains = convert_lines(
            lists.get(domain_key, []), convert_domain_line
        )
        ips = convert_lines(lists.get(ip_key, []), convert_ip_line)
        geosite_domains, geosite_ips = load_geosite_entries(
            lists.get(geosite_key, [])
        )
        domains = list(dict.fromkeys(domains + geosite_domains))
        ips = list(dict.fromkeys(ips + geosite_ips))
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
        "log": {"loglevel": xray_log_level(log_level)},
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
    """Xray config for a temporary process that only uses one config."""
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
LIVE_PROCESSES: set = set()
LIVE_LOCK: threading.RLock = threading.RLock()


def xray_env() -> dict:
    """environment for Xray: asset dir, plus a cert bundle on Termux."""
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = XRAY_DIR

    # Xray on Windows reads the system certificate store by itself
    if "SSL_CERT_FILE" not in env and not IS_WINDOWS:
        candidates = ["/etc/ssl/certs/ca-certificates.crt"]
        prefix = os.environ.get("PREFIX", "")
        if prefix:
            candidates.insert(0, os.path.join(prefix, "etc/tls/cert.pem"))
        for candidate in candidates:
            if os.path.isfile(candidate):
                env["SSL_CERT_FILE"] = candidate
                break
    return env


class XrayProcess:
    """one Xray child process, fed its config through stdin."""

    def __init__(self, config: dict, label: str, quiet: bool) -> None:
        self.config: dict = config
        self.label: str = label
        self.quiet: bool = quiet
        self.process: subprocess.Popen | None = None
        self.stopping: bool = False
        self.task_id: int | None = None
        self.output: collections.deque = collections.deque(maxlen=30)

    def read_output(self) -> None:
        """forward Xray output to the log until the process ends."""
        stream = self.process.stdout if self.process else None
        if stream is None:
            return
        while True:
            try:
                raw = stream.readline()
            except (OSError, ValueError):
                return
            if not raw:
                return
            line = strip_xray_timestamp(
                raw.decode("utf-8", "replace").rstrip()
            )
            self.output.append(line)
            level, message = parse_xray_log_line(line)

            # ignore annoying Xray messages that are not useful to the user
            if (
                "infra/conf/serial: Reading config:" in message
                or "common/errors: The feature" in message
            ):
                continue

            if self.quiet:
                LOG.log(
                    logging.DEBUG, "[xray (%s)] %s", self.label, message
                )
            else:
                XRAY_LOG.log(level, "[xray] %s", message)

    def start(
        self, host: str, port: int, timeout_s: float, settle_s: float = 0.0
    ) -> str | None:
        """spawn Xray; return None when listening, else an error text."""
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
            pass  # Xray exits without a config, start() reports that
        threading.Thread(target=self.read_output, daemon=True).start()

        # wait until the SOCKS port accepts connections or Xray dies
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

            # the port may belong to someone else: make sure Xray survives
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


def kill_task_processes(task_id: int) -> None:
    """stop the temporary Xray children that belong to one running task."""
    with LIVE_LOCK:
        victims = [
            p for p in LIVE_PROCESSES
            if p.label != "main" and p.task_id == task_id
        ]
    for victim in victims:
        victim.stop()


def kill_temporary_processes() -> None:
    """stop every Xray child except the main one (used on shutdown)."""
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
    """ask the OS for a free local TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# HTTP fetching, directly or through a SOCKS5 proxy (remote DNS)

TLS_CONTEXTS: dict = {}
TLS_LOCK: threading.Lock = threading.Lock()


class FetchError(Exception):
    """raised when a download fails for any reason."""


class FetchCanceled(FetchError):
    """raised when a download is stopped by a canceled task."""


FETCH_POLL_S: float = 0.1
ACTIVE_FETCH_SOCKETS: dict = {}  # cancel event -> sockets in use
ACTIVE_FETCH_LOCK: threading.Lock = threading.Lock()


def check_fetch_canceled(cancel_event: threading.Event | None) -> None:
    """raise FetchCanceled when the event is set."""
    if cancel_event is not None and cancel_event.is_set():
        raise FetchCanceled("canceled")


def register_fetch_socket(
    cancel_event: threading.Event | None, sock: socket.socket
) -> None:
    """track a socket so cancellation can wake its blocking operation."""
    if cancel_event is None:
        return
    with ACTIVE_FETCH_LOCK:
        if cancel_event.is_set():
            raise FetchCanceled("canceled")
        ACTIVE_FETCH_SOCKETS.setdefault(cancel_event, set()).add(sock)


def unregister_fetch_socket(
    cancel_event: threading.Event | None, sock: socket.socket
) -> None:
    """stop tracking a fetch socket."""
    if cancel_event is None:
        return
    with ACTIVE_FETCH_LOCK:
        sockets = ACTIVE_FETCH_SOCKETS.get(cancel_event)
        if sockets is None:
            return
        sockets.discard(sock)
        if not sockets:
            del ACTIVE_FETCH_SOCKETS[cancel_event]


def cancel_fetch_sockets(cancel_event: threading.Event | None) -> None:
    """wake every blocking fetch socket of a canceled task."""
    if cancel_event is None:
        return
    with ACTIVE_FETCH_LOCK:
        sockets = list(ACTIVE_FETCH_SOCKETS.get(cancel_event, ()))
    for sock in sockets:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


@dataclass
class FetchResult:
    status: int
    body: bytes
    elapsed_s: float


def get_tls_context(verify: bool) -> Any:
    """cached client TLS context, with or without certificate checks."""
    with TLS_LOCK:
        if verify not in TLS_CONTEXTS:
            ssl = importlib.import_module("ssl")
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


def is_ip_literal(host: str) -> bool:
    """true when host is an IPv4 or IPv6 literal."""
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except OSError:
            continue
    return False


def resolve_host(
    host: str, port: int, cancel_event: threading.Event | None
) -> list:
    """resolve host, checking cancellation while a lookup is in flight."""
    check_fetch_canceled(cancel_event)
    if is_ip_literal(host):
        return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    result: dict = {}

    def resolve() -> None:
        try:
            result["infos"] = socket.getaddrinfo(
                host, port, 0, socket.SOCK_STREAM
            )
        except OSError as error:
            result["error"] = error

    worker = threading.Thread(target=resolve, daemon=True)
    worker.start()
    while worker.is_alive():
        check_fetch_canceled(cancel_event)
        worker.join(FETCH_POLL_S)
    if "error" in result:
        raise result["error"]
    infos = result.get("infos", [])
    if not infos:
        raise OSError(f"cannot resolve {host}")
    return infos


def connect_tcp(
    host: str,
    port: int,
    deadline: float,
    cancel_event: threading.Event | None,
) -> socket.socket:
    """connect to host:port before the deadline, stopping if canceled."""
    infos = resolve_host(host, port, cancel_event)
    in_progress = {
        errno.EINPROGRESS,
        errno.EWOULDBLOCK,
        errno.EAGAIN,
        getattr(errno, "WSAEWOULDBLOCK", -1),
        getattr(errno, "WSAEINPROGRESS", -1),
    }
    last_error: OSError | None = None
    for family, socktype, proto, _canon, sockaddr in infos:
        check_fetch_canceled(cancel_event)
        if deadline - time.monotonic() <= 0:
            raise FetchError("timed out")
        sock = socket.socket(family, socktype, proto)
        try:
            sock.setblocking(False)
            code = sock.connect_ex(sockaddr)
            if code != 0 and code not in in_progress:
                raise OSError(code, os.strerror(code))
            while code != 0:
                check_fetch_canceled(cancel_event)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise FetchError("timed out")
                _readable, writable, exceptional = select.select(
                    [], [sock], [sock], min(remaining, FETCH_POLL_S)
                )
                if not (writable or exceptional):
                    continue
                code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if code != 0:
                    raise OSError(code, os.strerror(code))
            sock.setblocking(True)
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            return sock
        except (FetchCanceled, FetchError):
            sock.close()
            raise
        except OSError as error:
            sock.close()
            last_error = error
    if last_error is not None:
        raise last_error
    raise OSError(f"cannot connect to {host}")


def SOCKS5_connect(
    sock: socket.socket,
    host: str,
    port: int,
    deadline: float,
    auth: tuple | None,
) -> None:
    """open a tunnel through a connected SOCKS5 proxy socket."""
    try:
        # method negotiation, with optional username/password
        if auth:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")
        version, method = recv_exact(sock, 2, deadline)
        if version != 5 or method == 0xFF:
            raise FetchError("SOCKS5 negotiation rejected")
        if method == 2:
            if not auth:
                raise FetchError("SOCKS5 proxy wants a password")
            user, secret = auth[0].encode(), auth[1].encode()
            if len(user) > 255 or len(secret) > 255:
                raise FetchError("SOCKS5 credentials are too long")
            sock.sendall(
                b"\x01" + bytes([len(user)]) + user
                + bytes([len(secret)]) + secret
            )
            if recv_exact(sock, 2, deadline)[1] != 0:
                raise FetchError("SOCKS5 authentication failed")
        elif method != 0:
            raise FetchError(
                f"SOCKS5 proxy chose unsupported auth method {method}"
            )

        # connect request: IP literals as such, names stay names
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
        version, status, _, atype = recv_exact(sock, 4, deadline)
        if version != 5:
            raise FetchError("SOCKS5 proxy sent a bad reply")
        if status != 0:
            raise FetchError(f"proxy refused the connection ({status})")
        if atype == 1:
            recv_exact(sock, 6, deadline)
        elif atype == 4:
            recv_exact(sock, 18, deadline)
        elif atype == 3:
            length = recv_exact(sock, 1, deadline)[0]
            recv_exact(sock, length + 2, deadline)
        else:
            raise FetchError("SOCKS5 proxy sent a bad address type")
    except BaseException:
        sock.close()
        raise


class ProxyConnection(http.client.HTTPConnection):
    """HTTP(s) connection that may tunnel through a SOCKS5 proxy."""

    def __init__(
        self,
        host: str,
        port: int,
        use_tls: bool,
        proxy: tuple | None,
        auth: tuple | None,
        verify: bool,
        connect_timeout_s: float,
        download_deadline: float | None,
        cancel_event: threading.Event | None = None,
    ) -> None:
        super().__init__(host, port)
        self.use_tls: bool = use_tls
        self.proxy: tuple | None = proxy
        self.auth: tuple | None = auth
        self.verify: bool = verify
        self.connect_timeout_s: float = connect_timeout_s
        self.download_deadline: float | None = download_deadline
        self.cancel_event: threading.Event | None = cancel_event
        self._tracked_sock: socket.socket | None = None
        if use_tls:
            self.default_port = 443  # keeps ':443' out of the host header

    def track(self, sock: socket.socket) -> None:
        """track a socket for cancellation, closing it if already canceled."""
        try:
            register_fetch_socket(self.cancel_event, sock)
        except BaseException:
            sock.close()
            raise
        self._tracked_sock = sock

    def untrack(self) -> None:
        sock = self._tracked_sock
        self._tracked_sock = None
        if sock is not None:
            unregister_fetch_socket(self.cancel_event, sock)

    def connect(self) -> None:
        deadline = time.monotonic() + self.connect_timeout_s
        if self.download_deadline is not None:
            deadline = min(deadline, self.download_deadline)
        if deadline - time.monotonic() <= 0:
            raise FetchError("timed out")
        if self.proxy:
            sock = connect_tcp(
                self.proxy[0], self.proxy[1], deadline, self.cancel_event
            )
            self.track(sock)
            SOCKS5_connect(sock, self.host, self.port, deadline, self.auth)
        else:
            sock = connect_tcp(
                self.host, self.port, deadline, self.cancel_event
            )
            self.track(sock)
        if self.use_tls:
            self.untrack()
            try:
                sock = get_tls_context(self.verify).wrap_socket(
                    sock, server_hostname=self.host,
                    do_handshake_on_connect=False,
                )
            except BaseException:
                sock.close()
                raise
            self.track(sock)
            try:
                sock.settimeout(max(0.05, deadline - time.monotonic()))
                sock.do_handshake()
            except BaseException:
                self.untrack()
                sock.close()
                raise
        sock.settimeout(max(0.05, deadline - time.monotonic()))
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
    connect_timeout_s: float | None = None,
    cancel_event: threading.Event | None = None,
) -> FetchResult:
    """download a URL with separate connection and download timeouts."""
    started = time.monotonic()
    if connect_timeout_s is None:
        connect_timeout_s = timeout_s
    download_deadline: float | None = None
    current = url
    for _hop in range(max_redirects + 1):
        check_fetch_canceled(cancel_event)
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
            parts.hostname, port, use_tls, proxy, auth, verify_tls,
            connect_timeout_s, download_deadline, cancel_event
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
            # keep our own handle: HTTP.client drops conn.sock on close
            sock = connection.sock
            if download_deadline is None:
                download_deadline = time.monotonic() + timeout_s
            remaining = download_deadline - time.monotonic()
            if remaining <= 0:
                raise FetchError("timed out")
            sock.settimeout(remaining)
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
                check_fetch_canceled(cancel_event)
                remaining = download_deadline - time.monotonic()
                if remaining <= 0:
                    raise FetchError("timed out")
                try:
                    sock.settimeout(remaining)
                except OSError:
                    pass  # HTTP.client already closed it after the body
                chunk = response.read(65536)
                if not chunk:
                    check_fetch_canceled(cancel_event)
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise FetchError("response too large")
                chunks.append(chunk)
            check_fetch_canceled(cancel_event)
            return FetchResult(
                response.status,
                b"".join(chunks),
                time.monotonic() - started,
            )
        except FetchError:
            check_fetch_canceled(cancel_event)
            raise
        except (OSError, http.client.HTTPException, ValueError) as error:
            if cancel_event is not None and cancel_event.is_set():
                raise FetchCanceled("canceled") from error
            raise FetchError(f"{type(error).__name__}: {error}") from error
        finally:
            connection.untrack()
            connection.close()
    raise FetchError("too many redirects")


def verify_response(item: CheckUrl, result: FetchResult) -> bool:
    """apply the status_code / md5 / response_text rules of a check URL."""
    if (
        item.status_code is None
        and item.md5 is None
        and item.response_text is None
    ):
        return 200 <= result.status <= 399
    if item.status_code is not None and result.status != item.status_code:
        return False
    if item.md5 is not None:
        if hashlib.md5(result.body).hexdigest() != item.md5:
            return False
    if item.response_text is not None:
        # the body is plain text: compare it without surrounding
        # whitespace, so a trailing newline does not matter
        try:
            body_text = result.body.decode("utf-8-sig")
        except UnicodeDecodeError:
            return False
        if body_text.strip() != item.response_text.strip():
            return False
    return True


def check_direct_urls(
    urls: list,
    cfg: Settings,
    cancel_event: threading.Event | None = None,
) -> bool:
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
                cancel_event=cancel_event,
            )
        except FetchCanceled:
            raise
        except FetchError as error:
            LOG.debug("direct check failed: %s", error)
            return False
        if not verify_response(item, result):
            LOG.debug("direct check failed (verification): %s", item.url)
            return False
    return True


def clear_tls_contexts() -> None:
    """discard cached TLS contexts after the root bundle changes."""
    with TLS_LOCK:
        TLS_CONTEXTS.clear()
