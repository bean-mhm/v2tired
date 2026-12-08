"""V2Ray share-link parsing and Xray outbound construction."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass

# share link parsing

class ShareLinkError(ValueError):
    """raised when a share link is not a usable V2Ray link."""


@dataclass
class ParsedLink:
    protocol: str
    name: str
    key: str
    outbound: dict
    address: str = ""  # server as host:port, IPv6 as [host]:port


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
    """decode standard or URL-safe base64 (padding optional) to text."""
    cleaned = re.sub(r"\s+", "", data).replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    raw = base64.b64decode(cleaned, validate=True)
    return raw.decode("utf-8", errors="replace")


def split_host_port(text: str) -> tuple:
    """split 'host:port' where host may be a bracketed IPv6 address."""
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
    """split a VLESS/trojan style link into its parts."""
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
    """translate share link parameters into Xray streamSettings."""
    network_name = (params.get("type") or "tcp").lower()
    network = NETWORKS.get(network_name)
    if network is None:
        raise ShareLinkError(f"unsupported transport '{network_name}'")
    security = (params.get("security") or default_security).lower()
    if security == "xtls":
        security = "tls"
    if security not in ("none", "tls", "reality"):
        raise ShareLinkError(f"unsupported security '{security}'")

    host = params.get("host", "").strip()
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
            except (ValueError, RecursionError):
                raise ShareLinkError("bad xhttp 'extra' json") from None
        stream["xhttpSettings"] = xhttp

    # security settings (allowInsecure was removed from Xray)
    sni = (params.get("sni") or params.get("peer") or "").strip()
    if security == "tls":
        if not sni and network != "tcp":
            sni = host.split(",")[0].strip()
        tls: dict = {}
        if sni:
            tls["serverName"] = sni
        alpn = [
            item.strip()
            for item in params.get("alpn", "").split(",")
            if item.strip()
        ]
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
        protocol, name.strip() or address, key, outbound, address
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

    # map the VMess JSON fields onto the common parameter names
    network = str(data.get("net") or "tcp").lower()
    tls_value = str(data.get("tls") or "").lower()
    if tls_value == "xtls":
        tls_value = "tls"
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
    """parse a share link into an Xray outbound or raise ShareLinkError."""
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
        binascii.Error, RecursionError,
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
