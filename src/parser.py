"""Fetch, parse, validate, and deduplicate V2Ray/Xray proxy URIs."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


SOURCE_URLS = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/ss.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
]

SUPPORTED_PROTOCOLS = ("vless://", "vmess://", "trojan://", "ss://")

SUPPORTED_SS_METHODS = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "chacha20-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
    "plain",
}

SUPPORTED_NETWORKS = {"tcp", "raw", "ws", "grpc", "httpupgrade", "xhttp", "splithttp", "kcp", "http", "h2"}
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


@dataclass
class ProxyConfig:
    protocol: str
    host: str
    port: int
    raw_uri: str
    dedup_key: str
    remark: str = ""
    params: Dict[str, Any] = field(default_factory=dict)


def _b64_decode(s: str) -> bytes:
    s = urllib.parse.unquote(s.strip()).replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    return base64.b64decode(s)


def _is_valid_public_host(host: str) -> bool:
    host = host.strip().strip("[]")
    if not host or len(host) > 253 or any(c.isspace() for c in host):
        return False
    if host.lower() in {"localhost", "0.0.0.0"}:
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return "." in host and not host.startswith(".") and not host.endswith(".")


def _parse_port(val: Any) -> Optional[int]:
    try:
        p = int(str(val).strip())
        return p if 1 <= p <= 65535 else None
    except (TypeError, ValueError):
        return None


def _parse_query(query: str) -> Dict[str, str]:
    qs = urllib.parse.parse_qs(query, keep_blank_values=True)
    return {k: v[0] for k, v in qs.items() if v}


def _parse_url_proxy(uri: str, expected_scheme: str) -> Optional[ProxyConfig]:
    """Shared parser for vless:// and trojan:// URLs."""
    try:
        parts = urllib.parse.urlsplit(uri)
        raw_port = parts.port
    except ValueError:
        return None
    if parts.scheme != expected_scheme or not parts.username or not parts.hostname:
        return None
    port = _parse_port(raw_port)
    if port is None or not _is_valid_public_host(parts.hostname):
        return None

    cred = urllib.parse.unquote(parts.username)
    if expected_scheme == "vless" and not UUID_RE.match(cred):
        return None

    q = _parse_query(parts.query)
    net = (q.get("type") or "tcp").lower()
    if net not in SUPPORTED_NETWORKS:
        return None
    default_sec = "tls" if expected_scheme == "trojan" else "none"
    sec = (q.get("security") or default_sec).lower()
    if sec not in {"none", "", "tls", "reality"}:
        return None
    if sec == "reality" and not q.get("pbk"):
        return None

    dedup = (
        f"{expected_scheme}|{parts.hostname.lower()}|{port}|{cred}|{net}|{sec}"
        f"|{q.get('path','')}|{q.get('serviceName','')}"
    )
    cred_key = "id" if expected_scheme == "vless" else "password"
    return ProxyConfig(
        protocol=expected_scheme,
        host=parts.hostname,
        port=port,
        raw_uri=uri,
        dedup_key=dedup,
        remark=urllib.parse.unquote(parts.fragment),
        params={cred_key: cred, "query": q},
    )


def _parse_vmess(uri: str) -> Optional[ProxyConfig]:
    payload = uri[len("vmess://"):].split("#", 1)[0].strip()
    try:
        data = json.loads(_b64_decode(payload).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    host = str(data.get("add", "")).strip()
    port = _parse_port(data.get("port"))
    uid = str(data.get("id", "")).strip()
    if not host or port is None or not UUID_RE.match(uid) or not _is_valid_public_host(host):
        return None
    net = str(data.get("net") or "tcp").lower()
    if net not in SUPPORTED_NETWORKS:
        return None
    tls = str(data.get("tls") or "").lower()
    if tls not in {"", "none", "tls"}:
        return None
    dedup = f"vmess|{host.lower()}|{port}|{uid}|{net}|{tls}|{data.get('path','')}"
    return ProxyConfig(
        protocol="vmess",
        host=host,
        port=port,
        raw_uri=uri,
        dedup_key=dedup,
        remark=str(data.get("ps") or ""),
        params=data,
    )


def _parse_ss(uri: str) -> Optional[ProxyConfig]:
    body = uri[len("ss://"):]
    frag = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        frag = urllib.parse.unquote(frag)
    if "?" in body:
        body_main, query = body.split("?", 1)
        if "plugin=" in query:
            return None
        body = body_main

    method = password = host = ""
    port: Optional[int] = None

    try:
        if "@" in body:
            userinfo, hostport = body.rsplit("@", 1)
            if ":" in userinfo:
                method, password = userinfo.split(":", 1)
            else:
                decoded = _b64_decode(userinfo).decode("utf-8")
                method, password = decoded.split(":", 1)
        else:
            decoded = _b64_decode(body).decode("utf-8")
            userinfo, hostport = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)

        u = urllib.parse.urlsplit(f"//{hostport}")
        host = u.hostname or ""
        port = _parse_port(u.port)
    except Exception:
        return None

    method = method.strip().lower()
    if method not in SUPPORTED_SS_METHODS or not password or not host or port is None:
        return None
    if not _is_valid_public_host(host):
        return None

    dedup = f"ss|{host.lower()}|{port}|{method}|{password}"
    return ProxyConfig(
        protocol="ss",
        host=host,
        port=port,
        raw_uri=uri,
        dedup_key=dedup,
        remark=frag,
        params={"method": method, "password": password},
    )


def parse_uri(line: str) -> Optional[ProxyConfig]:
    """Parse a single proxy URI line if valid and supported."""
    s = line.strip()
    if not s or s.startswith("#") or not s.startswith(SUPPORTED_PROTOCOLS):
        return None
    if any(ord(ch) < 32 for ch in s):
        return None
    try:
        if s.startswith("vless://"):
            return _parse_url_proxy(s, "vless")
        if s.startswith("vmess://"):
            return _parse_vmess(s)
        if s.startswith("trojan://"):
            return _parse_url_proxy(s, "trojan")
        if s.startswith("ss://"):
            return _parse_ss(s)
    except Exception:
        return None
    return None


def fetch_all_configs(urls: Optional[List[str]] = None) -> Tuple[List[ProxyConfig], Dict[str, int]]:
    """Fetch source files from barry-far/V2ray-Config and return deduplicated valid configs."""
    target_urls = urls or SOURCE_URLS
    seen = set()
    configs: List[ProxyConfig] = []
    stats = {"total_lines": 0, "valid": 0, "duplicates": 0, "sources_ok": 0}

    for url in target_urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "best-v2ray-sub/1.0"})
            with urllib.request.urlopen(req, timeout=25) as resp:
                text = resp.read().decode("utf-8", errors="replace")
            stats["sources_ok"] += 1
        except Exception as exc:
            print(f"[parser] Failed fetching {url}: {exc}")
            continue

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            stats["total_lines"] += 1
            cfg = parse_uri(line)
            if cfg is None:
                continue
            if cfg.dedup_key in seen:
                stats["duplicates"] += 1
                continue
            seen.add(cfg.dedup_key)
            configs.append(cfg)
            stats["valid"] += 1

    return configs, stats
