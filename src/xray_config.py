"""Build Xray-core configuration JSON for testing batches of ProxyConfig objects."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .parser import ProxyConfig


def _build_stream_settings(
    net: str,
    security: str,
    host_header: str = "",
    path: str = "",
    sni: str = "",
    fp: str = "",
    alpn: str = "",
    pbk: str = "",
    sid: str = "",
    spx: str = "",
    service_name: str = "",
    mode: str = "",
    header_type: str = "",
    insecure: bool = False,
) -> Optional[Dict[str, Any]]:
    net_norm = (net or "tcp").lower()
    if net_norm in {"raw"}:
        net_norm = "tcp"
    elif net_norm in {"h2", "http"}:
        net_norm = "xhttp"
    elif net_norm == "splithttp":
        net_norm = "xhttp"

    stream: Dict[str, Any] = {"network": net_norm}

    sec_norm = (security or "none").lower()
    if sec_norm == "tls":
        tls_obj: Dict[str, Any] = {"allowInsecure": insecure}
        if sni:
            tls_obj["serverName"] = sni
        elif host_header:
            tls_obj["serverName"] = host_header
        if fp:
            tls_obj["fingerprint"] = fp
        if alpn:
            tls_obj["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
        stream["security"] = "tls"
        stream["tlsSettings"] = tls_obj
    elif sec_norm == "reality":
        if not pbk:
            return None
        reality_obj: Dict[str, Any] = {
            "publicKey": pbk,
            "fingerprint": fp or "chrome",
            "serverName": sni or "",
            "shortId": sid or "",
            "spiderX": spx or "/",
        }
        stream["security"] = "reality"
        stream["realitySettings"] = reality_obj
    else:
        stream["security"] = "none"

    if net_norm == "tcp":
        if header_type.lower() == "http":
            headers: Dict[str, Any] = {}
            if host_header:
                headers["Host"] = [h.strip() for h in host_header.split(",") if h.strip()]
            stream["tcpSettings"] = {
                "header": {
                    "type": "http",
                    "request": {
                        "path": [path or "/"],
                        "headers": headers,
                    },
                }
            }
    elif net_norm == "ws":
        ws_obj: Dict[str, Any] = {"path": path or "/"}
        if host_header:
            ws_obj["headers"] = {"Host": host_header}
        stream["wsSettings"] = ws_obj
    elif net_norm == "httpupgrade":
        hu_obj: Dict[str, Any] = {"path": path or "/"}
        if host_header:
            hu_obj["host"] = host_header
        stream["httpupgradeSettings"] = hu_obj
    elif net_norm == "xhttp":
        xh_obj: Dict[str, Any] = {"path": path or "/"}
        if host_header:
            xh_obj["host"] = host_header
        if mode in {"auto", "packet-up", "stream-up", "stream-one"}:
            xh_obj["mode"] = mode
        stream["xhttpSettings"] = xh_obj
    elif net_norm == "grpc":
        grpc_obj: Dict[str, Any] = {"serviceName": service_name or path or ""}
        if mode == "multi":
            grpc_obj["multiMode"] = True
        stream["grpcSettings"] = grpc_obj
    elif net_norm == "kcp":
        stream["kcpSettings"] = {"header": {"type": header_type or "none"}}
    else:
        return None

    return stream


def config_to_outbound(cfg: ProxyConfig, tag: str) -> Optional[Dict[str, Any]]:
    """Convert a ProxyConfig into a single Xray outbound dict, or None if unsupported."""
    if cfg.protocol == "vless":
        q = cfg.params.get("query", {})
        user: Dict[str, Any] = {
            "id": cfg.params["id"],
            "encryption": q.get("encryption") or "none",
        }
        flow = q.get("flow", "")
        if flow:
            user["flow"] = flow
        stream = _build_stream_settings(
            net=q.get("type", "tcp"),
            security=q.get("security", "none"),
            host_header=q.get("host", ""),
            path=q.get("path", ""),
            sni=q.get("sni", ""),
            fp=q.get("fp", ""),
            alpn=q.get("alpn", ""),
            pbk=q.get("pbk", ""),
            sid=q.get("sid", ""),
            spx=q.get("spx", ""),
            service_name=q.get("serviceName", ""),
            mode=q.get("mode", ""),
            header_type=q.get("headerType", ""),
        )
        if stream is None:
            return None
        return {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": cfg.host, "port": cfg.port, "users": [user]}]},
            "streamSettings": stream,
        }

    if cfg.protocol == "vmess":
        d = cfg.params
        try:
            aid = int(d.get("aid") or 0)
        except (TypeError, ValueError):
            aid = 0
        stream = _build_stream_settings(
            net=str(d.get("net") or "tcp"),
            security=str(d.get("tls") or "none"),
            host_header=str(d.get("host") or ""),
            path=str(d.get("path") or ""),
            sni=str(d.get("sni") or ""),
            fp=str(d.get("fp") or ""),
            alpn=str(d.get("alpn") or ""),
            header_type=str(d.get("type") or ""),
        )
        if stream is None:
            return None
        return {
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": cfg.host,
                        "port": cfg.port,
                        "users": [
                            {
                                "id": str(d["id"]),
                                "alterId": aid,
                                "security": str(d.get("scy") or "auto"),
                            }
                        ],
                    }
                ]
            },
            "streamSettings": stream,
        }

    if cfg.protocol == "trojan":
        q = cfg.params.get("query", {})
        stream = _build_stream_settings(
            net=q.get("type", "tcp"),
            security=q.get("security", "tls"),
            host_header=q.get("host", ""),
            path=q.get("path", ""),
            sni=q.get("sni", ""),
            fp=q.get("fp", ""),
            alpn=q.get("alpn", ""),
            pbk=q.get("pbk", ""),
            sid=q.get("sid", ""),
            spx=q.get("spx", ""),
            service_name=q.get("serviceName", ""),
            mode=q.get("mode", ""),
            header_type=q.get("headerType", ""),
        )
        if stream is None:
            return None
        return {
            "tag": tag,
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {"address": cfg.host, "port": cfg.port, "password": cfg.params["password"]}
                ]
            },
            "streamSettings": stream,
        }

    if cfg.protocol == "ss":
        return {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": cfg.host,
                        "port": cfg.port,
                        "method": cfg.params["method"],
                        "password": cfg.params["password"],
                    }
                ]
            },
        }

    return None


def build_xray_batch_config(items: List[tuple[int, ProxyConfig]]) -> Dict[str, Any]:
    """Build multi-inbound SOCKS5 -> 1:1 outbound Xray configuration for (port, ProxyConfig)."""
    inbounds = []
    outbounds = []
    rules = []

    for idx, (port, cfg) in enumerate(items):
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        outbound = config_to_outbound(cfg, out_tag)
        if outbound is None:
            continue
        inbounds.append(
            {
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"udp": False},
            }
        )
        outbounds.append(outbound)
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})

    return {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }
