"""Export ranked Top-10 and full clean subscriptions, Clash YAML, JSON report, and README dashboard."""

from __future__ import annotations

import base64
import json
import os
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from .ip_check import country_flag, eu_lux_distance_km
from .parser import ProxyConfig
from .tester import TestedProxy


def _with_remark(cfg: ProxyConfig, remark: str) -> str:
    """Return proxy URI with updated remark/ps label."""
    if cfg.protocol == "vmess":
        updated = dict(cfg.params)
        updated["ps"] = remark
        raw_json = json.dumps(updated, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return "vmess://" + base64.b64encode(raw_json).decode("ascii")

    base = cfg.raw_uri.split("#", 1)[0]
    return f"{base}#{urllib.parse.quote(remark, safe='')}"


def _format_remark(p: TestedProxy, rank: int, geo_comment: bool = True) -> str:
    if geo_comment:
        flag = country_flag(p.reputation.country_code)
        country = _clean_md(p.reputation.country or p.reputation.country_code or "Unknown", 22)
        return (
            f"{flag} {country} (#{rank:02d}) | IP:{p.exit_ip} | {int(round(p.ping_ms))}ms | "
            f"{p.speed_mbps:.1f}Mbps | Clean:{p.reputation.clean_score} | {p.config.protocol}"
        )
    return f"#{rank:02d} | {int(round(p.ping_ms))}ms | {p.speed_mbps:.1f}Mbps | Clean:{p.reputation.clean_score} | {p.config.protocol}"


def _eu_lux_score(p: TestedProxy) -> float:
    """Rank EU exit-IP nodes by Luxembourg proximity (35), speed (30), IP cleanliness (25), jitter/unlocks (10)."""
    dist = eu_lux_distance_km(p.reputation.country_code)
    if dist is None:
        return 0.0
    prox_pts = max(0.0, 35.0 * (1.0 - min(dist, 2000) / 2000.0))
    speed_pts = min(30.0, (p.speed_mbps / 50.0) * 30.0)
    clean_pts = (p.reputation.clean_score / 100.0) * 25.0
    jitter_pts = max(0.0, 5.0 - (p.jitter_ms / 30.0))
    unlock_pts = (2.0 if p.unlock_google else 0.0) + (1.5 if p.unlock_youtube else 0.0) + (1.5 if p.unlock_chatgpt else 0.0)
    return round(prox_pts + speed_pts + clean_pts + jitter_pts + unlock_pts, 2)


def select_top_n(tested: List[TestedProxy], top_n: int = 10) -> List[TestedProxy]:
    """Select Top N distinct-exit-IP proxies sorted by composite score."""
    chosen: List[TestedProxy] = []
    seen_ips = set()
    # First pass: unique exit IP + clean_score >= 50
    for item in tested:
        if item.exit_ip in seen_ips:
            continue
        if item.reputation.clean_score < 50:
            continue
        seen_ips.add(item.exit_ip)
        chosen.append(item)
        if len(chosen) >= top_n:
            return chosen

    # Fallback pass: unique exit IP regardless of cleanliness threshold
    for item in tested:
        if item.exit_ip in seen_ips:
            continue
        seen_ips.add(item.exit_ip)
        chosen.append(item)
        if len(chosen) >= top_n:
            return chosen

    # Final fallback if < N unique exit IPs passed
    for item in tested:
        if item not in chosen:
            chosen.append(item)
            if len(chosen) >= top_n:
                break
    return chosen


def _sub_headers(title: str, repo_slug: str) -> List[str]:
    b64_title = base64.b64encode(title.encode("utf-8")).decode("ascii")
    return [
        f"#profile-title: base64:{b64_title}",
        "#profile-update-interval: 1",
        "#subscription-userinfo: upload=0; download=0; total=10737418240000000; expire=2546249531",
        f"#profile-web-page-url: https://github.com/{repo_slug}",
    ]


def _yaml_str(s: str) -> str:
    return json.dumps(str(s), ensure_ascii=False)


def _clean_md(s: str, max_len: int = 28) -> str:
    """Sanitize untrusted strings from external APIs before placing in Markdown tables."""
    cleaned = "".join(ch for ch in str(s) if ch.isprintable() and ch not in "|`[]\r\n")
    return cleaned.strip()[:max_len]


def _proxy_to_clash_dict(p: TestedProxy, idx: int, geo_comment: bool = True) -> Dict[str, object] | None:
    """Convert TestedProxy into a Clash/Mihomo compatible proxy dictionary."""
    cfg = p.config
    if geo_comment:
        flag = country_flag(p.reputation.country_code)
        country = _clean_md(p.reputation.country or p.reputation.country_code or "Unknown", 20)
        name = f"{flag} {country} {idx:02d} ({int(round(p.ping_ms))}ms Clean{p.reputation.clean_score})"
    else:
        name = f"Proxy-{idx:02d} ({int(round(p.ping_ms))}ms Clean{p.reputation.clean_score})"

    if cfg.protocol == "ss":
        return {
            "name": name,
            "type": "ss",
            "server": cfg.host,
            "port": cfg.port,
            "cipher": cfg.params["method"],
            "password": cfg.params["password"],
            "udp": True,
        }

    if cfg.protocol == "vmess":
        d = cfg.params
        net = str(d.get("net") or "tcp").lower()
        if net not in {"tcp", "ws", "grpc", "h2", "http"}:
            return None
        obj: Dict[str, object] = {
            "name": name,
            "type": "vmess",
            "server": cfg.host,
            "port": cfg.port,
            "uuid": d["id"],
            "alterId": int(d.get("aid") or 0),
            "cipher": str(d.get("scy") or "auto"),
            "tls": str(d.get("tls") or "").lower() == "tls",
            "skip-cert-verify": False,
            "network": net,
        }
        if d.get("sni"):
            obj["servername"] = d["sni"]
        if net == "ws":
            ws_opts: Dict[str, object] = {"path": str(d.get("path") or "/")}
            if d.get("host"):
                ws_opts["headers"] = {"Host": str(d["host"])}
            obj["ws-opts"] = ws_opts
        elif net == "grpc":
            obj["grpc-opts"] = {"grpc-service-name": str(d.get("path") or "")}
        return obj

    if cfg.protocol == "trojan":
        q = cfg.params.get("query", {})
        net = (q.get("type") or "tcp").lower()
        if net not in {"tcp", "ws", "grpc"}:
            return None
        obj = {
            "name": name,
            "type": "trojan",
            "server": cfg.host,
            "port": cfg.port,
            "password": cfg.params["password"],
            "skip-cert-verify": False,
            "network": net,
        }
        if q.get("sni"):
            obj["sni"] = q["sni"]
        if net == "ws":
            ws_opts = {"path": q.get("path", "/")}
            if q.get("host"):
                ws_opts["headers"] = {"Host": q["host"]}
            obj["ws-opts"] = ws_opts
        elif net == "grpc":
            obj["grpc-opts"] = {"grpc-service-name": q.get("serviceName", "")}
        return obj

    if cfg.protocol == "vless":
        q = cfg.params.get("query", {})
        net = (q.get("type") or "tcp").lower()
        sec = (q.get("security") or "none").lower()
        if net not in {"tcp", "ws", "grpc"}:
            return None
        obj = {
            "name": name,
            "type": "vless",
            "server": cfg.host,
            "port": cfg.port,
            "uuid": cfg.params["id"],
            "tls": sec in {"tls", "reality"},
            "skip-cert-verify": False,
            "network": net,
        }
        if q.get("flow"):
            obj["flow"] = q["flow"]
        if q.get("sni"):
            obj["servername"] = q["sni"]
        if q.get("fp"):
            obj["client-fingerprint"] = q["fp"]
        if sec == "reality":
            obj["reality-opts"] = {
                "public-key": q.get("pbk", ""),
                "short-id": q.get("sid", ""),
            }
        if net == "ws":
            ws_opts = {"path": q.get("path", "/")}
            if q.get("host"):
                ws_opts["headers"] = {"Host": q["host"]}
            obj["ws-opts"] = ws_opts
        elif net == "grpc":
            obj["grpc-opts"] = {"grpc-service-name": q.get("serviceName", "")}
        return obj

    return None


def _render_clash_yaml(proxies: List[TestedProxy], geo_comment: bool = True) -> str:
    nodes: List[Dict[str, object]] = []
    for idx, p in enumerate(proxies, start=1):
        d = _proxy_to_clash_dict(p, idx, geo_comment=geo_comment)
        if d is not None:
            nodes.append(d)

    lines = [
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: warning",
        "proxies:",
    ]
    for node in nodes:
        lines.append(f"  - {json.dumps(node, ensure_ascii=False)}")

    names = [str(n["name"]) for n in nodes]
    if names:
        quoted_names = ", ".join(_yaml_str(n) for n in names)
        lines.extend(
            [
                "proxy-groups:",
                '  - name: "SELECT"',
                "    type: select",
                f'    proxies: ["AUTO-BEST", "FALLBACK", {quoted_names}]',
                '  - name: "AUTO-BEST"',
                "    type: url-test",
                f"    proxies: [{quoted_names}]",
                '    url: "https://cp.cloudflare.com/generate_204"',
                "    interval: 300",
                '  - name: "FALLBACK"',
                "    type: fallback",
                f"    proxies: [{quoted_names}]",
                '    url: "https://cp.cloudflare.com/generate_204"',
                "    interval: 300",
                "rules:",
                "  - MATCH,SELECT",
            ]
        )
    else:
        lines.extend(["proxy-groups: []", "rules:", "  - MATCH,DIRECT"])

    return "\n".join(lines) + "\n"


def _write_subscription_pair(
    plain_path: Path,
    b64_path: Path,
    items: List[TestedProxy],
    title: str,
    repo_slug: str,
    geo_comment: bool = True,
) -> None:
    uris = [_with_remark(p.config, _format_remark(p, idx, geo_comment=geo_comment)) for idx, p in enumerate(items, start=1)]
    headers = _sub_headers(title, repo_slug)
    plain_text = "\n".join(headers + uris) + "\n"
    plain_path.write_text(plain_text, encoding="utf-8")

    b64_payload = base64.b64encode("\n".join(uris).encode("utf-8")).decode("ascii")
    b64_path.write_text(b64_payload + "\n", encoding="utf-8")


def _report_entry(p: TestedProxy, idx: int, score_override: float | None = None) -> Dict[str, object]:
    entry: Dict[str, object] = {
        "rank": idx,
        "protocol": p.config.protocol,
        "server": p.config.host,
        "port": p.config.port,
        "exit_ip": p.exit_ip,
        "country_code": p.reputation.country_code,
        "country": p.reputation.country,
        "city": p.reputation.city,
        "isp": p.reputation.isp,
        "asn": p.reputation.asn,
        "ip_type": p.reputation.ip_type,
        "clean_score": p.reputation.clean_score,
        "risk_score": p.reputation.risk_score,
        "dnsbl_hits": p.reputation.dnsbl_hits,
        "ping_ms": p.ping_ms,
        "jitter_ms": p.jitter_ms,
        "speed_mbps": p.speed_mbps,
        "cf_colo": p.cf_colo,
        "unlock_google": p.unlock_google,
        "unlock_youtube": p.unlock_youtube,
        "unlock_chatgpt": p.unlock_chatgpt,
        "composite_score": p.score if score_override is None else score_override,
    }
    dist = eu_lux_distance_km(p.reputation.country_code)
    if dist is not None:
        entry["lux_distance_km"] = dist
    return entry


def _render_md_table(items: List[TestedProxy], score_fn=None) -> str:
    rows = []
    for idx, p in enumerate(items, start=1):
        flag = country_flag(p.reputation.country_code)
        unlocks = []
        if p.unlock_google:
            unlocks.append("Google")
        if p.unlock_youtube:
            unlocks.append("YouTube")
        if p.unlock_chatgpt:
            unlocks.append("ChatGPT")
        unlock_str = ", ".join(unlocks) if unlocks else "Basic"
        shown_score = score_fn(p) if score_fn is not None else p.score
        rows.append(
            f"| {idx} | {flag} {_clean_md(p.reputation.country or p.reputation.country_code, 20)} | `{p.config.protocol}` | `{_clean_md(p.exit_ip, 45)}` | "
            f"{p.ping_ms:.0f} ms (±{p.jitter_ms:.0f}) | **{p.speed_mbps:.1f} Mbps** | "
            f"**{p.reputation.clean_score}/100** | {_clean_md(p.reputation.ip_type, 20)} | {_clean_md(p.reputation.isp, 28)} | {unlock_str} | {shown_score:.1f} |"
        )
    return (
        "\n".join(rows)
        if rows
        else "| - | - | - | - | - | - | - | - | No working nodes found in this run | - | - |"
    )


def export_all(
    out_dir: Path,
    readme_path: Path,
    all_tested: List[TestedProxy],
    top_n: int = 10,
    parse_stats: Dict[str, int] | None = None,
    tcp_reachable_count: int = 0,
    repo_slug: str = "",
    geo_comment: bool = True,
    countries: List[str] | None = None,
) -> List[TestedProxy]:
    """Write global & EU/Luxembourg subscription files, Clash YAMLs, per-country/protocol lists, JSON report, and README."""
    slug = repo_slug or os.environ.get("GITHUB_REPOSITORY") or "OWNER/REPO"
    sub_dir = out_dir
    proto_dir = sub_dir / "by_protocol"
    country_dir = sub_dir / "by_country"
    sub_dir.mkdir(parents=True, exist_ok=True)
    proto_dir.mkdir(parents=True, exist_ok=True)
    if country_dir.exists():
        for old_f in country_dir.glob("*.txt"):
            old_f.unlink()
    country_dir.mkdir(parents=True, exist_ok=True)

    # Subscription 1: All / Unfiltered (unless CLI --countries explicitly overrides)
    filtered = all_tested
    if countries:
        want = {c.strip().upper() for c in countries if c.strip()}
        if want:
            filtered = [p for p in all_tested if p.reputation.country_code.upper() in want]

    top10 = select_top_n(filtered, top_n=top_n)
    clean_top = filtered

    _write_subscription_pair(
        sub_dir / "top10.txt", sub_dir / "top10_base64.txt", top10, "Top 10 Global Proxies (All)", slug, geo_comment=geo_comment
    )
    _write_subscription_pair(
        sub_dir / "clean_all.txt",
        sub_dir / "clean_all_base64.txt",
        clean_top,
        "All Verified Clean Proxies",
        slug,
        geo_comment=geo_comment,
    )
    (sub_dir / "top10_clash.yaml").write_text(_render_clash_yaml(top10, geo_comment=geo_comment), encoding="utf-8")

    # Subscription 2: EU & Closest to Luxembourg
    eu_all = [p for p in all_tested if eu_lux_distance_km(p.reputation.country_code) is not None]
    eu_all.sort(key=_eu_lux_score, reverse=True)
    eu_top10 = select_top_n(eu_all, top_n=top_n)

    _write_subscription_pair(
        sub_dir / "eu_top10.txt",
        sub_dir / "eu_top10_base64.txt",
        eu_top10,
        "Top 10 EU Proxies (Closest to Luxembourg)",
        slug,
        geo_comment=geo_comment,
    )
    _write_subscription_pair(
        sub_dir / "eu_all.txt",
        sub_dir / "eu_all_base64.txt",
        eu_all,
        "All Verified EU Proxies (Closest to Luxembourg)",
        slug,
        geo_comment=geo_comment,
    )
    (sub_dir / "eu_top10_clash.yaml").write_text(_render_clash_yaml(eu_top10, geo_comment=geo_comment), encoding="utf-8")

    for proto in ("vless", "vmess", "trojan", "ss"):
        proto_items = [p for p in clean_top if p.config.protocol == proto]
        uris = [
            _with_remark(p.config, _format_remark(p, i, geo_comment=geo_comment))
            for i, p in enumerate(proto_items, start=1)
        ]
        (proto_dir / f"{proto}.txt").write_text(("\n".join(uris) + "\n") if uris else "", encoding="utf-8")

    # Group all verified proxies by exit country code
    by_country: Dict[str, List[TestedProxy]] = {}
    for p in clean_top:
        cc = (p.reputation.country_code or "XX").upper()
        if cc != "XX":
            by_country.setdefault(cc, []).append(p)
    for cc, c_items in sorted(by_country.items()):
        _write_subscription_pair(
            country_dir / f"{cc}.txt",
            country_dir / f"{cc}_base64.txt",
            c_items,
            f"Verified {cc} Proxies",
            slug,
            geo_comment=geo_comment,
        )

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    report = {
        "updated_utc": now_str,
        "source_repo": "https://github.com/barry-far/V2ray-Config",
        "parse_stats": parse_stats or {},
        "tcp_reachable_tested": tcp_reachable_count,
        "working_count": len(all_tested),
        "eu_working_count": len(eu_all),
        "top10": [_report_entry(p, idx) for idx, p in enumerate(top10, start=1)],
        "eu_top10": [_report_entry(p, idx, score_override=_eu_lux_score(p)) for idx, p in enumerate(eu_top10, start=1)],
    }
    (sub_dir / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Build README dashboard
    table_global_md = _render_md_table(top10)
    table_eu_md = _render_md_table(eu_top10, score_fn=_eu_lux_score)
    base_raw = f"https://raw.githubusercontent.com/{slug}/main/sub"
    country_links = " | ".join(
        f"[{country_flag(cc)} {cc} ({len(items)})]({base_raw}/by_country/{cc}_base64.txt)"
        for cc, items in sorted(by_country.items())
    ) or "None yet"

    readme_md = f"""# Best V2Ray Subscriptions (Global + EU Closest to Luxembourg)

Automated proxy aggregator, end-to-end speed/ping tester, and IP cleanliness scorer sourced from [`barry-far/V2ray-Config`](https://github.com/barry-far/V2ray-Config) (updated **every hour** by GitHub Actions). Every proxy comment automatically starts with the **detected exit-IP country flag, country name, and exit IP** so you know the location before connecting.

- **Last Updated:** `{now_str}`
- **Parsed Unique Configs:** `{parse_stats.get('valid', 0) if parse_stats else 0}` | **Xray Verified Working:** `{len(all_tested)}` (**EU/Lux-Region Working:** `{len(eu_all)}`)

## 1. Global Subscription (All Countries — Unfiltered)

- **Top 10 Global (Base64 — v2rayN / v2rayNG / Hiddify / Shadowrocket / v2rayA):**
  `{base_raw}/top10_base64.txt`
- **Top 10 Global (Plain URIs):**
  `{base_raw}/top10.txt`
- **Top 10 Global (Clash / Mihomo YAML):**
  `{base_raw}/top10_clash.yaml`
- **All Verified Clean Proxies (Plain / Base64):**
  `{base_raw}/clean_all.txt` | `{base_raw}/clean_all_base64.txt`

## 2. EU & Closest to Luxembourg Subscription

- **Top 10 EU Closest to Luxembourg (Base64 — recommended for LU):**
  `{base_raw}/eu_top10_base64.txt`
- **Top 10 EU Closest to Luxembourg (Plain URIs):**
  `{base_raw}/eu_top10.txt`
- **Top 10 EU Closest to Luxembourg (Clash / Mihomo YAML):**
  `{base_raw}/eu_top10_clash.yaml`
- **All Verified EU Proxies Sorted by Luxembourg Proximity (Plain / Base64):**
  `{base_raw}/eu_all.txt` | `{base_raw}/eu_all_base64.txt`

> **Note:** GitHub's free Actions runners execute from US servers, so **Ping** shown below includes US-to-EU distance (a Germany/France/Belgium/Netherlands proxy showing ~110 ms in the runner log will typically be ~5–25 ms from Luxembourg). Speed, exit IP cleanliness, Google/YouTube/ChatGPT unlocks, and distance from Luxembourg are used to rank the EU feed.

## Extra Feeds (By Protocol & By Country)

- **By Protocol:**
  [`vless`]({base_raw}/by_protocol/vless.txt) | [`vmess`]({base_raw}/by_protocol/vmess.txt) | [`trojan`]({base_raw}/by_protocol/trojan.txt) | [`ss`]({base_raw}/by_protocol/ss.txt)
- **By Exit Country (Base64):**
  {country_links}

## Top 10 Live Proxies (Global Unfiltered)

| # | Country | Protocol | Exit IP | Ping (Jitter) | Download Speed | IP Clean | IP Type | ISP | Unlocks | Score |
|---:|:---|:---:|---|---:|---:|---:|---|---|---|---:|
{table_global_md}

## Top 10 EU Live Proxies (Closest to Luxembourg)

| # | Country | Protocol | Exit IP | Ping (Runner) | Download Speed | IP Clean | IP Type | ISP | Unlocks | EU Score |
|---:|:---|:---:|---|---:|---:|---:|---|---|---|---:|
{table_eu_md}

## How Ranking & IP Cleanliness Work

1. **Fetch & Deduplicate:** Pulls `vless`, `vmess`, `trojan`, and `ss` configs from `barry-far/V2ray-Config`, filters invalid/private/unsupported entries, and deduplicates.
2. **Stage 1 (Dual Global + EU TCP Filter):** Probes all configs via async TCP, resolves host GeoIPs, and reserves dedicated Xray test quotas for **both** the fastest global proxies and **European hosts closest to Luxembourg** (`LU`, `BE`, `DE`, `FR`, `CH`, `NL`, `GB`, ...).
3. **Stage 2 (Real Xray-core Verification):** Routes real HTTPS traffic through each proxy via local SOCKS5 ports to measure **ping & jitter**, **download speed (Mbps)**, **exit IP**, and **Google / YouTube / ChatGPT** reachability.
4. **Exit-IP Country Flag & Cleanliness (0–100):** Detects each proxy's actual exit IP country (`api.ipquery.io`, `ip-api.com`, `proxycheck.io`, Cloudflare trace fallback, plus `bl.spamcop.net` & `b.barracudacentral.org`) and prefixes every proxy comment with its country flag, country name, and exit IP.
5. **Dual Top-10 Selection:** Exports `top10*` (unfiltered best global proxies) and `eu_top10*` / `eu_all*` (EU proxies weighted by proximity to Luxembourg, speed, IP cleanliness, stability, and unlocks).
"""
    readme_path.write_text(readme_md, encoding="utf-8")
    return top10
