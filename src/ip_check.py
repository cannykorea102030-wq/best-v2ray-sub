"""Evaluate exit IP geolocation, ISP/datacenter classification, and IP cleanliness (0-100)."""

from __future__ import annotations

import json
import socket
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, Optional


def country_flag(code: str) -> str:
    """Convert ISO 3166-1 alpha-2 code (e.g. 'US') into flag emoji."""
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha():
        return "🌐"
    return chr(0x1F1E6 + ord(code[0]) - ord("A")) + chr(0x1F1E6 + ord(code[1]) - ord("A"))


# Approximate great-circle distance (km) from Luxembourg (49.61N, 6.13E) to European hubs.
EU_LUX_PROXIMITY_KM: Dict[str, int] = {
    "LU": 0,     # Luxembourg
    "BE": 185,   # Belgium
    "DE": 190,   # Germany (Frankfurt)
    "FR": 290,   # France
    "CH": 305,   # Switzerland
    "NL": 315,   # Netherlands
    "LI": 420,   # Liechtenstein
    "GB": 490,   # United Kingdom
    "IT": 550,   # Italy (Milan)
    "CZ": 600,   # Czechia
    "AT": 610,   # Austria
    "MC": 680,   # Monaco
    "DK": 730,   # Denmark
    "SI": 740,   # Slovenia
    "PL": 850,   # Poland
    "SK": 850,   # Slovakia
    "HR": 880,   # Croatia
    "IE": 920,   # Ireland
    "AD": 930,   # Andorra
    "HU": 990,   # Hungary
    "NO": 1150,  # Norway
    "SE": 1220,  # Sweden
    "ES": 1260,  # Spain
    "LT": 1410,  # Lithuania
    "RO": 1460,  # Romania
    "LV": 1470,  # Latvia
    "EE": 1570,  # Estonia
    "FI": 1620,  # Finland
    "BG": 1620,  # Bulgaria
    "MT": 1660,  # Malta
    "PT": 1700,  # Portugal
    "GR": 1780,  # Greece
    "IS": 2250,  # Iceland
    "CY": 2700,  # Cyprus
}


def eu_lux_distance_km(code: str) -> Optional[int]:
    """Return distance in km from Luxembourg for EU/EEA/Western-Central Europe codes."""
    return EU_LUX_PROXIMITY_KM.get((code or "").strip().upper())


@dataclass
class IPReputation:
    ip: str
    country_code: str = "XX"
    country: str = "Unknown"
    city: str = ""
    isp: str = "Unknown"
    asn: str = ""
    ip_type: str = "Unknown"
    clean_score: int = 50
    risk_score: int = 0
    is_proxy: bool = False
    is_vpn: bool = False
    is_tor: bool = False
    is_datacenter: bool = False
    is_abuser: bool = False
    dnsbl_hits: int = 0


def _fetch_json(url: str, timeout: int = 7) -> Optional[Dict[str, Any]]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "curl/8.5"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None


def _check_dnsbl(ip: str) -> int:
    """Check public IPv4 DNSBLs, counting only genuine 127.0.0.* listings."""
    try:
        socket.inet_aton(ip)
    except OSError:
        return 0
    rev = ".".join(reversed(ip.split(".")))
    hits = 0
    for zone in ("bl.spamcop.net", "b.barracudacentral.org"):
        try:
            ans = socket.gethostbyname(f"{rev}.{zone}")
            if ans.startswith("127.0.0."):
                hits += 1
        except OSError:
            continue
    return hits


def check_ip_reputation(ip: str, cache: Dict[str, IPReputation], fallback_cc: str = "") -> IPReputation:
    """Inspect exit IP cleanliness across ipquery.io, ip-api.com, proxycheck.io, and DNSBL."""
    if ip in cache:
        return cache[ip]

    rep = IPReputation(ip=ip)

    # 1. ipquery.io (free risk + ASN + geo)
    iq = _fetch_json(f"https://api.ipquery.io/{ip}")
    if isinstance(iq, dict):
        loc = iq.get("location") or {}
        isp_d = iq.get("isp") or {}
        risk = iq.get("risk") or {}
        rep.country_code = str(loc.get("country_code") or rep.country_code).upper()
        rep.country = str(loc.get("country") or rep.country)
        rep.city = str(loc.get("city") or rep.city)
        rep.isp = str(isp_d.get("isp") or isp_d.get("org") or rep.isp)
        rep.asn = str(isp_d.get("asn") or rep.asn)
        rep.is_proxy = bool(risk.get("is_proxy", False))
        rep.is_vpn = bool(risk.get("is_vpn", False))
        rep.is_tor = bool(risk.get("is_tor", False))
        rep.is_datacenter = bool(risk.get("is_datacenter", False))
        rep.is_abuser = bool(risk.get("is_abuser", False))
        try:
            rep.risk_score = max(rep.risk_score, int(risk.get("risk_score") or 0))
        except (TypeError, ValueError):
            pass

    # 2. ip-api.com (cross-check hosting/proxy/mobile)
    ia = _fetch_json(
        f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp,org,as,mobile,proxy,hosting,query"
    )
    is_mobile = False
    if isinstance(ia, dict) and ia.get("status") == "success":
        if rep.country_code == "XX":
            rep.country_code = str(ia.get("countryCode") or "XX").upper()
            rep.country = str(ia.get("country") or rep.country)
            rep.city = str(ia.get("city") or rep.city)
        if rep.isp == "Unknown":
            rep.isp = str(ia.get("isp") or ia.get("org") or rep.isp)
        if not rep.asn:
            rep.asn = str(ia.get("as") or "").split(" ", 1)[0]
        rep.is_proxy = rep.is_proxy or bool(ia.get("proxy"))
        rep.is_datacenter = rep.is_datacenter or bool(ia.get("hosting"))
        is_mobile = bool(ia.get("mobile"))

    # 3. proxycheck.io (secondary risk + VPN/proxy check + geo fallback)
    pc = _fetch_json(f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1")
    if isinstance(pc, dict) and pc.get("status") == "ok":
        info = pc.get(ip) or {}
        if isinstance(info, dict):
            if rep.country_code == "XX" and info.get("isocode"):
                rep.country_code = str(info.get("isocode")).upper()
                rep.country = str(info.get("country") or rep.country)
            if rep.city == "" and info.get("city"):
                rep.city = str(info.get("city"))
            if str(info.get("proxy", "")).lower() == "yes":
                rep.is_proxy = True
            ptype = str(info.get("type") or "").lower()
            if "vpn" in ptype:
                rep.is_vpn = True
            if "tor" in ptype:
                rep.is_tor = True
            try:
                rep.risk_score = max(rep.risk_score, int(info.get("risk") or 0))
            except (TypeError, ValueError):
                pass

    if rep.country_code == "XX" and fallback_cc and len(fallback_cc.strip()) == 2:
        rep.country_code = fallback_cc.strip().upper()
    if rep.country == "The Netherlands":
        rep.country = "Netherlands"
    if rep.country == "Unknown" and rep.country_code != "XX":
        rep.country = rep.country_code

    # 4. DNSBL spam/abuse check
    rep.dnsbl_hits = _check_dnsbl(ip)

    # Calculate 0-100 Cleanliness Score (higher = cleaner IP, avoiding double-counting proxy risk)
    score = 100.0
    if rep.is_tor:
        score -= 40
    if rep.is_abuser:
        score -= 30
    if rep.dnsbl_hits > 0:
        score -= 20 * rep.dnsbl_hits
    if rep.is_proxy or rep.is_vpn:
        score -= 18
    if rep.is_datacenter:
        score -= 10
    score -= min(25.0, rep.risk_score * 0.25)
    if is_mobile and not rep.is_proxy and not rep.is_datacenter:
        score += 5

    rep.clean_score = max(0, min(100, int(round(score))))

    if rep.is_tor or rep.is_abuser or rep.dnsbl_hits > 0:
        rep.ip_type = "Abuse/Tor"
    elif rep.is_proxy or rep.is_vpn:
        rep.ip_type = "Proxy/VPN"
    elif rep.is_datacenter:
        rep.ip_type = "Datacenter"
    elif is_mobile:
        rep.ip_type = "Mobile"
    else:
        rep.ip_type = "Residential/ISP"

    cache[ip] = rep
    return rep
