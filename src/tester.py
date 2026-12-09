"""Two-stage proxy checker: async TCP pre-filter + real Xray-core SOCKS5 verification."""

from __future__ import annotations

import asyncio
import json
import random
import shutil
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .ip_check import IPReputation, check_ip_reputation
from .parser import ProxyConfig
from .xray_config import build_xray_batch_config


@dataclass
class TestedProxy:
    config: ProxyConfig
    tcp_ms: float
    ping_ms: float
    jitter_ms: float
    speed_mbps: float
    exit_ip: str
    cf_colo: str
    cf_loc: str
    reputation: IPReputation
    unlock_google: bool = False
    unlock_youtube: bool = False
    unlock_chatgpt: bool = False
    score: float = 0.0
    extra: Dict[str, str] = field(default_factory=dict)


async def _tcp_probe(cfg: ProxyConfig, sem: asyncio.Semaphore, timeout: float = 1.6) -> Optional[Tuple[ProxyConfig, float]]:
    async with sem:
        t0 = time.perf_counter()
        try:
            conn = asyncio.open_connection(cfg.host, cfg.port)
            _, writer = await asyncio.wait_for(conn, timeout=timeout)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return (cfg, elapsed_ms)
        except Exception:
            return None


async def _tcp_filter_async(configs: List[ProxyConfig], concurrency: int = 250, timeout: float = 1.6) -> List[Tuple[ProxyConfig, float]]:
    sem = asyncio.Semaphore(concurrency)
    tasks = [_tcp_probe(c, sem, timeout=timeout) for c in configs]
    results: List[Tuple[ProxyConfig, float]] = []
    for coro in asyncio.as_completed(tasks):
        res = await coro
        if res is not None:
            results.append(res)
    return results


def prefilter_tcp(
    configs: List[ProxyConfig],
    max_probe: int = 4000,
    max_candidates: int = 240,
    concurrency: int = 250,
) -> List[Tuple[ProxyConfig, float]]:
    """Concurrently TCP-ping configs and return balanced fastest candidates across protocols."""
    pool = list(configs)
    if len(pool) > max_probe:
        # Stratified sample across protocols so each protocol stays represented
        by_proto: Dict[str, List[ProxyConfig]] = {}
        for c in pool:
            by_proto.setdefault(c.protocol, []).append(c)
        sampled: List[ProxyConfig] = []
        quota = max(1, max_probe // max(1, len(by_proto)))
        for proto_list in by_proto.values():
            random.shuffle(proto_list)
            sampled.extend(proto_list[:quota])
        pool = sampled[:max_probe]

    reachable = asyncio.run(_tcp_filter_async(pool, concurrency=concurrency))
    reachable.sort(key=lambda x: x[1])

    # Keep protocol diversity among top TCP candidates
    by_proto_ok: Dict[str, List[Tuple[ProxyConfig, float]]] = {}
    for item in reachable:
        by_proto_ok.setdefault(item[0].protocol, []).append(item)

    selected: List[Tuple[ProxyConfig, float]] = []
    idx = 0
    while len(selected) < max_candidates:
        added = False
        for proto in ("vless", "vmess", "trojan", "ss"):
            plist = by_proto_ok.get(proto, [])
            if idx < len(plist):
                selected.append(plist[idx])
                added = True
                if len(selected) >= max_candidates:
                    break
        if not added:
            break
        idx += 1

    return selected


def _curl_socks(port: int, url: str, max_time: float = 5.0, discard_body: bool = True) -> Tuple[int, float, float, str]:
    """Run curl through SOCKS5 proxy; returns (http_code, ttfb_sec, speed_bps, body)."""
    cmd = [
        "curl",
        "-sS",
        "-L",
        "--socks5-hostname",
        f"127.0.0.1:{port}",
        "--connect-timeout",
        "4",
        "--max-time",
        str(max_time),
        "-w",
        "\n__METRICS__:%{http_code} %{time_starttransfer} %{speed_download}",
    ]
    if discard_body:
        cmd.extend(["-o", "/dev/null"])
    cmd.append(url)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max_time + 2)
        out = proc.stdout or ""
        marker = "\n__METRICS__:"
        if marker in out:
            body, metrics = out.rsplit(marker, 1)
        elif out.startswith("__METRICS__:"):
            body, metrics = "", out[len("__METRICS__:"):]
        else:
            return (0, 0.0, 0.0, "")
        parts = metrics.strip().split()
        code = int(parts[0]) if len(parts) > 0 else 0
        ttfb = float(parts[1]) if len(parts) > 1 else 0.0
        bps = float(parts[2]) if len(parts) > 2 else 0.0
        return (code, ttfb, bps, body)
    except Exception:
        return (0, 0.0, 0.0, "")


def _probe_single_proxy(port: int, cfg: ProxyConfig, tcp_ms: float) -> Optional[Dict[str, object]]:
    """Measure real HTTPS ping, jitter, exit IP, speed, and unlocks for one SOCKS5 port."""
    latencies: List[float] = []
    for _ in range(3):
        code, ttfb, _, _ = _curl_socks(port, "https://cp.cloudflare.com/generate_204", max_time=4.0, discard_body=True)
        if code in (200, 204) and ttfb > 0:
            latencies.append(ttfb * 1000.0)
    if len(latencies) < 2:
        return None

    ping_ms = statistics.median(latencies)
    jitter_ms = max(latencies) - min(latencies)

    # Exit IP + Cloudflare PoP
    exit_ip = ""
    cf_loc = ""
    cf_colo = ""
    code, _, _, trace_body = _curl_socks(port, "https://www.cloudflare.com/cdn-cgi/trace", max_time=5.0, discard_body=False)
    if code == 200 and trace_body:
        kv = dict(line.split("=", 1) for line in trace_body.splitlines() if "=" in line)
        exit_ip = kv.get("ip", "").strip()
        cf_loc = kv.get("loc", "").strip()
        cf_colo = kv.get("colo", "").strip()

    if not exit_ip:
        code, _, _, ip_body = _curl_socks(port, "https://api.ipify.org", max_time=5.0, discard_body=False)
        if code == 200 and ip_body.strip():
            exit_ip = ip_body.strip()

    if not exit_ip:
        return None

    # Download speed (2.5 MB capped at 6s)
    code, _, bps, _ = _curl_socks(
        port, "https://speed.cloudflare.com/__down?bytes=2500000", max_time=6.0, discard_body=True
    )
    speed_mbps = (bps * 8.0) / 1_000_000.0 if bps > 0 else 0.0
    if speed_mbps <= 0.05:
        return None

    # Service unlock checks
    g_code, _, _, _ = _curl_socks(port, "https://www.google.com/generate_204", max_time=4.0, discard_body=True)
    yt_code, _, _, _ = _curl_socks(port, "https://www.youtube.com/generate_204", max_time=4.0, discard_body=True)
    ai_code, _, _, _ = _curl_socks(port, "https://chatgpt.com/cdn-cgi/trace", max_time=4.0, discard_body=True)

    return {
        "config": cfg,
        "tcp_ms": tcp_ms,
        "ping_ms": ping_ms,
        "jitter_ms": jitter_ms,
        "speed_mbps": speed_mbps,
        "exit_ip": exit_ip,
        "cf_loc": cf_loc,
        "cf_colo": cf_colo,
        "unlock_google": g_code in (200, 204),
        "unlock_youtube": yt_code in (200, 204),
        "unlock_chatgpt": ai_code == 200,
    }


def _validate_batch_with_xray(xray_bin: str, items: List[Tuple[int, ProxyConfig]], work_dir: Path) -> List[Tuple[int, ProxyConfig]]:
    """Filter out any individual ProxyConfig that fails Xray's config validator."""
    cfg_path = work_dir / "test_batch.json"
    cfg_obj = build_xray_batch_config(items)
    if not cfg_obj["inbounds"]:
        return []
    cfg_path.write_text(json.dumps(cfg_obj), encoding="utf-8")
    chk = subprocess.run([xray_bin, "run", "-test", "-config", str(cfg_path)], capture_output=True, text=True)
    if chk.returncode == 0:
        # Keep only items that actually produced an inbound
        valid_ports = {inb["port"] for inb in cfg_obj["inbounds"]}
        return [it for it in items if it[0] in valid_ports]

    if len(items) == 1:
        return []
    mid = len(items) // 2
    return _validate_batch_with_xray(xray_bin, items[:mid], work_dir) + _validate_batch_with_xray(
        xray_bin, items[mid:], work_dir
    )


def test_with_xray(
    candidates: List[Tuple[ProxyConfig, float]],
    xray_bin: Optional[str] = None,
    batch_size: int = 25,
    base_port: int = 22000,
) -> List[TestedProxy]:
    """Spin up Xray-core batches, probe all candidates end-to-end, and enrich with IP cleanliness."""
    resolved_bin = xray_bin or shutil.which("xray") or shutil.which("v2ray")
    if not resolved_bin:
        raise RuntimeError("xray binary not found in PATH (pass --xray-bin or install Xray-core).")

    raw_results: List[Dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="xray_chk_") as tmp:
        work_dir = Path(tmp)
        for start in range(0, len(candidates), batch_size):
            chunk = candidates[start : start + batch_size]
            items = [(base_port + i, cfg) for i, (cfg, _) in enumerate(chunk)]
            tcp_map = {cfg.dedup_key: tcp_ms for cfg, tcp_ms in chunk}

            valid_items = _validate_batch_with_xray(resolved_bin, items, work_dir)
            if not valid_items:
                continue

            cfg_file = work_dir / f"batch_{start}.json"
            cfg_file.write_text(json.dumps(build_xray_batch_config(valid_items)), encoding="utf-8")

            proc = subprocess.Popen(
                [resolved_bin, "run", "-config", str(cfg_file)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                time.sleep(0.6)
                if proc.poll() is not None:
                    continue
                with ThreadPoolExecutor(max_workers=len(valid_items)) as pool:
                    futures = [
                        pool.submit(_probe_single_proxy, port, cfg, tcp_map[cfg.dedup_key])
                        for port, cfg in valid_items
                    ]
                    for fut in as_completed(futures):
                        res = fut.result()
                        if res is not None:
                            raw_results.append(res)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

    # Check IP cleanliness concurrently across unique exit IPs
    ip_cache: Dict[str, IPReputation] = {}
    cf_loc_map = {str(r["exit_ip"]): str(r.get("cf_loc") or "") for r in raw_results if r.get("cf_loc")}
    unique_ips = sorted({str(r["exit_ip"]) for r in raw_results})
    with ThreadPoolExecutor(max_workers=4) as pool:
        ip_futs = {pool.submit(check_ip_reputation, ip, {}, cf_loc_map.get(ip, "")): ip for ip in unique_ips}
        for fut in as_completed(ip_futs):
            rep = fut.result()
            ip_cache[rep.ip] = rep

    tested: List[TestedProxy] = []
    for r in raw_results:
        rep = ip_cache[str(r["exit_ip"])]
        ping_ms = float(r["ping_ms"])
        jitter_ms = float(r["jitter_ms"])
        speed_mbps = float(r["speed_mbps"])
        u_g = bool(r["unlock_google"])
        u_yt = bool(r["unlock_youtube"])
        u_ai = bool(r["unlock_chatgpt"])

        # Composite score (0-100): Speed (40) + Ping/Jitter (30) + IP Cleanliness (25) + Unlocks (5)
        speed_pts = min(40.0, (speed_mbps / 50.0) * 40.0)
        ping_pts = max(0.0, 30.0 - (ping_ms / 15.0) - (jitter_ms / 25.0))
        clean_pts = (rep.clean_score / 100.0) * 25.0
        unlock_pts = (2.0 if u_g else 0.0) + (1.5 if u_yt else 0.0) + (1.5 if u_ai else 0.0)
        total_score = round(speed_pts + ping_pts + clean_pts + unlock_pts, 2)

        tested.append(
            TestedProxy(
                config=r["config"],  # type: ignore[arg-type]
                tcp_ms=float(r["tcp_ms"]),
                ping_ms=round(ping_ms, 1),
                jitter_ms=round(jitter_ms, 1),
                speed_mbps=round(speed_mbps, 2),
                exit_ip=str(r["exit_ip"]),
                cf_colo=str(r["cf_colo"]),
                cf_loc=str(r["cf_loc"]),
                reputation=rep,
                unlock_google=u_g,
                unlock_youtube=u_yt,
                unlock_chatgpt=u_ai,
                score=total_score,
            )
        )

    tested.sort(key=lambda x: x.score, reverse=True)
    return tested
