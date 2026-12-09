"""CLI entrypoint to fetch, test, rank, and export Top 10 V2Ray/Xray configs."""

from __future__ import annotations

import argparse
from pathlib import Path

from .exporter import export_all
from .parser import fetch_all_configs
from .tester import prefilter_tcp, test_with_xray


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch, test, and publish Top-10 V2Ray/Xray subscription.")
    parser.add_argument("--out-dir", type=Path, default=Path("sub"), help="Output directory for subscription files")
    parser.add_argument("--readme", type=Path, default=Path("README.md"), help="README.md dashboard path")
    parser.add_argument("--max-probe", type=int, default=4500, help="Max unique configs to TCP-probe")
    parser.add_argument("--max-candidates", type=int, default=350, help="Max TCP-reachable candidates to test with Xray")
    parser.add_argument("--eu-quota", type=int, default=175, help="Reserved candidates from EU/closest to Luxembourg")
    parser.add_argument("--top-n", type=int, default=10, help="Number of top proxies to include in top10 subscription")
    parser.add_argument("--batch-size", type=int, default=25, help="Proxies per Xray instance batch")
    parser.add_argument("--xray-bin", type=str, default=None, help="Explicit path to xray binary")
    parser.add_argument("--repo", type=str, default="", help="GitHub OWNER/REPO slug for subscription URLs")
    parser.add_argument(
        "--geo-comment",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Detect exit IP country and include flag + country name + exit IP in proxy comment",
    )
    parser.add_argument(
        "--countries",
        type=str,
        default="",
        help="Optional comma-separated country codes filter (e.g. US,DE,GB)",
    )
    args = parser.parse_args()

    print("[1/4] Fetching configs from barry-far/V2ray-Config...")
    configs, parse_stats = fetch_all_configs()
    print(f"      Parsed {parse_stats['valid']} unique valid configs (from {parse_stats['total_lines']} lines).")

    print(f"[2/4] Async TCP pre-filtering up to {args.max_probe} configs (reserving {args.eu_quota} EU/Luxembourg-region slots)...")
    candidates = prefilter_tcp(
        configs,
        max_probe=args.max_probe,
        max_candidates=args.max_candidates,
        eu_quota=args.eu_quota,
    )
    print(f"      Selected {len(candidates)} candidates across global + EU pools.")

    print("[3/4] Testing candidates end-to-end via Xray-core (ping, speed, exit IP, cleanliness, unlocks)...")
    tested = test_with_xray(candidates, xray_bin=args.xray_bin, batch_size=args.batch_size)
    print(f"      Verified {len(tested)} working proxies.")

    country_filter = [c.strip().upper() for c in args.countries.split(",") if c.strip()] if args.countries else None
    print("[4/4] Exporting Top 10 subscriptions, by-country feeds, Clash YAML, JSON report, and README...")
    top10 = export_all(
        out_dir=args.out_dir,
        readme_path=args.readme,
        all_tested=tested,
        top_n=args.top_n,
        parse_stats=parse_stats,
        tcp_reachable_count=len(candidates),
        repo_slug=args.repo,
        geo_comment=args.geo_comment,
        countries=country_filter,
    )
    print(f"      Done. Exported {len(top10)} top proxies to {args.out_dir}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
