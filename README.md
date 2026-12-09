# Best V2Ray Top-10 Subscription

Automated proxy aggregator, end-to-end speed/ping tester, and IP cleanliness scorer sourced from [`barry-far/V2ray-Config`](https://github.com/barry-far/V2ray-Config) (updated **every hour** by GitHub Actions). Every proxy comment automatically starts with the **detected exit-IP country flag, country name, and exit IP** so you know the location before connecting.

- **Last Updated:** `2026-12-09 15:29 UTC`
- **Parsed Unique Configs:** `4059` | **Xray Verified Working:** `79`

## Subscription Links

- **Top 10 (Base64 — recommended for v2rayN / v2rayNG / Hiddify / Shadowrocket / v2rayA):**
  `https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/top10_base64.txt`
- **Top 10 (Plain URIs):**
  `https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/top10.txt`
- **Top 10 (Clash / Mihomo YAML):**
  `https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/top10_clash.yaml`
- **All Verified Clean Proxies (Plain / Base64):**
  `https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/clean_all.txt` | `https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/clean_all_base64.txt`
- **By Protocol:**
  [`vless`](https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/by_protocol/vless.txt) | [`vmess`](https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/by_protocol/vmess.txt) | [`trojan`](https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/by_protocol/trojan.txt) | [`ss`](https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/by_protocol/ss.txt)
- **By Exit Country (Base64):**
  [🇨🇦 CA (11)](https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/by_country/CA_base64.txt) | [🇩🇪 DE (4)](https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/by_country/DE_base64.txt) | [🇺🇸 US (64)](https://raw.githubusercontent.com/cannykorea102030-wq/best-v2ray-sub/main/sub/by_country/US_base64.txt)

## Top 10 Live Proxies

| # | Country | Protocol | Exit IP | Ping (Jitter) | Download Speed | IP Clean | IP Type | ISP | Unlocks | Score |
|---:|:---|:---:|---|---:|---:|---:|---|---|---|---:|
| 1 | 🇺🇸 United States | `ss` | `185.230.230.142` | 31 ms (±41) | **227.9 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 85.3 |
| 2 | 🇺🇸 United States | `vmess` | `67.220.95.3` | 36 ms (±43) | **122.3 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 84.9 |
| 3 | 🇺🇸 United States | `ss` | `45.86.51.142` | 28 ms (±65) | **262.5 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 84.6 |
| 4 | 🇺🇸 United States | `vmess` | `67.220.95.49` | 42 ms (±57) | **153.2 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 83.9 |
| 5 | 🇺🇸 United States | `vmess` | `38.107.226.5` | 51 ms (±48) | **62.0 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 83.7 |
| 6 | 🇺🇸 United States | `ss` | `193.151.160.142` | 83 ms (±13) | **51.3 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 82.9 |
| 7 | 🇺🇸 United States | `ss` | `193.151.160.133` | 83 ms (±19) | **53.9 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 82.7 |
| 8 | 🇺🇸 United States | `ss` | `193.151.163.142` | 77 ms (±30) | **114.8 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 82.7 |
| 9 | 🇺🇸 United States | `ss` | `135.148.42.13` | 67 ms (±50) | **157.1 Mbps** | **56/100** | Proxy/VPN | OVH SAS | Google, YouTube, ChatGPT | 82.5 |
| 10 | 🇨🇦 Canada | `ss` | `192.99.151.230` | 88 ms (±29) | **64.5 Mbps** | **56/100** | Proxy/VPN | OVH SAS | Google, YouTube, ChatGPT | 82.0 |

## How Ranking & IP Cleanliness Work

1. **Fetch & Deduplicate:** Pulls `vless`, `vmess`, `trojan`, and `ss` configs from `barry-far/V2ray-Config`, filters invalid/private/unsupported entries, and deduplicates.
2. **Stage 1 (Async TCP Filter):** Concurrently probes TCP reachability and keeps the fastest diverse candidates across protocols.
3. **Stage 2 (Real Xray-core Verification):** Routes real HTTPS traffic through each proxy via local SOCKS5 ports to measure **3-sample median ping & jitter**, **download speed (Mbps)**, **exit IP**, and **Google / YouTube / ChatGPT** reachability.
4. **Exit-IP Country Flag & Cleanliness (0–100):** Detects each proxy's actual exit IP country (`api.ipquery.io`, `ip-api.com`, `proxycheck.io`, Cloudflare trace fallback, plus `bl.spamcop.net` & `b.barracudacentral.org`), prefixes every proxy comment with its country flag + name + exit IP (`--geo-comment` option), and exports per-country feeds under `sub/by_country/`.
5. **Top 10 Selection:** Picks the top 10 distinct exit IPs ranked by Speed (40%), Ping/Jitter (30%), IP Cleanliness (25%), and Unlocks (5%).
