# Best V2Ray Top-10 Subscription

Automated proxy aggregator, end-to-end speed/ping tester, and IP cleanliness scorer sourced from [`barry-far/V2ray-Config`](https://github.com/barry-far/V2ray-Config) (updated **every hour** by GitHub Actions).

- **Last Updated:** `2026-12-09 14:56 UTC`
- **Parsed Unique Configs:** `4059` | **Xray Verified Working:** `47`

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

## Top 10 Live Proxies

| # | Country | Protocol | Exit IP | Ping (Jitter) | Download Speed | IP Clean | IP Type | ISP | Unlocks | Score |
|---:|:---:|:---:|---|---:|---:|---:|---|---|---|---:|
| 1 | 🇺🇸 US | `ss` | `67.220.73.178` | 35 ms (±14) | **149.8 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 86.1 |
| 2 | 🇺🇸 US | `ss` | `216.106.178.169` | 30 ms (±22) | **65.0 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 86.1 |
| 3 | 🇺🇸 US | `ss` | `38.128.66.32` | 31 ms (±1) | **181.9 Mbps** | **51/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 85.7 |
| 4 | 🇺🇸 US | `ss` | `185.230.230.142` | 66 ms (±16) | **50.1 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 84.0 |
| 5 | 🇺🇸 US | `ss` | `45.86.51.142` | 72 ms (±11) | **94.5 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 83.8 |
| 6 | 🇺🇸 US | `ss` | `38.107.226.140` | 66 ms (±23) | **68.6 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 83.7 |
| 7 | 🇺🇸 US | `ss` | `135.148.42.13` | 94 ms (±3) | **71.1 Mbps** | **56/100** | Proxy/VPN | OVH SAS | Google, YouTube, ChatGPT | 82.6 |
| 8 | 🇺🇸 US | `ss` | `199.71.214.201` | 108 ms (±5) | **55.8 Mbps** | **56/100** | Proxy/VPN | Psychz Networks | Google, YouTube, ChatGPT | 81.6 |
| 9 | 🇺🇸 US | `ss` | `200.102.179.179` | 104 ms (±12) | **64.0 Mbps** | **56/100** | Proxy/VPN | WEDEPLOY SAS | Google, YouTube, ChatGPT | 81.5 |
| 10 | 🇺🇸 US | `ss` | `2604:a880:800:14:0:2:69c9:4000` | 105 ms (±28) | **65.6 Mbps** | **56/100** | Proxy/VPN | DigitalOcean, LLC | Google, YouTube, ChatGPT | 80.9 |

## How Ranking & IP Cleanliness Work

1. **Fetch & Deduplicate:** Pulls `vless`, `vmess`, `trojan`, and `ss` configs from `barry-far/V2ray-Config`, filters invalid/private/unsupported entries, and deduplicates.
2. **Stage 1 (Async TCP Filter):** Concurrently probes TCP reachability and keeps the fastest diverse candidates across protocols.
3. **Stage 2 (Real Xray-core Verification):** Routes real HTTPS traffic through each proxy via local SOCKS5 ports to measure **3-sample median ping & jitter**, **download speed (Mbps)**, **exit IP**, and **Google / YouTube / ChatGPT** reachability.
4. **IP Cleanliness (0–100):** Scores each unique exit IP using `ipquery.io`, `ip-api.com`, `proxycheck.io`, and DNSBL (`bl.spamcop.net`, `b.barracudacentral.org`) to penalize proxies flagged as Tor, abuser, DNSBL-listed, public proxy/VPN, or high fraud-risk.
5. **Top 10 Selection:** Picks the top 10 distinct exit IPs ranked by Speed (40%), Ping/Jitter (30%), IP Cleanliness (25%), and Unlocks (5%).
