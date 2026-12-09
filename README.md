# Best V2Ray Top-10 Subscription

Automated proxy aggregator, end-to-end speed/ping tester, and IP cleanliness scorer sourced from [`barry-far/V2ray-Config`](https://github.com/barry-far/V2ray-Config) (updated **every hour** by GitHub Actions).

- **Last Updated:** `2026-12-09 15:12 UTC`
- **Parsed Unique Configs:** `4059` | **Xray Verified Working:** `77`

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
| 1 | 🇺🇸 US | `ss` | `45.86.51.142` | 42 ms (±42) | **205.2 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 84.5 |
| 2 | 🇺🇸 US | `ss` | `185.230.230.142` | 36 ms (±61) | **210.4 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 84.2 |
| 3 | 🇺🇸 US | `vmess` | `172.111.38.246` | 65 ms (±28) | **107.1 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 83.6 |
| 4 | 🇺🇸 US | `ss` | `200.102.179.179` | 68 ms (±36) | **89.6 Mbps** | **56/100** | Proxy/VPN | WEDEPLOY SAS | Google, YouTube, ChatGPT | 83.0 |
| 5 | 🇺🇸 US | `vmess` | `67.220.95.3` | 62 ms (±52) | **90.2 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 82.8 |
| 6 | 🇺🇸 US | `ss` | `135.148.42.13` | 92 ms (±6) | **125.3 Mbps** | **56/100** | Proxy/VPN | OVH SAS | Google, YouTube, ChatGPT | 82.6 |
| 7 | 🇺🇸 US | `vmess` | `67.220.95.49` | 62 ms (±56) | **142.5 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 82.6 |
| 8 | 🇺🇸 US | `ss` | `193.151.160.142` | 95 ms (±6) | **58.5 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 82.4 |
| 9 | 🇺🇸 US | `ss` | `185.215.132.142` | 100 ms (±17) | **77.0 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 81.7 |
| 10 | 🇺🇸 US | `ss` | `38.121.43.231` | 111 ms (±4) | **78.8 Mbps** | **56/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 81.5 |

## How Ranking & IP Cleanliness Work

1. **Fetch & Deduplicate:** Pulls `vless`, `vmess`, `trojan`, and `ss` configs from `barry-far/V2ray-Config`, filters invalid/private/unsupported entries, and deduplicates.
2. **Stage 1 (Async TCP Filter):** Concurrently probes TCP reachability and keeps the fastest diverse candidates across protocols.
3. **Stage 2 (Real Xray-core Verification):** Routes real HTTPS traffic through each proxy via local SOCKS5 ports to measure **3-sample median ping & jitter**, **download speed (Mbps)**, **exit IP**, and **Google / YouTube / ChatGPT** reachability.
4. **IP Cleanliness (0–100):** Scores each unique exit IP using `ipquery.io`, `ip-api.com`, `proxycheck.io`, and DNSBL (`bl.spamcop.net`, `b.barracudacentral.org`) to penalize proxies flagged as Tor, abuser, DNSBL-listed, public proxy/VPN, or high fraud-risk.
5. **Top 10 Selection:** Picks the top 10 distinct exit IPs ranked by Speed (40%), Ping/Jitter (30%), IP Cleanliness (25%), and Unlocks (5%).
