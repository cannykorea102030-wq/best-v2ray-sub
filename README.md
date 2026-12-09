# Best V2Ray Top-10 Subscription

Automated proxy aggregator, end-to-end speed/ping tester, and IP cleanliness scorer sourced from [`barry-far/V2ray-Config`](https://github.com/barry-far/V2ray-Config).

- **Last Updated:** `2026-12-09 10:43 UTC`
- **Parsed Unique Configs:** `4059` | **Xray Verified Working:** `10`

## Subscription Links

- **Top 10 (Base64 — recommended for v2rayN / v2rayNG / Hiddify / Shadowrocket / v2rayA):**
  `https://raw.githubusercontent.com/OWNER/REPO/main/sub/top10_base64.txt`
- **Top 10 (Plain URIs):**
  `https://raw.githubusercontent.com/OWNER/REPO/main/sub/top10.txt`
- **Top 10 (Clash / Mihomo YAML):**
  `https://raw.githubusercontent.com/OWNER/REPO/main/sub/top10_clash.yaml`
- **All Verified Clean Proxies (Plain / Base64):**
  `https://raw.githubusercontent.com/OWNER/REPO/main/sub/clean_all.txt` | `https://raw.githubusercontent.com/OWNER/REPO/main/sub/clean_all_base64.txt`
- **By Protocol:**
  [`vless`](https://raw.githubusercontent.com/OWNER/REPO/main/sub/by_protocol/vless.txt) | [`vmess`](https://raw.githubusercontent.com/OWNER/REPO/main/sub/by_protocol/vmess.txt) | [`trojan`](https://raw.githubusercontent.com/OWNER/REPO/main/sub/by_protocol/trojan.txt) | [`ss`](https://raw.githubusercontent.com/OWNER/REPO/main/sub/by_protocol/ss.txt)

## Top 10 Live Proxies

| # | Country | Protocol | Exit IP | Ping (Jitter) | Download Speed | IP Clean | IP Type | ISP | Unlocks | Score |
|---:|:---:|:---:|---|---:|---:|---:|---|---|---|---:|
| 1 | 🇩🇪 DE | `ss` | `185.176.204.142` | 39 ms (±5) | **158.8 Mbps** | **28/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 79.2 |
| 2 | 🇨🇭 CH | `ss` | `186.190.215.251` | 62 ms (±10) | **79.0 Mbps** | **28/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 77.5 |
| 3 | 🇨🇭 CH | `ss` | `23.166.88.189` | 65 ms (±6) | **72.0 Mbps** | **28/100** | Proxy/VPN | GTHost | Google, YouTube, ChatGPT | 77.4 |
| 4 | 🇳🇱 NL | `ss` | `193.29.139.169` | 70 ms (±10) | **81.4 Mbps** | **28/100** | Proxy/VPN | Greenhost BV | Google, YouTube, ChatGPT | 76.9 |
| 5 | 🇳🇱 NL | `ss` | `193.29.139.132` | 70 ms (±14) | **61.9 Mbps** | **28/100** | Proxy/VPN | Greenhost BV | Google, YouTube, ChatGPT | 76.7 |
| 6 | 🇳🇱 NL | `ss` | `193.29.139.198` | 73 ms (±16) | **77.9 Mbps** | **28/100** | Proxy/VPN | Greenhost BV | Google, YouTube, ChatGPT | 76.5 |
| 7 | 🇩🇪 DE | `ss` | `163.123.193.7` | 98 ms (±81) | **56.1 Mbps** | **28/100** | Proxy/VPN | AGX Management Consultancy - | Google, YouTube, ChatGPT | 72.2 |
| 8 | 🇳🇱 NL | `ss` | `193.29.139.161` | 148 ms (±212) | **45.1 Mbps** | **28/100** | Proxy/VPN | Greenhost BV | Google, YouTube, ChatGPT | 59.7 |
| 9 | 🇩🇪 DE | `ss` | `163.123.193.9` | 94 ms (±34) | **0.5 Mbps** | **28/100** | Proxy/VPN | AGX Management Consultancy - | Google, YouTube, ChatGPT | 34.8 |
| 10 | 🇬🇧 GB | `vmess` | `57.129.132.223` | 1945 ms (±2026) | **7.4 Mbps** | **28/100** | Proxy/VPN | OVH SAS | Google, YouTube, ChatGPT | 17.9 |

## How Ranking & IP Cleanliness Work

1. **Fetch & Deduplicate:** Pulls `vless`, `vmess`, `trojan`, and `ss` configs from `barry-far/V2ray-Config`, filters invalid/private/unsupported entries, and deduplicates.
2. **Stage 1 (Async TCP Filter):** Concurrently probes TCP reachability and keeps the fastest diverse candidates across protocols.
3. **Stage 2 (Real Xray-core Verification):** Routes real HTTPS traffic through each proxy via local SOCKS5 ports to measure **3-sample median ping & jitter**, **download speed (Mbps)**, **exit IP**, and **Google / YouTube / ChatGPT** reachability.
4. **IP Cleanliness (0–100):** Scores each unique exit IP using `ipquery.io`, `ip-api.com`, `proxycheck.io`, and DNSBL (`bl.spamcop.net`, `b.barracudacentral.org`) to penalize proxies flagged as Tor, abuser, DNSBL-listed, public proxy/VPN, or high fraud-risk.
5. **Top 10 Selection:** Picks the top 10 distinct exit IPs ranked by Speed (40%), Ping/Jitter (30%), IP Cleanliness (25%), and Unlocks (5%).
