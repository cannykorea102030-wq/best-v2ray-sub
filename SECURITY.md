# Security Policy

## Repository & Automation Controls
- Only the repository owner and the scheduled/manual GitHub Actions workflow (`permissions: contents: write` scoped strictly to the job) can modify files on `main`.
- Third-party GitHub Actions are pinned to full immutable commit SHAs.
- `Xray-core` releases are verified against upstream `SHA2-256` checksums (`.dgst`) before execution.
- Parsed proxy endpoints exclude private, loopback, link-local, and multicast IP ranges and are never passed to a shell.
- Strict TLS certificate verification is enforced during Xray testing and Clash YAML export (`skip-cert-verify: false`).

## Usage Caution
Proxies published in `sub/` are aggregated from public third-party lists (`barry-far/V2ray-Config`). Always use HTTPS endpoints when routing traffic through public proxies and avoid transmitting unencrypted sensitive credentials.

## Reporting a Security Issue
Please open a GitHub issue or private security advisory in this repository if you discover a bug or vulnerability.
