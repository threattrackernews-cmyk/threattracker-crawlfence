# ThreatTracker CrawlFence

**Paper policies don't protect your data. Perimeter controls do.**

`ThreatTracker CrawlFence` is a **100% free, open-source, zero-dependency Python** toolkit built by [ThreatTracker Labs](https://threattrackerlabs.com) that puts website owners, developers, and enterprise security teams back in control of automated AI crawlers.

- **Zero pip dependencies** (pure Python 3 standard library — read the entire codebase in 10 minutes).
- **Zero telemetry / zero phone-home** (runs 100% offline with verified seed CIDRs, or refreshes official JSON feeds only when you pass `--refresh-online`).
- **Polite, RFC-Compliant & Enterprise-Safe** (no shady tarpits, no malicious payloads — pure sovereignty, clear commercial notice, and court-grade cryptographic receipts).

---

## Why CrawlFence Exists

1. **`robots.txt` is a paper sign.** Polite crawlers obey it; aggressive scrapers ignore it.
2. **Silent blocks leave zero paper trail.** Dropping packets stops one scrape, but gives you no evidence of who ignored your published policy.
3. **Manual copy-paste firewall lists break servers.** One bad CIDR can lock you out of SSH or blackhole Cloudflare's edge proxies.

**CrawlFence solves all three:**

| Capability | What It Does |
|---|---|
| **1. A–F Politeness Scorecard (`audit`)** | Scans nginx, Apache, Caddy JSON, or Cloudflare logs against your `robots.txt` and grades every AI crawler **A through F** — flagging `robots.txt` disregard, bandwidth burned, continued hits after `402/403` notices, and **User-Agent spoofing** from known vendor CIDRs. |
| **2. SHA-256 Proof-of-Trespass Receipts (`receipt`)** | Seals your `robots.txt` digest + every timestamped violation into a tamper-evident **SHA-256 hash chain** (`.receipt.jsonl`) verifiable offline at any time (`verify-receipt`). |
| **3. Polite Commercial Notice (`402` / `403` / `429`)** | Exports drop-in **Cloudflare WAF**, **nginx**, and **Caddy** rules that always keep `/robots.txt` readable (proving clear notice) while politely returning `HTTP 402 Payment Required` (or `403` / `429 Retry-After: 86400`) to unauthorized AI bots. |
| **4. Isolated Atomic `nftables` + Anti-Self-Brick Guardrails** | Owns **only** `table inet threattracker_crawlfence` (never touches UFW, Docker, or SSH) and automatically rejects loopback, RFC1918 LAN, CGNAT/Tailscale, overly broad prefixes, Cloudflare edge IPs, and your `--protect-ip`. |

---

## Quick Start (30 Seconds)

```bash
# 1. See every modular crawler switch & preset
python3 -m crawlfence profiles

# 2. Audit your server logs first (read-only — changes nothing!)
python3 -m crawlfence audit /var/log/nginx/access.log --robots /var/www/html/robots.txt

# 3. Generate a tamper-evident SHA-256 Proof-of-Trespass compliance receipt
python3 -m crawlfence receipt /var/log/nginx/access.log \
  --domain yourdomain.com \
  --robots /var/www/html/robots.txt \
  -o crawlfence.receipt.jsonl \
  --markdown-out compliance_summary.md

# 4. Independently verify the receipt chain offline
python3 -m crawlfence verify-receipt crawlfence.receipt.jsonl
```

### Enforce Politely (Choose Your Stack)

```bash
# Cloudflare WAF Custom Rule (HTTP 402 Payment Required commercial notice)
python3 -m crawlfence export --target cloudflare \
  --block anthropic bytedance meta \
  --mode 402 \
  --domain yourdomain.com \
  --contact licensing@yourdomain.com

# nginx Drop-In Config (HTTP 402 or 429 Retry-After: 86400)
python3 -m crawlfence export --target nginx \
  --block all-ai-training --allow openai \
  --mode 402 -o crawlfence.nginx.conf

# Isolated Linux nftables (safe dry-run default — add --execute as root to apply)
python3 -m crawlfence apply --block anthropic bytedance --protect-ip 203.0.113.10 --show-rules
```

---

## Run the Automated Proof Suite & Reproducible Benchmarks

```bash
# 15/15 unit + integration proof tests
python3 tests/run_all_tests.py

# Reproducible 100,000-line throughput, guardrail & SHA-256 receipt benchmark
python3 benchmarks/run_benchmarks.py
```

### Verified Benchmarks *(Measured Locally — Pure Python 3 Stdlib, Zero Pip Packages)*

| Metric | Measured Result |
|---|---|
| **100,000-Line Multi-Crawler Log Audit** | **2.62 seconds** (`38,125 lines/sec`) |
| **1,000-Violation SHA-256 Receipt Chain Seal** | **33.88 ms** (`fsync`-durable) |
| **Offline SHA-256 Chain Verification (1,000 violations)** | **25.01 ms** (catches single-byte tamper) |
| **All 4 Exporters (`nftables`, Cloudflare, nginx, Caddy) + Guardrails** | **6.25 ms total** |
| **Anti-Self-Brick Poison-CIDR Suite** | **12/12 blocked** (`0.0.0.0/0`, LAN, IMDS, Tailscale, Cloudflare edge, `--protect-ip`) |
| **Peak Memory Footprint (100k-line audit)** | **32.5 MB RAM** |
| **External Dependencies** | **0** |

---

## Documentation

- [Technical Whitepaper (Markdown)](docs/THREATTRACKER_CRAWLFENCE_WHITEPAPER.md) | [PDF](docs/THREATTRACKER_CRAWLFENCE_WHITEPAPER.pdf)
- [1-Page Executive Solution Brief (Markdown)](docs/THREATTRACKER_CRAWLFENCE_SOLUTION_BRIEF.md) | [PDF](docs/THREATTRACKER_CRAWLFENCE_SOLUTION_BRIEF.pdf)

---

## Part of the ThreatTracker Labs Ecosystem

`ThreatTracker CrawlFence` is **free & open-source forever (MIT License)**. Need deeper defensive or authorized offensive infrastructure?

- **ThreatTracker Faraday Sentinel** — Headless Linux intrusion detection + instant isolated `nftables` Software Faraday lockdown (\$49 one-time) → [threattrackerlabs.com/faraday-ids.html](https://threattrackerlabs.com/faraday-ids.html)
- **ThreatTracker GALA גְּלָא** — 100% air-gapped, zero-egress enterprise DFIR & forensic triage → [threat-tracker.org](https://threat-tracker.org)
- **ThreatTracker BAZA בְּזַע** — Scope-locked, cryptographically audited authorized security validation → [threattrackerlabs.com/baza.html](https://threattrackerlabs.com/baza.html)

Built by **ThreatTracker Labs** — [https://threattrackerlabs.com](https://threattrackerlabs.com)
