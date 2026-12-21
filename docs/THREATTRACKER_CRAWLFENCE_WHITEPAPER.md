# ThreatTracker CrawlFence v0.1.0 — Technical Whitepaper

**Sovereign AI Crawler Auditing, Polite Commercial Enforcement (HTTP 402/403/429), Isolated Perimeter Firewalling & Tamper-Evident SHA-256 Compliance Receipts**

**Published by:** ThreatTracker Labs  
**Website:** https://threattrackerlabs.com  
**License:** MIT (100% Free & Open-Source Core)  
**Version:** 0.1.0  

---

## 1. Executive Summary: Why Paper Policies Are Not Perimeter Controls

Across the modern web, publishers, independent software engineers, research institutions, and enterprise legal teams face an asymmetric problem: automated AI training crawlers ingest proprietary documentation, code, and intellectual property at massive scale while treating `robots.txt` and text-file license prohibitions as optional suggestions.

`robots.txt` is a **paper sign**. A restrictive license file is a **legal notice**. Neither stops an automated crawler from burning your bandwidth or harvesting your data—and a silent firewall drop stops a single connection without producing the verifiable compliance evidence organizations need to prove notice and disregard.

**ThreatTracker CrawlFence** closes that gap with a **zero-dependency, zero-telemetry, pure Python 3** open-source toolkit designed around three principles:

1. **Measure First (A–F Politeness Scorecard):** Audit existing nginx, Apache, Caddy, or Cloudflare logs against your published `robots.txt` before changing a single firewall rule.
2. **Enforce Politely & Safely:** Apply modular per-vendor controls across isolated Linux `nftables`, Cloudflare WAF, nginx, and Caddy—defaulting to RFC-compliant `HTTP 402 Payment Required` commercial licensing notices while keeping `/robots.txt` publicly readable.
3. **Prove Everything Cryptographically:** Seal your `robots.txt` SHA-256 digest and every observed disregard, post-notice repeat hit, or User-Agent spoof into a tamper-evident **SHA-256 hash-chained compliance receipt** (`.receipt.jsonl`) that any auditor or counsel can verify offline.

---

## 2. Architecture & Design Philosophy

CrawlFence intentionally uses **zero third-party pip packages** and **zero outbound telemetry**. Every line of code runs on Python 3's standard library so security engineers can audit the full repository in minutes.

### 2.1 Modular AI Crawler Switchboard (`crawlfence/feeds/registry.py`)
Rather than hard-coding a single vendor, CrawlFence provides an extensible switchboard covering major AI training and AI search crawlers (`anthropic`, `openai`, `bytedance`, `meta`, `perplexity`, `commoncrawl`, `amazon`, `apple`, `google-extended`) plus category presets (`all-ai-training`, `all-ai`, `ai-search`, `archive`). Operators compose policies declaratively (`--block all-ai-training --allow openai`) and work 100% offline with verified seed CIDRs or opt into `--refresh-online` for official JSON prefix feeds.

### 2.2 Anti-Self-Brick CIDR Guardrails (`crawlfence/safety/guardrails.py`)
Static community IP lists carry an operational hazard: a typo, overly broad BGP aggregate, or upstream compromise can lock an administrator out of their own server. CrawlFence validates and collapses every CIDR before rule generation, unconditionally rejecting:
- Default routes (`0.0.0.0/0`, `::/0`) and overly broad prefixes (`< /12` IPv4, `< /28` IPv6)
- Loopback (`127.0.0.0/8`, `::1/128`), RFC1918 private LANs, link-local / cloud IMDS (`169.254.0.0/16`), CGNAT / Tailscale (`100.64.0.0/10`), multicast, and reserved ranges
- Published **Cloudflare IPv4 edge proxy ranges** (preventing accidental blackholing of Cloudflare-proxied human visitors)
- Any operator-declared `--protect-ip` management IP or bastion CIDR

### 2.3 A–F Politeness Scorecard & UA-Spoofing Detection (`crawlfence/audit/`)
CrawlFence stream-parses nginx/Apache Combined Log Format, Caddy structured JSON logs, and Cloudflare JSON logs, automatically unwrapping dual-stack IPv4-mapped IPv6 addresses (`::ffff:x.x.x.x`). Each crawler receives a deterministic **A–F grade** evaluating:
- Whether it fetched `/robots.txt`
- Count of requests hitting explicitly disallowed paths
- Count of repeated hits after receiving `HTTP 402`, `403`, or `429` notice
- **Undisclosed / Spoofed User-Agent detection:** traffic originating from a known vendor crawler CIDR presenting a generic desktop browser User-Agent receives an immediate **F** grade and a `UA_SPOOF_OR_UNDISCLOSED_CIDR` violation flag.

### 2.4 Cryptographic Proof-of-Trespass Receipts (`crawlfence/receipts/evidence.py`)
Every compliance receipt is written with `fsync` durability as a sequential SHA-256 hash chain:
- **Record 0 (`genesis`):** Domain, UTC timestamp, `robots.txt` presence and SHA-256 digest, and CrawlFence version.
- **Records 1..N (`violation`):** Individual timestamped violations chaining `prev_sha256` into canonical JSON `entry_sha256`.
- **Final Record (`seal`):** Aggregate traffic stats, Politeness Grades, violation counts, and `final_chain_sha256`.

Any single-byte edit, record deletion, or reordering invalidates the chain and is caught immediately by `python3 -m crawlfence verify-receipt`.

### 2.5 Isolated Atomic Enforcement (`crawlfence/exporters/`)
- **Linux `nftables`:** Owns strictly `table inet threattracker_crawlfence` with atomic set replacement and mandatory `nft -c -f -` pre-validation. Never touches UFW, firewalld, Docker, or SSH chains, and defaults to safe `--dry-run`.
- **Cloudflare WAF / nginx / Caddy:** Always exempts `/robots.txt` so crawlers cannot claim lack of notice, while supporting polite `HTTP 402 Payment Required` commercial notices, `HTTP 403` legal notices, RFC-compliant `HTTP 429` (`Retry-After: 86400`), or silent drop.

---

## 3. Real-World Use Cases

1. **Independent Developers & Open-Source Maintainers:** Audit documentation sites in 30 seconds, publish factual A–F crawler scorecards, and stop bandwidth drains from aggressive scrapers without breaking search indexing.
2. **Digital Publishers & SaaS Platforms:** Replace silent blocks with `HTTP 402 Payment Required` commercial licensing notices on Cloudflare WAF and nginx, turning unauthorized scraping into documented licensing opportunities.
3. **Enterprise Security & Legal / IP Governance Teams:** Generate offline-verifiable SHA-256 compliance receipts proving published `robots.txt` policy, clear perimeter notice, and continued automated disregard for IP counsel and compliance audits.

---

## 4. Verification & Trust-and-Verify Engineering

ThreatTracker CrawlFence v0.1.0 ships with an automated 15-test proof suite (`tests/run_all_tests.py`) verifying guardrail enforcement, multi-format log parsing, IPv4-mapped IPv6 unwrapping, UA-spoofing detection, SHA-256 tamper rejection, isolated `nftables` dry-run safety, and end-to-end CLI execution.

**Explore the full ThreatTracker Labs defensive and authorized validation suite at https://threattrackerlabs.com.**
