# ThreatTracker CrawlFence — 1-Page Executive Solution Brief

**Paper policies don't protect your data. Perimeter controls — and cryptographic receipts — do.**

---

## The Problem
Automated AI crawlers routinely ignore `robots.txt` and text-file license prohibitions. Meanwhile, hand-copied firewall scripts break production servers, block real visitors behind Cloudflare, and leave organizations with **zero verifiable evidence** that a crawler ignored their published terms.

## The Solution: ThreatTracker CrawlFence (Free & Open-Source — MIT)
A **zero-dependency, zero-telemetry Python 3** perimeter toolkit built by **ThreatTracker Labs** that gives developers, publishers, and enterprise security teams four decisive capabilities in 30 seconds:

1. **A–F Politeness Scorecard (`audit`):** Scans nginx, Apache, Caddy, or Cloudflare logs against your `robots.txt`, quantifying bandwidth burned, `robots.txt` disregard, continued hits after `402/403` notices, and **spoofed browser User-Agents** coming from known AI vendor CIDRs.
2. **SHA-256 Proof-of-Trespass Receipts (`receipt` & `verify-receipt`):** Seals your `robots.txt` hash and every logged violation into an `fsync`-durable, tamper-evident SHA-256 hash chain verifiable offline by auditors or legal counsel.
3. **Polite Commercial Enforcement (`HTTP 402` / `403` / `429`):** Exports drop-in **Cloudflare WAF**, **nginx**, and **Caddy** rules that keep `/robots.txt` readable (proving clear notice) while politely issuing an RFC-compliant `HTTP 402 Payment Required` licensing notice or `HTTP 429` (`Retry-After: 86400`) rate cap.
4. **Isolated Atomic `nftables` + Anti-Self-Brick Guardrails:** Manages only `table inet threattracker_crawlfence` (never touching UFW, Docker, or SSH) and automatically rejects loopback, RFC1918 LANs, CGNAT/Tailscale, overly broad prefixes, Cloudflare edge IPs, and your `--protect-ip`.

## Why Organizations Choose CrawlFence
- **Zero Risk:** Safe `--dry-run` default, 100% pure Python stdlib (`0` pip packages), zero phone-home telemetry.
- **Enterprise & Legal Ready:** Pure defensive, RFC-compliant sovereignty — zero shady tarpits, zero destructive payloads.
- **Built for Every Stack:** Works on bare-metal Linux (`nftables`), Cloudflare WAF, nginx, and Caddy.

## Upgrade Path Inside the ThreatTracker Labs Ecosystem
- **ThreatTracker Faraday Sentinel (\$49 one-time):** Headless Linux Suricata IDS + instant isolated `nftables` Software Faraday breach lockdown.
- **ThreatTracker GALA גְּלָא:** 100% air-gapped, zero-egress enterprise DFIR & forensic triage (`threat-tracker.org`).
- **ThreatTracker BAZA בְּזַע:** Scope-locked, cryptographically audited authorized security validation.

**ThreatTracker Labs — https://threattrackerlabs.com**
