# Changelog

## v3.0.6 Pro hotfix - 2026-12-07

QA audit fixes (each with a regression test in tests/test_hotfix.py):

- Source patterns no longer flag view/pure getters such as
  isBlacklisted() or mintingEnabled() as owner powers, and
  setFeeRecipient/setTaxWallet are no longer mistaken for tax-rate
  setters.
- Liquidity/market-cap ratio now only uses a pool where the scanned
  token is the base token (DexScreener market cap describes the base
  token); a DexScreener 404 now means "no pool found" instead of
  "module unavailable".
- A failed honeypot simulation (simulationSuccess=false) is no
  longer reported as "simulation passed".
- ERC-20 metadata RPC failure is reported as "metadata check
  unavailable" instead of falsely claiming the contract does not
  answer like a token.
- Explorer "contract source code not verified" responses are treated
  as the unverified-source finding, not as an API error.
- Rate-limit throttling is now shared across batch-scan threads, so
  concurrent scans stay within free API limits.
- Cache keys include the active weights config, so changing
  --config cannot return a stale cached score.

## v3.0.6 Pro - 2026-12-07

RUGSHIELD Pro Edition by DARK IBRAHIM.

- Seven chains: Ethereum, BSC, Polygon, Arbitrum, Base, Optimism,
  Avalanche. Runs on Kali Linux, Arch Linux, macOS (MacBook),
  Ubuntu, Windows, Termux / Kali NetHunter and Docker.
- New Bytecode module: PUSH4 selector extraction with correct PUSH
  data skipping, SELFDESTRUCT / DELEGATECALL / CALLCODE opcode
  detection, similarity matching against the editable
  data/scam_patterns.json database. Works when source is unverified.
- New Deployer Intelligence module: deployer's other contract
  creations (serial rug-puller warning) and funding-source check
  against the editable data/risky_addresses.json list (heuristic,
  labelled).
- Risk weights moved to data/weights.yaml (or --config YAML/JSON);
  every finding now carries severity, weight, confidence
  (low/medium/high), evidence, explanation and recommendation.
- Async batch scanning with concurrency limit, watch mode with
  score-change alerts, local SQLite cache with expiry (--no-cache),
  per-host rate-limit manager with retries and backoff.
- Output formats: rich console, JSON, interactive HTML (sortable
  tables, collapsible findings, score chart, XSS-escaped), Markdown,
  SARIF 2.1.0, and optional PDF via reportlab
  (requirements-extra.txt; skipped honestly when unavailable).
- Plugin system: drop a BaseAnalyzer subclass into
  rugshield/analyzers/ and it is discovered automatically.
- Telegram integration module with ready /rugcheck handler for the
  DARK IBRAHIM Tools Hub Bot (secrets via environment only).
- Optional FastAPI REST API extra (separate requirements).
- Dockerfile and GitHub Actions CI (lint + tests on Linux, macOS,
  Windows; Python 3.9 and 3.12).
- Read-only by design: never sends transactions, never asks for
  private keys or seed phrases. Optional free Etherscan V2 API key
  via environment / .env; no hardcoded secrets.
- Offline-safe: a failed API marks its module "unavailable" and the
  scan continues with honest limitations instead of fake results.
