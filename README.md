![RUGSHIELD Pro banner](docs/banner.png)

<p align="center">
  <img src="logo.jpg" alt="DARK IBRAHIM logo" width="140">
</p>

# RUGSHIELD Pro v3.0.6

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-3.0.6%20Pro-red)
![Platforms](https://img.shields.io/badge/platforms-Kali%20%7C%20Arch%20%7C%20macOS%20%7C%20Ubuntu%20%7C%20Windows%20%7C%20Termux-lightgrey)
![Chains](https://img.shields.io/badge/chains-ETH%20%7C%20BSC%20%7C%20Polygon%20%7C%20Arbitrum%20%7C%20Base%20%7C%20Optimism%20%7C%20Avalanche-orange)

```
 ____  _   _  ____ ____  _   _ ___ _____ _     ____
|  _ \| | | |/ ___/ ___|| | | |_ _| ____| |   |  _ \
| |_) | | | | |  _\___ \| |_| || ||  _| | |   | | | |
|  _ <| |_| | |_| |___) |  _  || || |___| |___| |_| |
|_| \_\\___/ \____|____/|_| |_|___|_____|_____|____/
```

**Smart Contract Rug-Pull Detector (Pro Edition)** - a professional,
defensive Python tool that analyzes EVM smart contracts (Ethereum,
BSC, Polygon, Arbitrum, Base, Optimism, Avalanche) and reports
rug-pull / crypto-scam likelihood with a **0-100 risk score**, a
**confidence level**, and **evidence-backed** plain-language
explanations.

- **Author:** DARK IBRAHIM (Bug Bounty Hunter & Cyber Security Expert)
- **GitHub:** https://github.com/darkibrahim193-tech/rugshield-pro
- **Telegram:** https://t.me/Hunter_1B4H14
- **Facebook:** https://www.facebook.com/profile.php?id=61594594448616
- **Website:** https://darkibrahim193-tech.github.io/
- **License:** MIT
- **Version:** 3.0.6 (Pro Edition)
- **Platforms:** Kali Linux, Arch Linux, macOS (MacBook), Ubuntu,
  Windows, Termux / Kali NetHunter, Docker

> ⚠ For educational & defensive use. Not financial advice.
> RUGSHIELD reduces risk but **cannot guarantee safety**. Always DYOR.
> The tool is strictly read-only: it never sends transactions and
> never asks for your private key or seed phrase. Never share those.

![RUGSHIELD Pro demo - real scan output](docs/demo.png)

## Detection modules

Each module is a separate plugin file in `rugshield/analyzers/`.

| Module | What it checks |
|---|---|
| Contract Basics | Code exists? Answers like an ERC-20 (name/symbol/decimals/supply)? |
| Source Code | Verified or not; owner mint/burn/pause/blacklist/whitelist, changeable tax (flagged above 25% or uncapped), maxTx/maxWallet setters, withdraw/drain, proxy/upgradeable, `selfdestruct`, `delegatecall`, trading switch, honeypot transfer restrictions. Every finding carries evidence (function names). |
| Bytecode | Works even if source is unverified: PUSH4 selector extraction, SELFDESTRUCT / DELEGATECALL / CALLCODE opcodes, similarity match against editable `data/scam_patterns.json`. |
| Ownership | Renounced? Owner is a single wallet or a contract (possible multisig/timelock)? Contract age, deployer. |
| Deployer Intelligence | Deployer's other contract creations (serial rug-puller warning), funding source vs editable `data/risky_addresses.json` (heuristic, labelled). |
| Liquidity | DEX pool exists (DexScreener), liquidity size, liquidity vs market cap, pool age, LP locked/burned status where verifiable. |
| Holders | Top-10 concentration excluding burn/LP, largest holder, owner/deployer balance %, whale concentration above 50% flagged. |
| Honeypot Simulation | Free honeypot.is buy/sell simulation (ETH/BSC/Base) with measured taxes, GoPlus cross-check. Where no reliable method exists it reports "unavailable" honestly - never a fake result. |

### Risk scoring

Weights live in **`data/weights.yaml`** (not hardcoded); tune them or
pass `--config my-weights.yaml`. Every finding has severity, weight,
**confidence** (low/medium/high), evidence, a simple explanation and
a recommendation. The report shows a score-breakdown table, coverage
and overall confidence (lower when modules were unavailable).

| Score | Level |
|---|---|
| 0-24 | LOW |
| 25-49 | MEDIUM |
| 50-74 | HIGH |
| 75-100 | CRITICAL |

A low score with low coverage is **not** proof of safety.

## Installation

Requires Python 3.9+. Dependencies are light (`requests`, `rich`,
`jinja2`, `python-dotenv`, `pyyaml`) - no web3 needed, so it runs
well on phones too. Clone first (or unzip the release ZIP):

```bash
git clone https://github.com/darkibrahim193-tech/rugshield-pro.git
cd rugshield-pro
```

### Kali Linux / Kali NetHunter

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 -m rugshield scan 0xTokenAddress --chain eth
```

### Arch Linux

```bash
sudo pacman -S python python-pip
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python -m rugshield scan 0xTokenAddress --chain eth
```

### macOS (MacBook)

```bash
# Install Python 3.9+ from python.org or:  brew install python
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 -m rugshield scan 0xTokenAddress --chain eth
```

### Ubuntu / Debian

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 -m rugshield scan 0xTokenAddress --chain bsc
```

### Windows

```powershell
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python -m rugshield scan 0xTokenAddress --chain eth
```

### Termux (Android)

```bash
pkg install python git
pip install -r requirements.txt
python -m rugshield scan 0xTokenAddress --chain bsc
```

### Docker

```bash
docker build -t rugshield .
docker run --rm rugshield scan 0xTokenAddress --chain eth
# With your free explorer key:
docker run --rm -e ETHERSCAN_API_KEY=your_key rugshield scan 0xTokenAddress --chain base
```

You can also install it as a command: `pip install .` then run
`rugshield scan ...` from anywhere.

### Optional: free explorer API key (recommended)

Verified-source pattern analysis, exact holder data and deployer
history use the Etherscan V2 API. One free key works for all seven
chains. Get one at https://etherscan.io/apis, then:

```bash
cp .env.example .env
# edit .env and set ETHERSCAN_API_KEY=your_key_here
```

Never commit `.env` and never share your key. Without a key the tool
still runs; limited modules say so honestly instead of guessing.

## Usage

```bash
# Basic scan (Ethereum default). Chains: eth bsc polygon arbitrum
# base optimism avalanche
python3 -m rugshield scan 0xTokenAddress --chain eth
python3 -m rugshield scan 0xTokenAddress --chain avalanche

# Output formats: console (rich), json, html, markdown, sarif, pdf
python3 -m rugshield scan 0xTokenAddress --format json
python3 -m rugshield scan 0xTokenAddress --format html --output report.html
python3 -m rugshield scan 0xTokenAddress --format markdown
python3 -m rugshield scan 0xTokenAddress --format sarif --output report.sarif

# Batch scan (async, concurrency-limited). One address per line,
# optionally "address,chain"; # lines are comments.
python3 -m rugshield scan --file addresses.txt --concurrency 4

# Watch mode: re-scan hourly, alert on score change
python3 -m rugshield scan --file addresses.txt --watch 3600

# Custom weights, fresh scan (ignore cache), no banner, debug logs
python3 -m rugshield scan 0xTokenAddress --config my-weights.yaml --no-cache --no-banner --verbose
```

PDF output is an optional extra (`pip install -r
requirements-extra.txt`); without it the tool says so honestly and
suggests HTML instead. The HTML report is an interactive dark theme:
sortable tables, collapsible findings, score chart, DARK IBRAHIM
branding. All token data rendered into HTML is escaped (XSS-safe).

### Flags

| Flag | Meaning |
|---|---|
| `--chain` | eth \| bsc \| polygon \| arbitrum \| base \| optimism \| avalanche |
| `--file` | Batch scan from a text file |
| `--format` | console, json, html, markdown, sarif, pdf |
| `--output` | Write the report to this file |
| `--timeout` | Per-request timeout in seconds (default 15) |
| `--config` | Weights config file (YAML or JSON) |
| `--no-cache` | Ignore the local SQLite scan cache |
| `--concurrency` | Batch concurrency limit (default 4) |
| `--watch` | Re-scan every N seconds, alert on score change |
| `--no-banner` | Hide the ASCII banner |
| `--verbose` | Debug logging on stderr |

Scans are cached locally (SQLite, 1-hour expiry by default;
`RUGSHIELD_CACHE_TTL` to tune). API calls are rate-limit managed
with retries and backoff. If an API fails, other modules continue
and the failed one is marked "unavailable" (offline-safe).

## Plugin guide

Drop a file into `rugshield/analyzers/` with a `BaseAnalyzer`
subclass - it is discovered automatically:

```python
# rugshield/analyzers/my_check.py
from .base import BaseAnalyzer
from ..models import ModuleResult
from ..scoring import make_finding

class MyCheck(BaseAnalyzer):
    name = "My Check"
    order = 90  # lower runs earlier

    def analyze(self, ctx):
        result = ModuleResult(name=self.name, status="available",
                              summary="Checked.")
        result.findings.append(make_finding(
            self.name, "Example finding", 0,
            "What this means in simple language.",
            "What the user should do.",
            evidence="The exact data behind this finding.",
            confidence="high"))
        return result
```

`ctx` (`rugshield.context.ScanContext`) carries the address, chain,
HTTP/RPC/explorer clients and everything earlier modules learned
(owner, creator, source text, bytecode, pairs, ...).

## Editable data files

- `data/weights.yaml` - every finding's risk weight.
- `data/scam_patterns.json` - bytecode scam-pattern database
  (signatures, opcodes, min matches, risk points). Add your own.
- `data/risky_addresses.json` - your mixer/high-risk address list
  for deployer funding checks. Ships empty on purpose; add only
  addresses you have verified, e.g.
  `{"address": "0x...", "label": "known mixer"}`.

## Telegram integration (Tools Hub Bot)

`rugshield/integrations/telegram_bot.py` provides a ready
`/rugcheck <address> [chain]` handler and a synchronous
`rugcheck_text(address, chain)` helper. The host bot owns its token
(environment variable only); this module handles no secrets.

## REST API extra (optional)

```bash
pip install -r requirements-extra.txt
uvicorn rugshield.integrations.api:app --host 127.0.0.1 --port 8000
# GET /health   GET /scan/{chain}/{address}   POST /scan
```

Bind to localhost unless you add your own auth and rate limiting.

## Screenshots

Sample console output (illustrative values):

```text
 ____  _   _  ____ ____  _   _ ___ _____ _     ____
|  _ \| | | |/ ___/ ___|| | | |_ _| ____| |   |  _ \
| |_) | | | | |  _\___ \| |_| || ||  _| | |   | | | |
|  _ <| |_| | |_| |___) |  _  || || |___| |___| |_| |
|_| \_\\___/ \____|____/|_| |_|___|_____|_____|____/

   Smart Contract Rug-Pull Detector | Pro v3.0.6
   [ Author: DARK IBRAHIM ]  [ GitHub: darkibrahim193-tech ]
   [ Telegram: @Hunter_1B4H14 ]  [ License: MIT ]

RISK SCORE: 68/100  (HIGH)
Coverage: 92%   Confidence: high

Score breakdown:
  Contract Basics        available    +0 points
  Source Code            available   +27 points
  Bytecode               available   +10 points
  Ownership              available    +8 points
  Deployer Intelligence  partial      +4 points
  Liquidity              available   +10 points
  Holders                partial      +5 points
  Honeypot Simulation    available    +4 points

Findings (highest risk first):
  [+14] (HIGH, confidence: medium) Owner can change tax, no visible cap
  [+13] (HIGH, confidence: medium) Blacklist function present
  [+10] (MEDIUM, confidence: medium) Liquidity not locked or burned
  ...
```

## Known limitations

- Pattern and bytecode analysis are heuristic. A flagged function is
  a risk signal, not proof of a scam; a clean scan is not proof of
  safety. Obfuscated or novel scam logic can evade detection.
- Without a free Etherscan API key, verified-source analysis, exact
  holder quantities and deployer history are limited; the report
  says so instead of guessing.
- Honeypot simulation is unavailable on Polygon, Arbitrum, Optimism
  and Avalanche (the free simulator does not cover them);
  sellability there is reported as unproven, never faked.
- Liquidity lock/burn status and lock duration depend on GoPlus
  LP-holder data; when missing, status is "unknown". Verify the
  lock contract and duration yourself.
- Owner being a contract does not prove it is a multisig/timelock.
- Deployer serial-launch and funding signals are heuristics.
- Scores are a triage aid, not financial advice and not a guarantee.
  Taxes, ownership and liquidity can change after the scan.

## Development / tests

```bash
pip install -r requirements.txt pytest ruff
ruff check rugshield tests
python3 -m pytest tests/ -v
```

The suite covers scoring and weights config, EIP-55 address
validation and Keccak-256, source pattern detection, bytecode
selector/opcode matching, deployer logic, cache, report generation
(console/JSON/HTML/Markdown/SARIF), Telegram formatting, watch-mode
change detection and the CLI, using mock/sample data. CI runs lint
and tests on Linux, macOS and Windows (Python 3.9 and 3.12).

## Disclaimer

RUGSHIELD Pro is a defensive, educational tool. It reduces risk but
cannot guarantee that any token is safe. Cryptocurrency is high
risk; you can lose everything. This is not financial advice.
Always do your own research (DYOR), verify contract addresses from
official sources, and never share your private key or seed phrase.

## License

MIT - see [LICENSE](LICENSE). Copyright (c) 2026 DARK IBRAHIM.
