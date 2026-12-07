"""Module C: DEX liquidity analysis via the DexScreener public API."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from ..clients import ApiError
from ..context import ScanContext
from ..models import ModuleResult
from ..scoring import make_finding
from ..utils import BURN_ADDRESSES, format_percent, format_usd, normalize

MODULE = "Liquidity"
DEXSCREENER_URL = "https://api.dexscreener.com/latest/dex/tokens/"
# Chain-specific endpoint: the cross-chain endpoint only returns the
# first ~30 pairs across all chains, which can miss the real pool
# when the same address exists on many chains.
DEXSCREENER_CHAIN_URL = "https://api.dexscreener.com/token-pairs/v1/"


def _as_float(value) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def normalize_percent_value(value) -> Optional[float]:
    """GoPlus percent fields are fractions (0.25 = 25%) when <= 1."""
    number = _as_float(value)
    if number is None:
        return None
    return number * 100.0 if number <= 1 else number


def filter_pairs(data: Any, dex_chain_id: str, address: str) -> List[Dict]:
    """Keep only pairs on the requested chain involving this token."""
    if isinstance(data, list):
        pairs = data
    elif isinstance(data, dict):
        pairs = data.get("pairs") or []
    else:
        return []
    wanted = normalize(address)
    kept = []
    for pair in pairs:
        if not isinstance(pair, dict):
            continue
        if pair.get("chainId") != dex_chain_id:
            continue
        base = normalize((pair.get("baseToken") or {}).get("address"))
        quote = normalize((pair.get("quoteToken") or {}).get("address"))
        if wanted in (base, quote):
            kept.append(pair)
    return kept


def pair_liquidity_usd(pair: Dict) -> float:
    return _as_float((pair.get("liquidity") or {}).get("usd")) or 0.0


def locked_lp_percent(goplus: Optional[Dict]) -> Optional[float]:
    """Percent of LP tokens locked or burned, from GoPlus lp_holders."""
    if not goplus:
        return None
    lp_holders = goplus.get("lp_holders")
    if not isinstance(lp_holders, list) or not lp_holders:
        return None
    total = 0.0
    seen = False
    for entry in lp_holders:
        if not isinstance(entry, dict):
            continue
        percent = normalize_percent_value(entry.get("percent"))
        if percent is None:
            continue
        seen = True
        address = normalize(entry.get("address"))
        is_locked = entry.get("is_locked") in ("1", 1, True)
        if is_locked or address in BURN_ADDRESSES:
            total += percent
    return min(total, 100.0) if seen else None


def analyze(ctx: ScanContext) -> ModuleResult:
    result = ModuleResult(name=MODULE)
    pairs = []
    try:
        data = ctx.http.get_json(
            DEXSCREENER_CHAIN_URL + ctx.chain.dex_chain_id + "/"
            + ctx.address)
        pairs = filter_pairs(data, ctx.chain.dex_chain_id, ctx.address)
        if not pairs:
            data = ctx.http.get_json(DEXSCREENER_URL + ctx.address)
            pairs = filter_pairs(data, ctx.chain.dex_chain_id,
                                 ctx.address)
    except ApiError as exc:
        if "HTTP 404" in str(exc):
            pairs = []  # DexScreener has never seen this token
        else:
            result.status = "unavailable"
            result.summary = "DexScreener API error: %s" % exc
            result.findings.append(make_finding(
                MODULE, "Liquidity check unavailable", 8,
                "DexScreener could not be reached, so liquidity size "
                "and pool existence are unknown.",
                "Retry later, or search the address on "
                "dexscreener.com manually."))
            return result

    result.status = "available"
    result.data["pair_count"] = len(pairs)

    if not pairs:
        result.summary = "No DEX liquidity pool found on %s." % ctx.chain.name
        result.findings.append(make_finding(
            MODULE, "No DEX liquidity pool found", 20,
            "DexScreener shows no trading pool for this token on "
            "%s. Without a pool you may be unable to sell at all, "
            "or the token trades somewhere unverifiable."
            % ctx.chain.name,
            "Do not buy a token with no visible, verifiable liquidity."))
        return result

    pairs.sort(key=pair_liquidity_usd, reverse=True)
    best = pairs[0]
    total_liquidity = sum(pair_liquidity_usd(p) for p in pairs)
    # DexScreener marketCap/fdv describe the BASE token.  Only use a
    # pair where our token is the base, otherwise the ratio compares
    # our liquidity with another token's market cap.
    base_pairs = [p for p in pairs
                  if normalize((p.get("baseToken") or {}).get("address"))
                  == ctx.address_lower]
    ratio_pair = base_pairs[0] if base_pairs else None
    market_cap = None
    if ratio_pair is not None:
        market_cap = _as_float(ratio_pair.get("marketCap")) \
            or _as_float(ratio_pair.get("fdv"))
    for pair in pairs:
        if pair.get("pairAddress"):
            ctx.pair_addresses.add(normalize(pair["pairAddress"]))

    result.data.update({
        "total_liquidity_usd": round(total_liquidity, 2),
        "best_dex": best.get("dexId", ""),
        "best_pair": best.get("pairAddress", ""),
        "price_usd": best.get("priceUsd"),
        "market_cap_usd": market_cap,
        "pair_created_at_ms": best.get("pairCreatedAt"),
    })
    result.summary = "%d pool(s), total liquidity %s." % (
        len(pairs), format_usd(total_liquidity))

    if total_liquidity < 1_000:
        points = 15
    elif total_liquidity < 10_000:
        points = 10
    elif total_liquidity < 50_000:
        points = 5
    else:
        points = 0
    result.findings.append(make_finding(
        MODULE, "Liquidity size: %s" % format_usd(total_liquidity), points,
        "Thin liquidity means a small sell crashes the price, and "
        "the owner can drain the pool cheaply." if points else
        "Liquidity is reasonably deep for a token of this kind.",
        "Compare liquidity with the amount you plan to trade."
        if points else "Deep liquidity can still be removed if it "
                       "is not locked or burned.",
        evidence="Total liquidity across %d pool(s): %s"
                 % (len(pairs), format_usd(total_liquidity)),
        confidence="high",
        weight_key={15: "liquidity_tiny", 10: "liquidity_small",
                    5: "liquidity_medium", 0: "liquidity_deep"}[points],
        severity="good" if points == 0 else None))

    if market_cap and market_cap > 0:
        ratio = total_liquidity / market_cap * 100.0
        result.data["liquidity_to_market_cap_percent"] = round(ratio, 2)
        if ratio < 5:
            points = 12
        elif ratio < 10:
            points = 8
        elif ratio < 20:
            points = 4
        else:
            points = 0
        result.findings.append(make_finding(
            MODULE,
            "Liquidity is %s of market cap" % format_percent(ratio),
            points,
            "When liquidity is a tiny fraction of market cap, the "
            "quoted value is mostly imaginary and exits are fragile."
            if points else
            "Liquidity covers a healthy share of the market cap.",
            "Be wary of huge market caps backed by tiny pools."
            if points else "Keep watching the ratio over time.",
            evidence="Liquidity %s vs market cap %s"
                     % (format_usd(total_liquidity),
                        format_usd(market_cap)),
            confidence="high",
            weight_key={12: "liquidity_ratio_very_low",
                        8: "liquidity_ratio_low",
                        4: "liquidity_ratio_medium",
                        0: "liquidity_ratio_healthy"}[points],
            severity="good" if points == 0 else None))

    created_ms = best.get("pairCreatedAt")
    if isinstance(created_ms, (int, float)) and created_ms > 0:
        age_days = max(0.0, (time.time() - created_ms / 1000.0) / 86400.0)
        result.data["best_pair_age_days"] = round(age_days, 2)
        if age_days < 1:
            result.findings.append(make_finding(
                MODULE, "Liquidity pool is less than a day old", 8,
                "Brand-new pools are where most rug-pulls happen.",
                "Wait and watch before trusting a new pool."))
        elif age_days < 7:
            result.findings.append(make_finding(
                MODULE, "Liquidity pool is less than a week old", 4,
                "The pool is still very new and unproven.",
                "Extra caution until the pool survives some weeks."))

    locked = locked_lp_percent(ctx.goplus)
    result.data["lp_locked_or_burned_percent"] = (
        round(locked, 2) if locked is not None else None)
    if locked is None:
        result.findings.append(make_finding(
            MODULE, "Liquidity lock/burn status unknown", 5,
            "RUGSHIELD could not verify whether the LP tokens are "
            "locked or burned. Unlocked liquidity can be removed "
            "by the owner at any moment - the classic rug-pull.",
            "Verify the LP lock yourself (locker contract / burn "
            "address) before buying."))
    elif locked >= 80:
        result.findings.append(make_finding(
            MODULE, "Liquidity mostly locked/burned (%s)"
            % format_percent(locked), 0,
            "Most LP tokens are locked or burned, so the owner "
            "cannot simply pull the pool.",
            "Check the lock duration - a lock expiring tomorrow "
            "protects nobody.", severity="good",
            evidence="Locked/burned LP share: %s" % format_percent(locked),
            weight_key="lp_locked_high"))
    elif locked >= 50:
        result.findings.append(make_finding(
            MODULE, "Only part of liquidity locked/burned (%s)"
            % format_percent(locked), 3,
            "A large share of LP tokens is still free to be removed.",
            "Check who holds the unlocked LP tokens.",
            evidence="Locked/burned LP share: %s" % format_percent(locked),
            weight_key="lp_locked_partial"))
    elif locked > 0:
        result.findings.append(make_finding(
            MODULE, "Little liquidity locked/burned (%s)"
            % format_percent(locked), 6,
            "Most LP tokens can be withdrawn by their holder at "
            "any time.",
            "Treat unlocked liquidity as removable liquidity.",
            evidence="Locked/burned LP share: %s" % format_percent(locked),
            weight_key="lp_locked_low"))
    else:
        result.findings.append(make_finding(
            MODULE, "Liquidity not locked or burned", 10,
            "No LP tokens were found locked or burned. The pool "
            "can be drained in one transaction.",
            "Avoid tokens with fully unlocked liquidity."))
    return result
