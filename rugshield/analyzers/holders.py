"""Module D: holder distribution and whale concentration."""

from __future__ import annotations

from typing import Dict, List, Optional, Set

from ..clients import ApiError
from ..context import ScanContext
from ..models import ModuleResult
from ..scoring import make_finding
from ..utils import BURN_ADDRESSES, format_percent, normalize, short_address
from .liquidity import normalize_percent_value

MODULE = "Holders"


def holder_stats(holders: List[Dict], exclude: Set[str]) -> Dict:
    """Top-holder concentration, excluding burn and LP addresses.

    ``holders`` entries are {"address": ..., "percent": float}.
    """
    considered = [
        h for h in holders
        if normalize(h.get("address")) not in exclude
        and normalize(h.get("address")) not in BURN_ADDRESSES
        and isinstance(h.get("percent"), (int, float))
    ]
    considered.sort(key=lambda h: h["percent"], reverse=True)
    top10 = considered[:10]
    return {
        "considered": len(considered),
        "top1_percent": round(top10[0]["percent"], 2) if top10 else 0.0,
        "top1_address": top10[0]["address"] if top10 else "",
        "top10_percent": round(sum(h["percent"] for h in top10), 2),
        "top_holders": [
            {"address": h["address"], "percent": round(h["percent"], 2)}
            for h in top10
        ],
    }


def _explorer_holders(ctx: ScanContext) -> Optional[List[Dict]]:
    if not ctx.explorer.configured:
        return None
    supply = ctx.total_supply or ctx.explorer.get_token_supply(ctx.address)
    if not supply:
        return None
    rows = ctx.explorer.get_token_holders(ctx.address, page=1, offset=100)
    if not rows:
        return None
    holders = []
    for row in rows:
        try:
            quantity = int(row.get("TokenHolderQuantity") or 0)
        except (TypeError, ValueError):
            continue
        holders.append({
            "address": normalize(row.get("TokenHolderAddress")),
            "percent": quantity / supply * 100.0,
        })
    return holders or None


def _goplus_holders(ctx: ScanContext) -> Optional[List[Dict]]:
    if not ctx.goplus:
        return None
    rows = ctx.goplus.get("holders")
    if not isinstance(rows, list) or not rows:
        return None
    holders = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        percent = normalize_percent_value(row.get("percent"))
        if percent is None:
            continue
        holders.append({
            "address": normalize(row.get("address")),
            "percent": percent,
        })
    return holders or None


def _balance_percent(ctx: ScanContext, holder: Optional[str]) -> Optional[float]:
    if not holder or not ctx.total_supply:
        return None
    try:
        balance = ctx.rpc.balance_of(ctx.address, holder)
    except ApiError:
        return None
    if balance is None:
        return None
    return balance / ctx.total_supply * 100.0


def analyze(ctx: ScanContext) -> ModuleResult:
    result = ModuleResult(name=MODULE)
    holders = None
    source = ""
    try:
        holders = _explorer_holders(ctx)
        if holders:
            source = "block explorer (exact quantities)"
    except ApiError:
        holders = None
    if not holders:
        holders = _goplus_holders(ctx)
        if holders:
            source = "GoPlus (reported percentages)"

    if holders:
        stats = holder_stats(holders, ctx.pair_addresses)
        result.data.update(stats)
        result.data["data_source"] = source
        result.status = "available" if "explorer" in source else "partial"
        result.summary = "Top 10 holders control %s (excluding burn/LP)." \
            % format_percent(stats["top10_percent"])

        top10 = stats["top10_percent"]
        if top10 > 50:
            points = 15
        elif top10 > 35:
            points = 10
        elif top10 > 25:
            points = 5
        else:
            points = 0
        result.findings.append(make_finding(
            MODULE, "Top 10 holders control %s" % format_percent(top10),
            points,
            "When a few wallets hold most of the supply, they can "
            "crash the price by dumping - coordinated or not."
            if points else
            "Supply is reasonably spread across holders.",
            "Check whether top wallets are lockers, exchanges or "
            "insiders." if points else
            "Distribution can change quickly; re-check before buying.",
            evidence="Top 10 share: %s (source: %s)"
                     % (format_percent(top10), source),
            confidence="high" if "explorer" in source else "medium",
            weight_key={15: "top10_gt50", 10: "top10_gt35",
                        5: "top10_gt25", 0: "top10_ok"}[points],
            severity="good" if points == 0 else None))

        top1 = stats["top1_percent"]
        if top1 > 20:
            result.findings.append(make_finding(
                MODULE, "Largest holder controls %s" % format_percent(top1),
                8,
                "One wallet holds a dominant share of the supply "
                "(%s). Its exit alone can wipe out the pool."
                % short_address(stats["top1_address"]),
                "Identify this wallet before trusting the token.",
                evidence="Top holder: %s" % stats["top1_address"],
                weight_key="largest_holder_gt20"))
    else:
        result.status = "unavailable"
        result.summary = "Holder distribution unavailable."
        result.findings.append(make_finding(
            MODULE, "Holder distribution unavailable", 6,
            "RUGSHIELD could not load the holder list, so whale "
            "concentration is unknown.",
            "Set a free ETHERSCAN_API_KEY, or check the holders tab "
            "on the explorer manually."))

    # Owner / creator balances measured directly on-chain (one batch).
    balance_percents = {}
    wanted = [h for h in (ctx.owner, ctx.creator) if h]
    if wanted and ctx.total_supply and not ctx.rpc_unavailable:
        try:
            balances = ctx.rpc.balances_of(ctx.address, wanted)
            for holder, balance in zip(wanted, balances):
                if balance is not None:
                    balance_percents[normalize(holder)] = \
                        balance / ctx.total_supply * 100.0
        except ApiError:
            balance_percents = {}
    owner_percent = balance_percents.get(normalize(ctx.owner or ""))
    if owner_percent is not None:
        result.data["owner_balance_percent"] = round(owner_percent, 2)
        if owner_percent > 20:
            points = 12
        elif owner_percent > 10:
            points = 8
        elif owner_percent > 5:
            points = 4
        else:
            points = 0
        if points:
            result.findings.append(make_finding(
                MODULE,
                "Owner wallet holds %s of supply"
                % format_percent(owner_percent),
                points,
                "The owner personally holds a large share that can "
                "be dumped on the market at any time.",
                "Large insider holdings plus owner powers is a "
                "dangerous combination.",
                evidence="Owner balance share measured on-chain: %s"
                         % format_percent(owner_percent),
                confidence="high",
                weight_key={12: "owner_balance_gt20",
                            8: "owner_balance_gt10",
                            4: "owner_balance_gt5"}[points]))
    if ctx.creator and normalize(ctx.creator) != normalize(ctx.owner or ""):
        creator_percent = balance_percents.get(
            normalize(ctx.creator or ""))
        if creator_percent is not None:
            result.data["creator_balance_percent"] = round(creator_percent, 2)
            if creator_percent > 20:
                points = 10
            elif creator_percent > 10:
                points = 6
            elif creator_percent > 5:
                points = 3
            else:
                points = 0
            if points:
                result.findings.append(make_finding(
                    MODULE,
                    "Deployer wallet holds %s of supply"
                    % format_percent(creator_percent),
                    points,
                    "The deployer still holds a large share of the "
                    "supply and can dump it at any time.",
                    "Check whether deployer tokens are locked/vested.",
                    evidence="Deployer balance share measured on-chain: %s"
                             % format_percent(creator_percent),
                    confidence="high",
                    weight_key={10: "creator_balance_gt20",
                                6: "creator_balance_gt10",
                                3: "creator_balance_gt5"}[points]))

    if ctx.goplus:
        try:
            holder_count = int(ctx.goplus.get("holder_count"))
        except (TypeError, ValueError):
            holder_count = None
        if holder_count is not None:
            result.data["holder_count"] = holder_count
            if holder_count < 50:
                result.findings.append(make_finding(
                    MODULE, "Very few holders (%d)" % holder_count, 6,
                    "Almost nobody holds this token yet, so the "
                    "market is easy to manipulate.",
                    "Wait for a real holder base before trusting it.",
                    evidence="Holder count reported by GoPlus: %d"
                             % holder_count,
                    weight_key="very_few_holders"))
            elif holder_count < 200:
                result.findings.append(make_finding(
                    MODULE, "Small holder base (%d)" % holder_count, 3,
                    "The holder base is still small and fragile.",
                    "Extra caution with small, new communities.",
                    evidence="Holder count reported by GoPlus: %d"
                             % holder_count,
                    weight_key="small_holder_base"))
    return result
