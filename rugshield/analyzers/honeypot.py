"""Module E: honeypot / sellability simulation.

Uses the free honeypot.is simulation API where it is supported
(Ethereum, BSC, Base) and cross-checks GoPlus flags.  Where no
reliable simulation exists, the module says so honestly instead of
faking a result.  All checks are read-only simulations - no real
transaction is ever sent.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from ..clients import ApiError
from ..context import ScanContext
from ..models import ModuleResult
from ..scoring import make_finding
from ..utils import format_percent
from .liquidity import normalize_percent_value

MODULE = "Honeypot Simulation"
HONEYPOT_URL = "https://api.honeypot.is/v2/IsHoneypot"


def parse_honeypot_response(data: Any) -> Dict[str, Any]:
    """Defensively parse a honeypot.is v2 response."""
    parsed: Dict[str, Any] = {
        "is_honeypot": None,
        "reason": "",
        "simulation_success": None,
        "buy_tax_percent": None,
        "sell_tax_percent": None,
        "transfer_tax_percent": None,
    }
    if not isinstance(data, dict):
        return parsed
    result = data.get("honeypotResult") or {}
    if isinstance(result, dict):
        if isinstance(result.get("isHoneypot"), bool):
            parsed["is_honeypot"] = result["isHoneypot"]
        parsed["reason"] = str(result.get("honeypotReason") or "")
    simulation = data.get("simulationResult") or {}
    if isinstance(simulation, dict):
        # honeypot.is reports taxes already in percent units.
        for key, field in (("buyTax", "buy_tax_percent"),
                           ("sellTax", "sell_tax_percent"),
                           ("transferTax", "transfer_tax_percent")):
            value = simulation.get(key)
            if isinstance(value, (int, float)):
                parsed[field] = float(value)
    if isinstance(data.get("simulationSuccess"), bool):
        parsed["simulation_success"] = data["simulationSuccess"]
    elif simulation:
        parsed["simulation_success"] = True
    return parsed


def honeypot_verdict(parsed) -> str:
    """'honeypot' | 'passed' | 'unknown' from a parsed response.

    A failed simulation (simulationSuccess=false) is NOT a pass,
    even when isHoneypot happens to be false.
    """
    if parsed.get("is_honeypot"):
        return "honeypot"
    if parsed.get("simulation_success"):
        return "passed"
    return "unknown"


def _tax_finding(result: ModuleResult, label: str,
                 tax_percent: Optional[float]) -> None:
    if tax_percent is None:
        return
    if tax_percent > 25:
        points = 20
    elif tax_percent > 10:
        points = 12
    elif tax_percent > 5:
        points = 6
    elif tax_percent > 0:
        points = 2
    else:
        points = 0
    result.findings.append(make_finding(
        MODULE, "%s tax is %s" % (label, format_percent(tax_percent)),
        points,
        "A tax this high takes a large cut of every trade and can "
        "trap holders who cannot afford to exit." if points >= 12 else
        "Measured %s tax from the simulation." % label.lower(),
        "Remember the owner may be able to raise this tax later."
        if points else "Zero tax now does not stop a future tax change.",
        evidence="Measured %s tax: %s"
                 % (label.lower(), format_percent(tax_percent)),
        confidence="high",
        weight_key={20: "tax_gt25", 12: "tax_gt10", 6: "tax_gt5",
                    2: "tax_small", 0: "tax_zero"}[points],
        severity="good" if points == 0 else None))


def analyze(ctx: ScanContext) -> ModuleResult:
    result = ModuleResult(name=MODULE)
    result.data.update({
        "token_name": ctx.token_name,
        "token_symbol": ctx.token_symbol,
        "token_decimals": ctx.token_decimals,
    })

    simulated = False
    honeypot_confirmed = False
    tax_measured = False

    if ctx.chain.honeypot_supported:
        try:
            data = ctx.http.get_json(HONEYPOT_URL, params={
                "address": ctx.address,
                "chainID": ctx.chain.chain_id,
            })
            parsed = parse_honeypot_response(data)
            result.data.update(parsed)
            if honeypot_verdict(parsed) != "unknown":
                simulated = True
                result.status = "available"
                if parsed["is_honeypot"]:
                    honeypot_confirmed = True
                    result.summary = "Simulation says: HONEYPOT."
                    result.findings.append(make_finding(
                        MODULE, "HONEYPOT detected by simulation", 40,
                        "A simulated buy could not be sold again"
                        + (" (%s)" % parsed["reason"]
                           if parsed["reason"] else "")
                        + ". This is the clearest scam signal there is.",
                        "Do not buy this token."))
                else:
                    result.summary = "Buy/sell simulation passed."
                    result.findings.append(make_finding(
                        MODULE, "Buy/sell simulation passed", 0,
                        "The simulator could buy and sell this token. "
                        "That rules out a simple honeypot right now, "
                        "but taxes and owner powers can still change.",
                        "Re-run the check right before any purchase.",
                        severity="good"))
                _tax_finding(result, "Buy", parsed["buy_tax_percent"])
                _tax_finding(result, "Sell", parsed["sell_tax_percent"])
                _tax_finding(result, "Transfer",
                             parsed["transfer_tax_percent"])
                tax_measured = parsed["sell_tax_percent"] is not None
            else:
                result.data["simulation_note"] = (
                    "Simulator returned no usable verdict (often: no "
                    "liquidity pool yet).")
        except ApiError as exc:
            result.data["simulation_error"] = str(exc)

    # GoPlus cross-checks (flags + taxes) when simulation is missing.
    goplus = ctx.goplus or {}
    if not honeypot_confirmed and goplus.get("is_honeypot") in ("1", 1, True):
        honeypot_confirmed = True
        result.findings.append(make_finding(
            MODULE, "Honeypot flagged by GoPlus", 35,
            "GoPlus token-security data flags this contract as a "
            "honeypot (buying works, selling is blocked or crippled).",
            "Do not buy this token."))
        if result.status == "unavailable":
            result.status = "partial"
            result.summary = "Honeypot flagged by GoPlus."
    if goplus.get("cannot_sell_all") in ("1", 1, True):
        result.findings.append(make_finding(
            MODULE, "Cannot sell full balance (GoPlus)", 15,
            "Holders reportedly cannot sell their entire balance, "
            "a common partial-honeypot trick.",
            "Test selling with a tiny amount before trusting it."))
    if not tax_measured and goplus:
        buy_tax = normalize_percent_value(goplus.get("buy_tax"))
        sell_tax = normalize_percent_value(goplus.get("sell_tax"))
        if buy_tax is not None or sell_tax is not None:
            result.data["goplus_buy_tax_percent"] = buy_tax
            result.data["goplus_sell_tax_percent"] = sell_tax
            _tax_finding(result, "Buy (GoPlus)", buy_tax)
            _tax_finding(result, "Sell (GoPlus)", sell_tax)
            tax_measured = True
            if result.status == "unavailable":
                result.status = "partial"

    if not simulated and not honeypot_confirmed:
        if ctx.chain.honeypot_supported:
            reason = ("The free simulation service returned no verdict "
                      "for this token (for example, no pool exists yet).")
        else:
            reason = ("The free honeypot.is simulator does not cover "
                      "%s, and a trustworthy local buy/sell simulation "
                      "needs pool-specific state overrides that public "
                      "RPC endpoints do not reliably provide."
                      % ctx.chain.name)
        result.findings.append(make_finding(
            MODULE, "Sell simulation unavailable", 5,
            reason + " RUGSHIELD will not fake a result: sellability "
            "is unproven, so treat it as unknown risk.",
            "Test with a tiny buy and immediate sell, or use a "
            "chain-specific honeypot checker, before buying."))
        if result.status == "unavailable":
            result.status = "partial" if tax_measured else "unavailable"
            result.summary = "Sell simulation unavailable on this chain." \
                if not ctx.chain.honeypot_supported else \
                "Sell simulation returned no verdict."
    return result
