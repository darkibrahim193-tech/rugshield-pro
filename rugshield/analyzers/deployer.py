"""Module D: deployer intelligence.

Looks at the deployer wallet's other contract creations (serial
rug-pullers launch token after token) and checks the deployer's
funding source against the local, user-editable risky-address list
in data/risky_addresses.json.  Both signals are heuristics and are
labelled as such.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from ..clients import ApiError
from ..context import ScanContext
from ..data_loader import load_json_data
from ..models import ModuleResult
from ..scoring import make_finding
from ..utils import normalize, short_address

MODULE = "Deployer Intelligence"


def load_risky_addresses() -> Dict[str, str]:
    """Return {address: label} from data/risky_addresses.json."""
    database = load_json_data("risky_addresses.json", {"addresses": []})
    entries = database.get("addresses", []) if isinstance(database, dict) \
        else []
    risky: Dict[str, str] = {}
    for entry in entries:
        if isinstance(entry, str):
            risky[normalize(entry)] = "listed in risky_addresses.json"
        elif isinstance(entry, dict) and entry.get("address"):
            risky[normalize(entry["address"])] = str(
                entry.get("label") or "listed in risky_addresses.json")
    return risky


def count_contract_creations(transactions: List[Dict],
                             deployer: str) -> List[Dict]:
    """Contract-creation transactions sent by the deployer."""
    creations = []
    for tx in transactions or []:
        if not isinstance(tx, dict):
            continue
        if normalize(tx.get("from")) != normalize(deployer):
            continue
        if not tx.get("to") and tx.get("contractAddress"):
            creations.append(tx)
    return creations


def find_funding_source(transactions: List[Dict],
                        deployer: str) -> Optional[str]:
    """Earliest incoming value transfer sender (txs sorted ascending)."""
    for tx in transactions or []:
        if not isinstance(tx, dict):
            continue
        if normalize(tx.get("to")) != normalize(deployer):
            continue
        try:
            value = int(tx.get("value") or 0)
        except (TypeError, ValueError):
            value = 0
        if value > 0 and tx.get("from"):
            return normalize(tx["from"])
    return None


def analyze(ctx: ScanContext) -> ModuleResult:
    result = ModuleResult(name=MODULE)
    deployer = ctx.creator
    risky = load_risky_addresses()
    result.data["risky_list_size"] = len(risky)

    if not deployer:
        result.status = "unavailable"
        result.summary = "Deployer address unknown."
        result.findings.append(make_finding(
            MODULE, "Deployer check unavailable", 4,
            "The deployer address could not be determined, so "
            "serial-rug-puller and funding checks could not run.",
            "Set a free ETHERSCAN_API_KEY, or find the creator on "
            "the explorer manually.",
            evidence="No creator from explorer or GoPlus.",
            confidence="low",
            weight_key="deployer_check_unavailable"))
        return result

    result.data["deployer"] = deployer
    flagged = False

    for role, address in (("Deployer", deployer), ("Owner", ctx.owner)):
        if address and normalize(address) in risky:
            flagged = True
            result.findings.append(make_finding(
                MODULE, "%s is on the risky-address list" % role, 15,
                "The %s address appears in your local "
                "risky_addresses.json (%s). Heuristic signal only - "
                "verify the listing yourself."
                % (role.lower(), risky[normalize(address)]),
                "Treat tokens from listed addresses as high risk.",
                evidence="%s: %s" % (role, address),
                confidence="medium",
                weight_key="deployer_or_owner_on_risky_list"))

    creations = None
    funding_source = None
    if ctx.explorer.configured:
        try:
            recent = ctx.explorer.get_transactions(
                deployer, page=1, offset=100, sort="desc")
            if recent is not None:
                creations = count_contract_creations(recent, deployer)
            earliest = ctx.explorer.get_transactions(
                deployer, page=1, offset=100, sort="asc")
            if earliest is not None:
                funding_source = find_funding_source(earliest, deployer)
        except ApiError:
            creations = None

    if creations is not None:
        count = len(creations)
        result.data["deployer_contract_creations_seen"] = count
        result.data["created_contracts"] = [
            tx.get("contractAddress") for tx in creations[:10]]
        if count >= 10:
            points, key = 10, "serial_deployer_many_contracts"
        elif count >= 5:
            points, key = 6, "serial_deployer_several_contracts"
        elif count >= 3:
            points, key = 3, "serial_deployer_some_contracts"
        else:
            points, key = 0, ""
        if points:
            flagged = True
            result.findings.append(make_finding(
                MODULE,
                "Deployer created at least %d contracts recently" % count,
                points,
                "Serial token launches are a classic rug-puller "
                "pattern: launch, drain, abandon, repeat. Legit "
                "developers also deploy many contracts, so this is "
                "a heuristic warning, not proof.",
                "Check what happened to the deployer's earlier tokens.",
                evidence="Contract creations in deployer's latest 100 "
                         "transactions: %d (deployer %s)"
                         % (count, short_address(deployer)),
                confidence="medium", weight_key=key))
    if funding_source:
        result.data["funding_source"] = funding_source
        if funding_source in risky:
            flagged = True
            result.findings.append(make_finding(
                MODULE, "Deployer funded by a risky address", 12,
                "The deployer's earliest incoming transfer came "
                "from an address in your risky_addresses.json (%s). "
                "Mixer/high-risk funding is a heuristic warning."
                % risky[funding_source],
                "Anonymous funding plus owner powers deserves "
                "extra caution.",
                evidence="Funding source: %s" % funding_source,
                confidence="medium",
                weight_key="deployer_funded_by_risky_address"))

    if creations is not None:
        result.status = "available"
        result.summary = "Deployer %s, %d recent contract creation(s)." \
            % (short_address(deployer), len(creations))
    elif risky:
        result.status = "partial"
        result.summary = "Risky-list check done; deployer history needs " \
                         "an explorer API key."
    else:
        result.status = "partial"
        result.summary = "Deployer known; history check needs an " \
                         "explorer API key."
        result.findings.append(make_finding(
            MODULE, "Deployer history check limited", 4,
            "Without a free Etherscan API key, RUGSHIELD cannot "
            "list the deployer's other contracts or funding source.",
            "Set ETHERSCAN_API_KEY for full deployer intelligence.",
            evidence="Deployer: %s" % deployer,
            confidence="low",
            weight_key="deployer_check_unavailable"))

    if not flagged and result.status == "available":
        result.findings.append(make_finding(
            MODULE, "No deployer red flags", 0,
            "No serial-launch pattern or risky funding source was "
            "detected for this deployer.",
            "A clean deployer history lowers risk but never "
            "guarantees safety.",
            evidence="Deployer: %s" % deployer,
            confidence="medium", severity="good",
            weight_key="deployer_no_red_flags"))
    return result
