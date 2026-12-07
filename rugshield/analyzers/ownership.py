"""Module B: ownership, renouncement, contract age, deployer."""

from __future__ import annotations

import time
from typing import Optional

from ..clients import ApiError
from ..context import ScanContext
from ..models import ModuleResult
from ..scoring import make_finding
from ..utils import ZERO_ADDRESS, normalize, short_address

MODULE = "Ownership"


def _goplus_address(ctx: ScanContext, key: str) -> Optional[str]:
    if ctx.goplus:
        value = ctx.goplus.get(key)
        if isinstance(value, str) and value.startswith("0x") and len(value) == 42:
            return value.lower()
    return None


def analyze(ctx: ScanContext) -> ModuleResult:
    result = ModuleResult(name=MODULE)
    owner: Optional[str] = None
    owner_source = ""

    if ctx.contract_code_present and not ctx.rpc_unavailable:
        try:
            raw = ctx.rpc.eth_call_many(ctx.address,
                                        ["owner()", "getOwner()"])
        except ApiError:
            raw = [None, None]
        for signature, value in zip(("owner()", "getOwner()"), raw):
            candidate = ctx.rpc.decode_address(value)
            if candidate:
                owner = candidate
                owner_source = signature + " via RPC"
                break
    if owner is None:
        owner = _goplus_address(ctx, "owner_address")
        if owner:
            owner_source = "GoPlus"
    ctx.owner = owner

    # Creator / contract age
    creator = None
    created_at = None
    if ctx.explorer.configured:
        try:
            creation = ctx.explorer.get_creation(ctx.address)
        except ApiError:
            creation = None
        if creation:
            creator = normalize(creation.get("contractCreator") or "") or None
            raw_ts = creation.get("timestamp")
            try:
                created_at = int(raw_ts) if raw_ts else None
            except (TypeError, ValueError):
                created_at = None
            result.data["creation_tx"] = creation.get("txHash", "")
    if not creator:
        creator = _goplus_address(ctx, "creator_address")
    ctx.creator = creator

    if owner is not None:
        result.data["owner"] = owner
        result.data["owner_source"] = owner_source
        if owner == ZERO_ADDRESS:
            result.findings.append(make_finding(
                MODULE, "Ownership renounced", 0,
                "The owner address is the zero address, so owner-only "
                "functions can no longer be called by anyone. This is "
                "a good sign - but proxy upgrades or other privileged "
                "roles can still exist.",
                "Still check proxy, mint and liquidity findings.",
                severity="good"))
        else:
            owner_is_contract = None
            try:
                owner_is_contract = ctx.rpc.has_code(owner)
            except ApiError:
                owner_is_contract = None
            result.data["owner_is_contract"] = owner_is_contract
            if owner_is_contract is True:
                result.findings.append(make_finding(
                    MODULE, "Owner is a contract", 2,
                    "Ownership sits in a contract, which may be a "
                    "multisig or timelock (safer) - or another "
                    "single-key control contract. RUGSHIELD cannot "
                    "prove which from here.",
                    "Open the owner contract on the explorer and "
                    "verify it really is a multisig/timelock.",
                    evidence="Owner: %s" % owner))
            elif owner_is_contract is False:
                result.findings.append(make_finding(
                    MODULE, "Single wallet owns the contract", 8,
                    "One ordinary wallet controls every owner-only "
                    "function. If that wallet is malicious or "
                    "compromised, holders have no protection.",
                    "Prefer renounced ownership, a multisig, or a "
                    "timelock.",
                    evidence="Owner: %s" % owner))
            else:
                result.findings.append(make_finding(
                    MODULE, "Owner type could not be verified", 4,
                    "An owner exists (%s) but RUGSHIELD could not "
                    "check whether it is a wallet, multisig or "
                    "timelock." % short_address(owner),
                    "Check the owner address on the explorer manually.",
                    evidence="Owner: %s" % owner))
    else:
        result.findings.append(make_finding(
            MODULE, "Owner could not be determined", 4,
            "No owner() function answered and no fallback data was "
            "available. Privileged roles may still exist under a "
            "different design.",
            "Inspect the contract's roles on the explorer manually."))

    if creator:
        result.data["creator"] = creator
        try:
            nonce = ctx.rpc.transaction_count(creator)
        except ApiError:
            nonce = None
        if nonce is not None:
            result.data["creator_transaction_count"] = nonce
    if created_at:
        age_days = max(0.0, (time.time() - created_at) / 86400.0)
        result.data["contract_age_days"] = round(age_days, 2)
        if age_days < 1:
            points, label = 10, "less than a day old"
        elif age_days < 7:
            points, label = 8, "less than a week old"
        elif age_days < 30:
            points, label = 4, "less than a month old"
        else:
            points, label = 0, "%.0f days old" % age_days
        result.findings.append(make_finding(
            MODULE,
            "Contract age: %s" % label,
            points,
            "Very new contracts have no track record and are the "
            "usual vehicle for rug-pulls." if points else
            "The contract has existed for a while, which lowers - "
            "but does not remove - rug-pull risk.",
            "Be extra careful with brand-new tokens." if points else
            "Age alone never proves safety.",
            evidence="Creation timestamp (unix): %d" % created_at,
            confidence="high",
            weight_key={10: "contract_age_lt_1d", 8: "contract_age_lt_7d",
                        4: "contract_age_lt_30d",
                        0: "contract_age_old"}[points],
            severity="good" if points == 0 else None))
    else:
        result.data["contract_age_days"] = None

    if owner is not None:
        result.status = "available"
        result.summary = ("Ownership renounced." if owner == ZERO_ADDRESS
                          else "Owner: %s" % short_address(owner))
    elif creator or created_at:
        result.status = "partial"
        result.summary = "Owner unknown; deployer/age data available."
    else:
        result.status = "unavailable"
        result.summary = "Ownership data unavailable."
        result.findings.append(make_finding(
            MODULE, "Ownership check unavailable", 5,
            "Neither the RPC nor fallback sources could provide "
            "ownership data, so this risk area is unknown.",
            "Retry, or check the contract on the explorer manually."))
    return result
