"""Scan orchestration: run every module, never let one failure kill
the whole scan (offline-safe by design)."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from .analyzers import (bytecode, deployer, honeypot, holders, liquidity,
                        ownership, source)
from .analyzers.base import FunctionAnalyzer, discover_plugins
from .cache import ScanCache
from .weights import current_weights, load_weights
from .clients import ApiError, ExplorerClient, HttpClient, RpcClient, \
    fetch_goplus
from .config import get_chain, load_env
from .context import ScanContext
from .models import ModuleResult, ScanResult
from .scoring import (confidence_for, coverage_percent, level_for_score,
                      make_finding, score_modules)
from .utils import validate_address

log = logging.getLogger("rugshield")

BASICS = "Contract Basics"


def _basics_module(ctx: ScanContext) -> ModuleResult:
    result = ModuleResult(name=BASICS)
    try:
        ctx.bytecode = ctx.rpc.get_code(ctx.address)
        ctx.contract_code_present = bool(ctx.bytecode) and \
            ctx.bytecode not in ("0x", "0x0")
    except ApiError as exc:
        ctx.rpc_unavailable = True
        result.status = "unavailable"
        result.summary = "RPC error: %s" % exc
        result.findings.append(make_finding(
            BASICS, "Could not reach the blockchain RPC", 10,
            "The public RPC endpoint did not answer, so even the "
            "existence of contract code could not be confirmed.",
            "Retry, or set a different RPC URL in .env "
            "(see .env.example)."))
        return result

    result.data["contract_code_present"] = ctx.contract_code_present
    if not ctx.contract_code_present:
        result.status = "available"
        result.summary = "No contract code at this address."
        result.findings.append(make_finding(
            BASICS, "No contract code at this address", 30,
            "This address holds no smart-contract code on %s. It is "
            "either a plain wallet, the wrong chain, or a fake/"
            "mistyped token address." % ctx.chain.name,
            "Double-check the address and chain from the project's "
            "official source before sending any money."))
        return result

    # ERC-20 metadata through read-only eth_call (one batch request).
    try:
        raw = ctx.rpc.eth_call_many(
            ctx.address,
            ["name()", "symbol()", "decimals()", "totalSupply()"])
        ctx.token_name = ctx.rpc.decode_string(raw[0])
        ctx.token_symbol = ctx.rpc.decode_string(raw[1])
        ctx.token_decimals = ctx.rpc.decode_uint(raw[2])
        ctx.total_supply = ctx.rpc.decode_uint(raw[3])
    except ApiError:
        ctx.token_name = ctx.token_symbol = None
        ctx.token_decimals = ctx.total_supply = None
        result.data["metadata_error"] = True
    result.data.update({
        "token_name": ctx.token_name,
        "token_symbol": ctx.token_symbol,
        "token_decimals": ctx.token_decimals,
        "total_supply": ctx.total_supply,
    })
    result.status = "available"
    label = ctx.token_symbol or ctx.token_name or "contract"
    result.summary = "Contract code present (%s)." % label
    result.findings.append(make_finding(
        BASICS, "Contract code present", 0,
        "Deployed bytecode exists at this address on %s."
        % ctx.chain.name,
        "Code existing says nothing about whether it is safe.",
        severity="good"))
    if result.data.get("metadata_error"):
        result.status = "partial"
        result.findings.append(make_finding(
            BASICS, "Token metadata check unavailable", 5,
            "The RPC did not answer the ERC-20 metadata calls, so "
            "name/symbol/decimals/supply are unknown. This is a "
            "network problem, not proof the token is fake.",
            "Retry the scan, or set a different RPC URL in .env.",
            evidence="eth_call batch for name/symbol/decimals/"
                     "totalSupply failed.",
            confidence="low"))
    elif ctx.total_supply is None and ctx.token_decimals is None:
        result.findings.append(make_finding(
            BASICS, "Does not answer like an ERC-20 token", 10,
            "totalSupply() and decimals() did not answer. This may "
            "not be a standard token contract at all.",
            "Verify this is really the token contract, not a pool, "
            "router or wallet address."))
    return result


def scan(address: str, chain_name: str = "eth",
         timeout: float = 15.0, use_cache: bool = True,
         config: str = None) -> ScanResult:
    """Run a full RUGSHIELD scan of one address. Raises ValueError
    for invalid input; network problems degrade modules instead."""
    load_env()
    load_weights(config)
    checksummed = validate_address(address)
    chain = get_chain(chain_name)
    cache = ScanCache()
    import hashlib
    import json as _json
    cache_extra = hashlib.sha256(
        _json.dumps(current_weights(), sort_keys=True)
        .encode("utf-8")).hexdigest()[:12]
    if use_cache:
        cached = cache.get(chain.key, checksummed, extra=cache_extra)
        if cached is not None:
            return cached
    http = HttpClient(timeout=timeout)
    ctx = ScanContext(
        address=checksummed,
        chain=chain,
        http=http,
        rpc=RpcClient(chain, http),
        explorer=ExplorerClient(chain, http),
    )

    modules = [_basics_module(ctx)]

    try:
        ctx.goplus = fetch_goplus(http, chain.chain_id, checksummed)
    except ApiError as exc:
        ctx.goplus = None
        ctx.goplus_error = str(exc)
        log.warning("GoPlus unavailable: %s", exc)

    analyzers = [
        FunctionAnalyzer(source.MODULE, source.analyze, 10),
        FunctionAnalyzer(bytecode.MODULE, bytecode.analyze, 20),
        FunctionAnalyzer(ownership.MODULE, ownership.analyze, 30),
        FunctionAnalyzer(deployer.MODULE, deployer.analyze, 40),
        FunctionAnalyzer(liquidity.MODULE, liquidity.analyze, 50),
        FunctionAnalyzer(holders.MODULE, holders.analyze, 60),
        FunctionAnalyzer(honeypot.MODULE, honeypot.analyze, 70),
    ]
    builtin_names = {a.name for a in analyzers}
    for plugin in discover_plugins():
        if plugin.name not in builtin_names:
            analyzers.append(plugin)
    analyzers.sort(key=lambda a: a.order)

    for analyzer in analyzers:
        try:
            modules.append(analyzer.analyze(ctx))
        except Exception as exc:  # one broken module must not kill the scan
            log.exception("Analyzer %s failed", analyzer.name)
            fallback = ModuleResult(
                name=analyzer.name,
                status="unavailable",
                summary="Module failed unexpectedly (%s)."
                        % exc.__class__.__name__)
            fallback.findings.append(make_finding(
                fallback.name, "Module unavailable", 5,
                "This check could not complete, so its risk area is "
                "unknown.",
                "Retry the scan; if it keeps failing, check this "
                "area manually."))
            modules.append(fallback)

    result = ScanResult(
        address=checksummed,
        chain=chain.key,
        chain_id=chain.chain_id,
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        modules=modules,
    )
    result.score = score_modules(modules)
    result.level = level_for_score(result.score)
    result.coverage_percent = coverage_percent(modules)
    source_status = next(
        (m.status for m in modules if m.name == source.MODULE), "unavailable")
    result.confidence = confidence_for(
        result.coverage_percent, source_status == "available")
    if use_cache:
        cache.put(result, extra=cache_extra)
    return result
