"""Module A: verified source-code analysis.

Pattern detection is heuristic: it flags owner powers that *can* be
abused in a rug-pull.  A flagged function is a risk signal, not proof
that the project is a scam.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import List, Optional

from ..clients import ApiError
from ..context import ScanContext
from ..models import Finding, ModuleResult
from ..scoring import make_finding

MODULE = "Source Code"


@dataclass
class FunctionInfo:
    name: str
    header: str
    body: str

    @property
    def read_only(self) -> bool:
        # view/pure functions cannot change state, so a getter like
        # isBlacklisted() or mintingEnabled() is not an owner power.
        return bool(re.search(r"\b(view|pure)\b", self.header))

    @property
    def owner_controlled(self) -> bool:
        text = self.header + " " + self.body[:600]
        patterns = [
            r"onlyOwner", r"onlyRole", r"onlyAdmin", r"onlyGovernance",
            r"onlyOperator", r"onlyAuthorized", r"requiresAuth",
            r"msg\.sender\s*==\s*owner", r"_msgSender\(\)\s*==\s*owner",
            r"msg\.sender\s*==\s*_owner", r"require\s*\(\s*msg\.sender",
        ]
        return any(re.search(p, text) for p in patterns)


def _strip_comments_and_strings(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", " ", source, flags=re.DOTALL)
    source = re.sub(r"//[^\n]*", " ", source)
    source = re.sub(r'"(?:\\.|[^"\\])*"', '""', source)
    source = re.sub(r"'(?:\\.|[^'\\])*'", "''", source)
    return source


def extract_functions(source: str) -> List[FunctionInfo]:
    """Extract Solidity function names, headers and bodies."""
    cleaned = _strip_comments_and_strings(source)
    functions: List[FunctionInfo] = []
    for match in re.finditer(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                             cleaned):
        name = match.group(1)
        pos = match.end() - 1  # opening parenthesis of the parameters
        depth = 0
        while pos < len(cleaned):
            if cleaned[pos] == "(":
                depth += 1
            elif cleaned[pos] == ")":
                depth -= 1
                if depth == 0:
                    break
            pos += 1
        header_start = pos + 1
        brace = cleaned.find("{", header_start)
        semicolon = cleaned.find(";", header_start)
        if brace == -1 or (semicolon != -1 and semicolon < brace):
            continue  # abstract / interface declaration, no body
        header = cleaned[header_start:brace]
        depth = 0
        end = brace
        while end < len(cleaned):
            if cleaned[end] == "{":
                depth += 1
            elif cleaned[end] == "}":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        functions.append(FunctionInfo(name=name, header=header,
                                      body=cleaned[brace:end + 1]))
    return functions


# category: (name regex, title, points if owner-controlled,
#            points otherwise, explanation, recommendation)
_CATEGORIES = [
    ("mint", r"mint", "Mint function present", 12, 10,
     "New tokens can be created after launch. An owner who can mint "
     "freely can inflate the supply and dump on holders.",
     "Check whether minting is capped or renounced. Uncapped owner "
     "minting is a classic rug-pull ingredient."),
    ("burn", r"burnfrom|burn", "Burn function present", 5, 2,
     "Tokens can be burned. Owner-controlled burning of other "
     "wallets' tokens would be dangerous; burning only own tokens "
     "is usually harmless.",
     "Verify the burn function can only burn the caller's own tokens."),
    ("pause", r"pause|unpause|setpaused", "Trading/transfer pause switch", 9, 7,
     "The contract can be paused. A pause switch can freeze sells "
     "while the owner exits first.",
     "Prefer contracts with no pause, or a timelock/multisig owner."),
    ("blacklist", r"blacklist|blocklist|setbot|addbot", "Blacklist function present",
     13, 11,
     "Specific wallets can be blacklisted and blocked from selling. "
     "This is a common honeypot mechanism.",
     "Treat owner blacklist power as a serious warning sign."),
    ("whitelist", r"whitelist|allowlist", "Whitelist function present", 6, 4,
     "Only whitelisted wallets may be allowed to trade freely, "
     "which can trap everyone else.",
     "Check whether whitelist restrictions apply to selling."),
    ("max_limits", r"set.*max(tx|transaction|wallet|transfer)|update.*max|"
     r"setlimits|setmax", "Owner can change transaction/wallet limits",
     7, 5,
     "Max-transaction or max-wallet limits can be changed by the "
     "owner, for example set so low that holders cannot sell.",
     "Check for a sensible minimum limit that cannot be crossed."),
    ("withdraw", r"withdraw|drain|rescue|sweep|extract|claimtokens|"
     r"withdrawtokens|emergencywithdraw",
     "Owner withdraw/drain function", 13, 9,
     "Funds or tokens held by the contract can be withdrawn by the "
     "owner. This can empty liquidity or collected fees at any time.",
     "Verify exactly what this function can take and who can call it."),
    ("trading_switch", r"enabletrading|opentrading|starttrading|settrading|"
     r"launchtrading|tradingenabled",
     "Owner-controlled trading switch", 11, 9,
     "Trading starts only when the owner flips a switch. Combined "
     "with insider wallets this enables unfair launches and traps.",
     "Confirm trading is already enabled and cannot be switched off."),
    ("upgrade", r"upgradeto|authorizeupgrade|setimplementation|upgradecontract",
     "Upgradeable contract logic", 12, 10,
     "The contract logic can be replaced after launch, so today's "
     "safe code can become tomorrow's trap.",
     "Prefer immutable contracts, or upgrades behind a long timelock."),
]

_TAX_SETTER_RE = re.compile(
    r"(set|update|change).*(tax|fee)|setbuy|setsell", re.IGNORECASE)


def _tax_cap_percent(functions: List[FunctionInfo],
                     source: str) -> Optional[float]:
    """Best-effort detection of a hard cap on owner-set tax/fee."""
    caps = []
    texts = [f.body for f in functions if _TAX_SETTER_RE.search(f.name)]
    texts.append(source)
    patterns = [
        r"(?:tax|fee)[^;{}]{0,60}?<=\s*(\d+(?:\.\d+)?)",
        r"<=\s*(\d+(?:\.\d+)?)[^;{}]{0,40}?(?:tax|fee)",
        r"MAX_(?:TAX|FEE)[A-Z_]*\s*=\s*(\d+(?:\.\d+)?)",
        r"(?:tax|fee)[^;{}]{0,60}?>\s*(\d+(?:\.\d+)?)[^;{}]{0,30}?revert",
    ]
    for text in texts:
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.IGNORECASE):
                value = float(match.group(1))
                if value > 100 and value <= 10000:
                    value = value / 100.0  # basis points
                if 0 < value <= 100:
                    caps.append(value)
    return min(caps) if caps else None


def analyze_source_patterns(source: str) -> List[Finding]:
    """Pure pattern analysis of Solidity source (unit-testable)."""
    findings: List[Finding] = []
    if not source or not source.strip():
        return findings
    cleaned = _strip_comments_and_strings(source)
    functions = extract_functions(source)

    for key, pattern, title, owner_points, other_points, explanation, \
            advice in _CATEGORIES:
        matched = [f for f in functions
                   if not f.read_only
                   and re.search(pattern, f.name, re.IGNORECASE)]
        if not matched:
            continue
        owner_controlled = any(f.owner_controlled for f in matched)
        points = owner_points if owner_controlled else other_points
        names = ", ".join(sorted({f.name for f in matched}))
        findings.append(make_finding(
            MODULE, title, points,
            explanation + (" It is owner-controlled." if owner_controlled
                           else " No owner-only modifier was detected, "
                                "so read the logic carefully."),
            advice, evidence="Function(s): " + names,
            confidence="medium",
            weight_key=key + ("_owner" if owner_controlled
                              else "_public")))

    # Changeable tax / fee
    tax_setters = [
        f for f in functions
        if not f.read_only and _TAX_SETTER_RE.search(f.name)
        # setFeeRecipient/setTaxWallet change who receives the fee,
        # not the tax rate itself.
        and not re.search(r"recipient|wallet|address", f.name,
                          re.IGNORECASE)]
    if tax_setters:
        cap = _tax_cap_percent(functions, cleaned)
        names = ", ".join(sorted({f.name for f in tax_setters}))
        if cap is not None and cap > 25:
            findings.append(make_finding(
                MODULE, "Owner can raise tax above 25%", 16,
                "The tax/fee can be changed and the detected cap is "
                "%.0f%%. A very high sell tax traps holders almost "
                "like a honeypot." % cap,
                "Avoid tokens where the owner can set a confiscatory tax.",
                evidence="Function(s): %s; detected cap %.0f%%"
                         % (names, cap)))
        elif cap is not None:
            findings.append(make_finding(
                MODULE, "Owner can change tax (capped)", 7,
                "The buy/sell tax can be changed by the owner, but a "
                "cap of about %.0f%% was detected in the code." % cap,
                "Confirm the cap really applies to both buy and sell tax.",
                evidence="Function(s): %s; detected cap %.0f%%"
                         % (names, cap)))
        else:
            findings.append(make_finding(
                MODULE, "Owner can change tax, no visible cap", 14,
                "The buy/sell tax can be changed and no hard cap was "
                "found in the code. The owner may be able to raise "
                "the sell tax above 25% - or far higher - at any time.",
                "Treat uncapped changeable tax as a major warning sign.",
                evidence="Function(s): " + names))

    # Dangerous opcodes / calls
    if re.search(r"\bselfdestruct\s*\(|\bsuicide\s*\(", cleaned):
        findings.append(make_finding(
            MODULE, "selfdestruct present", 15,
            "The contract contains selfdestruct, which can destroy "
            "the contract and send its balance away.",
            "Avoid tokens whose contract can self-destruct.",
            evidence="selfdestruct opcode found in source"))
    if re.search(r"\bdelegatecall\s*\(", cleaned):
        findings.append(make_finding(
            MODULE, "delegatecall present", 8,
            "delegatecall runs external code in this contract's "
            "context. It is normal in proxies but dangerous if the "
            "target can be changed by the owner.",
            "Check who controls the delegatecall target.",
            evidence="delegatecall found in source"))

    # Honeypot-style transfer restrictions
    transfer_bodies = " ".join(
        f.body for f in functions
        if f.name.lower() in ("_transfer", "transfer", "transferfrom",
                              "_beforetokentransfer", "_update"))
    honeypot_signals = []
    if re.search(r"blacklist|isbot|bots\[", transfer_bodies, re.IGNORECASE):
        honeypot_signals.append("blacklist/bot check inside transfer logic")
    if re.search(r"cooldown|lastbuy|selldelay|antisell|maxsell|selllimit",
                 cleaned, re.IGNORECASE):
        honeypot_signals.append("sell cooldown/limit logic")
    if re.search(r"require\s*\([^)]*trading(enabled|open|active)",
                 transfer_bodies, re.IGNORECASE):
        honeypot_signals.append("transfers blocked until trading is enabled")
    if honeypot_signals:
        findings.append(make_finding(
            MODULE, "Possible honeypot transfer restrictions", 12,
            "The transfer logic contains restrictions that can stop "
            "ordinary holders from selling: "
            + "; ".join(honeypot_signals) + ".",
            "Run a buy/sell simulation and test with a tiny amount "
            "before trusting this token.",
            evidence="; ".join(honeypot_signals)))

    if not findings:
        findings.append(make_finding(
            MODULE, "No dangerous owner functions detected", 0,
            "Pattern analysis found no mint, blacklist, pause, "
            "changeable-tax or drain functions. This is a good sign, "
            "not a guarantee.",
            "Still check ownership, liquidity and holders.",
            severity="good"))
    return findings


def extract_source_text(raw: str) -> str:
    """Explorer SourceCode may be plain Solidity or standard-JSON input."""
    if not raw:
        return ""
    text = raw.strip()
    candidate = text
    if candidate.startswith("{{") and candidate.endswith("}}"):
        candidate = candidate[1:-1]
    if candidate.startswith("{"):
        try:
            parsed = json.loads(candidate)
            sources = parsed.get("sources", {})
            parts = []
            for entry in sources.values():
                if isinstance(entry, dict) and entry.get("content"):
                    parts.append(entry["content"])
            if parts:
                return "\n\n".join(parts)
        except (ValueError, AttributeError):
            pass
    return text


def _goplus_flag(ctx: ScanContext, key: str) -> Optional[bool]:
    if not ctx.goplus:
        return None
    value = ctx.goplus.get(key)
    if value in ("1", 1, True):
        return True
    if value in ("0", 0, False):
        return False
    return None


def analyze(ctx: ScanContext) -> ModuleResult:
    result = ModuleResult(name=MODULE)

    if ctx.explorer.configured:
        try:
            info = ctx.explorer.get_source(ctx.address)
        except ApiError as exc:
            result.status = "unavailable"
            result.summary = "Explorer API error: %s" % exc
            result.findings.append(make_finding(
                MODULE, "Source code check unavailable", 10,
                "The block explorer could not be reached, so source "
                "verification and owner-function analysis could not "
                "run. Unknown code must be treated with caution.",
                "Retry later, or open the contract on the explorer "
                "manually: %s/address/%s"
                % (ctx.chain.explorer_url, ctx.address)))
            return result

        if info:
            ctx.contract_name = info.get("ContractName", "") or ""
            ctx.is_proxy = str(info.get("Proxy", "0")) == "1"
            ctx.implementation = (info.get("Implementation") or "").strip()
            result.data.update({
                "contract_name": ctx.contract_name,
                "compiler_version": info.get("CompilerVersion", ""),
                "is_proxy": ctx.is_proxy,
                "implementation": ctx.implementation,
            })
            source = extract_source_text(info.get("SourceCode") or "")

            if ctx.is_proxy and ctx.implementation:
                try:
                    impl_info = ctx.explorer.get_source(ctx.implementation)
                    if impl_info:
                        impl_source = extract_source_text(
                            impl_info.get("SourceCode") or "")
                        if impl_source:
                            source = (source + "\n\n" + impl_source).strip()
                            result.data["implementation_source_verified"] = True
                except ApiError:
                    result.data["implementation_source_verified"] = False

            if source:
                ctx.source_verified = True
                ctx.source_text = source
                result.status = "available"
                result.summary = "Source code is verified on the explorer."
                result.data["source_verified"] = True
                result.findings.append(make_finding(
                    MODULE, "Source code verified", 0,
                    "The contract source is published and verified, so "
                    "its owner powers can be inspected.",
                    "Verified source does not mean safe - read the "
                    "findings below.", severity="good"))
                result.findings.extend(analyze_source_patterns(source))
            else:
                ctx.source_verified = False
                result.status = "available"
                result.summary = "Source code is NOT verified."
                result.data["source_verified"] = False
                result.findings.append(make_finding(
                    MODULE, "Source code not verified", 25,
                    "Nobody can inspect what this contract really does. "
                    "Unverified code is one of the strongest rug-pull "
                    "warning signs.",
                    "Do not buy unverified contracts unless you fully "
                    "understand the risk."))

            if ctx.is_proxy:
                result.findings.append(make_finding(
                    MODULE, "Proxy / upgradeable contract", 10,
                    "This is a proxy contract: the owner may be able to "
                    "replace the logic later, changing the rules after "
                    "you buy.",
                    "Check who controls upgrades and whether a timelock "
                    "protects them.",
                    evidence="Implementation: %s"
                             % (ctx.implementation or "unknown")))
            return result

    # No explorer key (or no explorer record): use the GoPlus
    # open-source flag as a partial signal, honestly labelled.
    open_source = _goplus_flag(ctx, "is_open_source")
    is_proxy = _goplus_flag(ctx, "is_proxy")
    if is_proxy is not None:
        ctx.is_proxy = is_proxy
        result.data["is_proxy"] = is_proxy
    if open_source is True:
        ctx.source_verified = True
        result.status = "partial"
        result.summary = ("Source appears verified (GoPlus), but full "
                          "pattern analysis needs an explorer API key.")
        result.data["source_verified"] = True
        result.findings.append(make_finding(
            MODULE, "Source verified, pattern analysis limited", 8,
            "The source is reported as open/verified, but without a "
            "free Etherscan API key RUGSHIELD could not download and "
            "scan it for dangerous owner functions.",
            "Set ETHERSCAN_API_KEY (free) for the full source scan."))
    elif open_source is False:
        ctx.source_verified = False
        result.status = "partial"
        result.summary = "Source code is reported as not open/verified."
        result.data["source_verified"] = False
        result.findings.append(make_finding(
            MODULE, "Source code not verified", 25,
            "The contract source is not published/verified, so its "
            "real behaviour cannot be inspected.",
            "Do not buy unverified contracts unless you fully "
            "understand the risk."))
    else:
        result.status = "unavailable"
        result.summary = ("Source check unavailable (no explorer API "
                          "key and no fallback data).")
        result.findings.append(make_finding(
            MODULE, "Source code check unavailable", 10,
            "RUGSHIELD could not verify whether the source code is "
            "published. Unknown code must be treated with caution.",
            "Set a free ETHERSCAN_API_KEY, or check manually: "
            "%s/address/%s" % (ctx.chain.explorer_url, ctx.address)))

    if ctx.is_proxy:
        result.findings.append(make_finding(
            MODULE, "Proxy / upgradeable contract", 10,
            "This contract is reported as a proxy: its logic may be "
            "replaceable by the owner after launch.",
            "Check who controls upgrades and whether a timelock "
            "protects them."))
    return result
