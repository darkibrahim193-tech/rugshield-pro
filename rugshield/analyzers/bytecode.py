"""Module B: bytecode analysis (works even if source is unverified).

Walks the runtime bytecode opcode by opcode (skipping PUSH data, so
bytes inside constants are not mistaken for opcodes), extracts the
PUSH4 function selectors the contract dispatches on, flags risky
opcodes, and matches against the editable scam-pattern database in
data/scam_patterns.json.
"""

from __future__ import annotations

from typing import Dict, List, Set

from ..clients import ApiError
from ..context import ScanContext
from ..data_loader import load_json_data
from ..models import ModuleResult
from ..scoring import make_finding
from ..utils import function_selector

MODULE = "Bytecode"

OPCODES = {
    0xF1: "CALL",
    0xF2: "CALLCODE",
    0xF4: "DELEGATECALL",
    0xF5: "CREATE2",
    0xFF: "SELFDESTRUCT",
}

# Signatures whose presence gives the owner rug-pull powers.  Selectors
# are computed from the signatures, never hardcoded by hand.
DANGEROUS_SIGNATURES = [
    "mint(address,uint256)", "mint(uint256)", "mintTo(address,uint256)",
    "burn(address,uint256)", "pause()", "unpause()",
    "blacklist(address)", "addBlacklist(address)", "setBlacklist(address,bool)",
    "setTax(uint256)", "setSellTax(uint256)", "setBuyTax(uint256)",
    "setFee(uint256)", "setMaxTxAmount(uint256)", "setMaxWallet(uint256)",
    "withdraw()", "withdrawTokens()", "emergencyWithdraw()",
    "drain()", "rescueTokens(address)", "sweep()",
    "enableTrading()", "setTradingEnabled(bool)", "openTrading()",
    "upgradeTo(address)", "upgradeToAndCall(address,bytes)",
    "setImplementation(address)",
]


def walk_bytecode(bytecode_hex: str):
    """Return (selectors, opcode_counts) from runtime bytecode hex.

    PUSH1..PUSH32 data is skipped correctly.  Selectors are the
    4-byte values pushed by PUSH4, which is how Solidity dispatchers
    compare function selectors.
    """
    text = (bytecode_hex or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not text:
        return set(), {}
    try:
        code = bytes.fromhex(text)
    except ValueError:
        return set(), {}
    selectors: Set[str] = set()
    counts: Dict[str, int] = {}
    i = 0
    while i < len(code):
        opcode = code[i]
        if 0x60 <= opcode <= 0x7F:  # PUSH1..PUSH32
            size = opcode - 0x5F
            data = code[i + 1:i + 1 + size]
            if size == 4 and len(data) == 4:
                selectors.add(data.hex())
            i += 1 + size
            continue
        name = OPCODES.get(opcode)
        if name:
            counts[name] = counts.get(name, 0) + 1
        i += 1
    return selectors, counts


def dangerous_selector_map() -> Dict[str, str]:
    return {function_selector(sig): sig for sig in DANGEROUS_SIGNATURES}


def match_scam_patterns(selectors: Set[str], opcode_counts: Dict[str, int],
                        patterns: List[Dict]) -> List[Dict]:
    """Match bytecode against the editable scam-pattern database."""
    matches = []
    for pattern in patterns or []:
        if not isinstance(pattern, dict):
            continue
        signatures = pattern.get("signatures") or []
        present = [sig for sig in signatures
                   if function_selector(sig) in selectors]
        required_opcodes = pattern.get("opcodes") or []
        opcodes_ok = all(opcode_counts.get(op, 0) > 0
                         for op in required_opcodes)
        min_matches = int(pattern.get("min_matches", 1) or 1)
        if opcodes_ok and len(present) >= min_matches and present:
            matches.append({
                "name": pattern.get("name", "Unnamed pattern"),
                "description": pattern.get("description", ""),
                "matched_signatures": present,
                "risk_points": int(pattern.get("risk_points", 15) or 15),
            })
    return matches


def analyze(ctx: ScanContext) -> ModuleResult:
    result = ModuleResult(name=MODULE)
    bytecode = ctx.bytecode
    if not bytecode and ctx.contract_code_present and not ctx.rpc_unavailable:
        try:
            bytecode = ctx.rpc.get_code(ctx.address)
            ctx.bytecode = bytecode
        except ApiError:
            bytecode = ""

    if not bytecode or bytecode in ("0x", "0x0"):
        result.status = "unavailable"
        result.summary = "Bytecode unavailable (no code or RPC error)."
        result.findings.append(make_finding(
            MODULE, "Bytecode check unavailable", 5,
            "Runtime bytecode could not be loaded, so selector and "
            "opcode analysis could not run.",
            "Retry the scan; the source-code module may still cover "
            "owner powers if the source is verified.",
            evidence="eth_getCode returned no usable bytecode.",
            confidence="low"))
        return result

    selectors, opcode_counts = walk_bytecode(bytecode)
    result.status = "available"
    result.data.update({
        "bytecode_size_bytes": (len(bytecode) - 2) // 2,
        "selector_count": len(selectors),
        "opcode_counts": opcode_counts,
    })

    known = dangerous_selector_map()
    found = sorted(known[sel] for sel in selectors if sel in known)
    result.data["dangerous_selectors"] = found
    if found:
        result.findings.append(make_finding(
            MODULE, "Dangerous function selectors in bytecode", 10,
            "Even without source code, the bytecode shows this "
            "contract exposes owner-power functions: "
            + ", ".join(found) + ".",
            "Treat these powers as real even if the source is "
            "unverified; check who can call them.",
            evidence="PUSH4 selectors matched: "
                     + ", ".join("0x" + function_selector(sig)
                                 + " " + sig for sig in found),
            confidence="high",
            weight_key="bytecode_dangerous_selectors"))

    if opcode_counts.get("SELFDESTRUCT"):
        result.findings.append(make_finding(
            MODULE, "SELFDESTRUCT opcode in bytecode", 15,
            "The deployed bytecode can destroy the contract and "
            "send its balance away.",
            "Avoid tokens whose bytecode contains SELFDESTRUCT.",
            evidence="SELFDESTRUCT (0xff) count: %d"
                     % opcode_counts["SELFDESTRUCT"],
            confidence="high",
            weight_key="bytecode_selfdestruct_opcode"))
    if opcode_counts.get("CALLCODE"):
        result.findings.append(make_finding(
            MODULE, "CALLCODE opcode in bytecode", 10,
            "CALLCODE is a deprecated, dangerous call type that "
            "runs foreign code in this contract's context.",
            "Modern safe tokens do not need CALLCODE.",
            evidence="CALLCODE (0xf2) count: %d"
                     % opcode_counts["CALLCODE"],
            confidence="high",
            weight_key="bytecode_callcode_opcode"))
    if opcode_counts.get("DELEGATECALL"):
        result.findings.append(make_finding(
            MODULE, "DELEGATECALL opcode in bytecode", 8,
            "The bytecode delegate-calls other code, typical of "
            "proxies whose logic can be replaced by the owner.",
            "Check who controls the implementation address.",
            evidence="DELEGATECALL (0xf4) count: %d"
                     % opcode_counts["DELEGATECALL"],
            confidence="high",
            weight_key="bytecode_delegatecall_opcode"))

    database = load_json_data("scam_patterns.json", {"patterns": []})
    patterns = database.get("patterns", []) if isinstance(database, dict) \
        else []
    matches = match_scam_patterns(selectors, opcode_counts, patterns)
    result.data["scam_pattern_matches"] = matches
    for match in matches:
        result.findings.append(make_finding(
            MODULE, "Scam pattern match: %s" % match["name"],
            match["risk_points"],
            (match["description"] + " ")
            + "This is a heuristic similarity match against the "
              "local pattern database, not proof of a scam.",
            "Compare this contract's behaviour with the pattern "
            "before trusting it.",
            evidence="Matched signatures: "
                     + ", ".join(match["matched_signatures"]),
            confidence="medium"))
            # Weight: pattern's risk_points, overridable in
            # weights.yaml under the slug of this finding's title.

    if not result.findings:
        result.findings.append(make_finding(
            MODULE, "No dangerous bytecode patterns", 0,
            "No known dangerous selectors, risky opcodes or scam "
            "patterns were found in the runtime bytecode.",
            "Bytecode checks cannot see logic hidden behind "
            "proxies or external calls; read the other modules too.",
            evidence="%d selectors scanned, opcode counts: %s"
                     % (len(selectors), opcode_counts or "none"),
            confidence="high", severity="good",
            weight_key="bytecode_no_dangerous_patterns"))
    result.summary = "%d selectors, %d dangerous, %d scam-pattern match(es)." \
        % (len(selectors), len(found), len(matches))
    return result
