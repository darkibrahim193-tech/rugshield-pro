import json

from rugshield.analyzers.base import BaseAnalyzer, FunctionAnalyzer
from rugshield.analyzers.bytecode import (match_scam_patterns,
                                          walk_bytecode)
from rugshield.analyzers.deployer import (count_contract_creations,
                                          find_funding_source)
from rugshield.cache import ScanCache
from rugshield.cli import score_changes
from rugshield.config import get_chain
from rugshield.integrations.telegram_bot import (format_rugcheck_reply,
                                                parse_rugcheck_args)
from rugshield.models import ModuleResult, ScanResult
from rugshield.reports import render_markdown, render_sarif
from rugshield.scoring import make_finding
from rugshield.utils import function_selector
from rugshield.weights import load_weights, slugify

ADDRESS = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
DEPLOYER = "0x" + "a" * 40


def sample_result(score=68):
    module = ModuleResult(name="Source Code", status="available",
                          summary="Verified.")
    module.findings.append(make_finding(
        "Source Code", "Blacklist function present", 13,
        "Wallets can be blocked from selling.",
        "Treat as a serious warning.",
        evidence="Function(s): blacklistWallet",
        confidence="medium", weight_key="blacklist_owner"))
    result = ScanResult(address=ADDRESS, chain="eth", chain_id=1,
                        scanned_at="2026-12-07 10:00 UTC",
                        modules=[module])
    result.score = score
    result.level = "HIGH"
    result.coverage_percent = 90
    result.confidence = "high"
    return result


def test_new_chains_supported():
    assert get_chain("optimism").chain_id == 10
    assert get_chain("avalanche").chain_id == 43114
    assert get_chain("op").key == "optimism"
    assert get_chain("avax").key == "avalanche"


def test_bytecode_walk_extracts_selectors_and_opcodes():
    mint = function_selector("mint(address,uint256)")
    # PUSH4 <mint selector> EQ PUSH1 0xff (data, not opcode) SELFDESTRUCT
    code = "0x63" + mint + "1460ffff"
    selectors, counts = walk_bytecode(code)
    assert mint in selectors
    # 0xff inside PUSH1 data must not count; final 0xff must.
    assert counts.get("SELFDESTRUCT") == 1
    assert walk_bytecode("0x") == (set(), {})
    assert walk_bytecode("not hex") == (set(), {})


def test_scam_pattern_matching():
    signatures = ["blacklist(address)", "enableTrading()",
                  "setSellTax(uint256)"]
    selectors = {function_selector(sig) for sig in signatures}
    patterns = [{
        "name": "Classic honeypot token",
        "description": "test",
        "signatures": signatures + ["setTradingEnabled(bool)"],
        "opcodes": [],
        "min_matches": 3,
        "risk_points": 18,
    }, {
        "name": "Needs delegatecall",
        "description": "test",
        "signatures": ["upgradeTo(address)"],
        "opcodes": ["DELEGATECALL"],
        "min_matches": 1,
        "risk_points": 14,
    }]
    matches = match_scam_patterns(selectors, {}, patterns)
    assert [m["name"] for m in matches] == ["Classic honeypot token"]
    assert match_scam_patterns(set(), {}, patterns) == []


def test_weights_config_overrides_points(tmp_path):
    config = tmp_path / "weights.yaml"
    config.write_text("weights:\n  blacklist_owner: 99\n",
                      encoding="utf-8")
    load_weights(str(config))
    try:
        finding = make_finding(
            "Source Code", "Blacklist function present", 13,
            "explanation", weight_key="blacklist_owner")
        assert finding.points == 99
        assert finding.confidence == "medium"
        assert finding.evidence  # evidence always present
    finally:
        load_weights()  # restore project weights


def test_weights_json_config(tmp_path):
    config = tmp_path / "weights.json"
    config.write_text(json.dumps({"weights": {"custom_key": 7}}),
                      encoding="utf-8")
    load_weights(str(config))
    try:
        finding = make_finding("M", "Custom thing", 1, "x",
                               weight_key="custom_key")
        assert finding.points == 7
    finally:
        load_weights()


def test_slugify():
    assert slugify("Source code not verified") == \
        "source_code_not_verified"
    assert slugify("Proxy / upgradeable contract") == \
        "proxy_upgradeable_contract"


def test_cache_roundtrip_and_expiry(tmp_path):
    cache = ScanCache(path=tmp_path / "cache.db", ttl_seconds=3600)
    result = sample_result()
    assert cache.get("eth", ADDRESS) is None
    cache.put(result)
    cached = cache.get("eth", ADDRESS)
    assert cached is not None
    assert cached.score == 68
    assert cached.from_cache is True
    assert cached.modules[0].findings[0].title == \
        "Blacklist function present"
    expired = ScanCache(path=tmp_path / "cache.db", ttl_seconds=0)
    assert expired.get("eth", ADDRESS) is None


def test_deployer_creation_and_funding_logic():
    transactions = [
        {"from": DEPLOYER, "to": "", "contractAddress": "0x" + "1" * 40,
         "value": "0"},
        {"from": DEPLOYER, "to": "", "contractAddress": "0x" + "2" * 40,
         "value": "0"},
        {"from": DEPLOYER, "to": "0x" + "3" * 40, "contractAddress": "",
         "value": "5"},
        {"from": "0x" + "b" * 40, "to": DEPLOYER, "value": "1000"},
    ]
    creations = count_contract_creations(transactions, DEPLOYER)
    assert len(creations) == 2
    assert find_funding_source(transactions, DEPLOYER) == "0x" + "b" * 40
    assert find_funding_source([], DEPLOYER) is None


def test_markdown_and_sarif_reports():
    result = sample_result()
    markdown = render_markdown([result])
    assert "RUGSHIELD Pro" in markdown
    assert "68/100" in markdown
    assert "Blacklist function present" in markdown

    sarif = json.loads(render_sarif([result]))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "RUGSHIELD Pro"
    assert len(run["results"]) == 1
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["properties"]["points"] == 13


def test_telegram_reply_and_args():
    reply = format_rugcheck_reply(sample_result())
    assert "RISK SCORE: 68/100 (HIGH)" in reply
    assert "Blacklist function present" in reply
    assert "DYOR" in reply
    assert parse_rugcheck_args([ADDRESS, "BSC"]) == (ADDRESS, "bsc")
    assert parse_rugcheck_args([]) == (None, "eth")


def test_watch_score_changes():
    previous = {"eth:" + ADDRESS.lower(): 40}
    alerts = score_changes(previous, [sample_result(score=68)])
    assert len(alerts) == 1
    assert "40 -> 68" in alerts[0]
    assert score_changes(previous, [sample_result(score=40)]) == []
    assert score_changes({}, [sample_result()]) == []


def test_plugin_base_class():
    class Dummy(BaseAnalyzer):
        name = "Dummy"
        order = 99

        def analyze(self, ctx):
            return ModuleResult(name=self.name, status="available")

    assert Dummy().analyze(None).name == "Dummy"
    adapter = FunctionAnalyzer("Fn", lambda ctx: ModuleResult(name="Fn"), 1)
    assert adapter.analyze(None).name == "Fn"
