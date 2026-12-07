"""Regression tests for the v3.0.6 hotfix QA audit.

Each test reproduces a bug found by auditing the Pro build, so the
bug cannot silently return.
"""

from rugshield.analyzers.honeypot import honeypot_verdict, \
    parse_honeypot_response
from rugshield.analyzers.liquidity import filter_pairs
from rugshield.analyzers.source import analyze_source_patterns
from rugshield.cache import ScanCache
from rugshield.clients import ApiError, ExplorerClient, HttpClient
from rugshield.config import get_chain
from rugshield.context import ScanContext
from rugshield.models import ScanResult
from rugshield.scanner import _basics_module

ADDRESS = "0xdAC17F958D2ee523a2206206994597C13D831ec7"


def test_view_getters_are_not_owner_powers():
    source = """
    contract GetterToken {
        mapping(address => bool) private _blacklist;
        function isBlacklisted(address a) public view returns (bool) {
            return _blacklist[a];
        }
        function mintingEnabled() public view returns (bool) {
            return true;
        }
        function paused() public view returns (bool) { return false; }
    }
    """
    findings = analyze_source_patterns(source)
    titles = [f.title for f in findings]
    assert "Blacklist function present" not in titles
    assert "Mint function present" not in titles
    assert sum(f.points for f in findings) == 0


def test_fee_recipient_setter_is_not_a_tax_setter():
    source = """
    contract FeeToken {
        address public feeRecipient;
        function setFeeRecipient(address r) external onlyOwner {
            feeRecipient = r;
        }
        function setTaxWallet(address w) external onlyOwner {
            feeRecipient = w;
        }
    }
    """
    findings = analyze_source_patterns(source)
    assert not any("tax" in f.title.lower() for f in findings)


def test_failed_simulation_is_not_a_pass():
    parsed = parse_honeypot_response({
        "honeypotResult": {"isHoneypot": False},
        "simulationSuccess": False,
    })
    assert honeypot_verdict(parsed) == "unknown"
    parsed_ok = parse_honeypot_response({
        "honeypotResult": {"isHoneypot": False},
        "simulationResult": {"buyTax": 0, "sellTax": 0},
        "simulationSuccess": True,
    })
    assert honeypot_verdict(parsed_ok) == "passed"
    parsed_bad = parse_honeypot_response({
        "honeypotResult": {"isHoneypot": True},
        "simulationSuccess": False,
    })
    assert honeypot_verdict(parsed_bad) == "honeypot"


def test_liquidity_filter_accepts_list_response():
    # DexScreener chain endpoint returns a bare list, not {"pairs": []}
    data = [{"chainId": "ethereum", "pairAddress": "0x" + "1" * 40,
             "baseToken": {"address": ADDRESS.lower()},
             "quoteToken": {"address": "0x" + "2" * 40},
             "liquidity": {"usd": 1000}}]
    assert len(filter_pairs(data, "ethereum", ADDRESS)) == 1


class _FakeRpc:
    def get_code(self, address):
        return "0x60806040"

    def eth_call_many(self, to, signatures):
        raise ApiError("Network error contacting rpc: ReadTimeout")

    decode_string = staticmethod(lambda r: None)
    decode_uint = staticmethod(lambda r: None)


def test_metadata_failure_is_unavailable_not_fake_token():
    chain = get_chain("eth")
    http = HttpClient(timeout=1)
    ctx = ScanContext(address=ADDRESS, chain=chain, http=http,
                      rpc=_FakeRpc(),
                      explorer=ExplorerClient(chain, http, api_key=""))
    result = _basics_module(ctx)
    titles = [f.title for f in result.findings]
    assert "Token metadata check unavailable" in titles
    assert "Does not answer like an ERC-20 token" not in titles
    assert result.status == "partial"


class _FakeHttp:
    def get_json(self, url, params=None):
        return {"status": "0", "message": "NOTOK",
                "result": "Contract source code not verified"}


def test_unverified_source_is_finding_not_api_error():
    chain = get_chain("eth")
    explorer = ExplorerClient(chain, _FakeHttp(), api_key="test-key")
    info = explorer.get_source(ADDRESS)
    assert info is not None
    assert info["SourceCode"] == ""


def test_cache_key_separates_weight_configs(tmp_path):
    cache = ScanCache(path=tmp_path / "cache.db", ttl_seconds=3600)
    result = ScanResult(address=ADDRESS, chain="eth", chain_id=1,
                        scanned_at="2026-12-07 10:00 UTC")
    result.score = 42
    cache.put(result, extra="weights-a")
    assert cache.get("eth", ADDRESS, extra="weights-a") is not None
    # Different weights config must not return the stale score.
    assert cache.get("eth", ADDRESS, extra="weights-b") is None
