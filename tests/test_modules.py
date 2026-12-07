from rugshield.analyzers.holders import holder_stats
from rugshield.analyzers.honeypot import parse_honeypot_response
from rugshield.analyzers.liquidity import (filter_pairs,
                                           locked_lp_percent,
                                           normalize_percent_value)

TOKEN = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
PAIR = "0x0d4a11d5eeaac28ec3f61d100daf4d40471f1852"
BURN = "0x000000000000000000000000000000000000dead"


def test_filter_pairs_keeps_only_matching_chain_and_token():
    data = {"pairs": [
        {"chainId": "ethereum", "pairAddress": PAIR,
         "baseToken": {"address": TOKEN.lower()},
         "quoteToken": {"address": "0x" + "1" * 40},
         "liquidity": {"usd": 50000}},
        {"chainId": "bsc", "pairAddress": "0x" + "2" * 40,
         "baseToken": {"address": TOKEN.lower()},
         "quoteToken": {"address": "0x" + "1" * 40},
         "liquidity": {"usd": 999999}},
        {"chainId": "ethereum", "pairAddress": "0x" + "3" * 40,
         "baseToken": {"address": "0x" + "4" * 40},
         "quoteToken": {"address": "0x" + "5" * 40},
         "liquidity": {"usd": 1}},
    ]}
    pairs = filter_pairs(data, "ethereum", TOKEN)
    assert len(pairs) == 1
    assert pairs[0]["pairAddress"] == PAIR
    assert filter_pairs(None, "ethereum", TOKEN) == []
    assert filter_pairs({"pairs": None}, "ethereum", TOKEN) == []


def test_locked_lp_percent_counts_locked_and_burned():
    goplus = {"lp_holders": [
        {"address": "0x" + "a" * 40, "percent": "0.60", "is_locked": "1"},
        {"address": BURN, "percent": "0.25", "is_locked": "0"},
        {"address": "0x" + "b" * 40, "percent": "0.15", "is_locked": "0"},
    ]}
    assert locked_lp_percent(goplus) == 85.0
    assert locked_lp_percent(None) is None
    assert locked_lp_percent({}) is None
    assert locked_lp_percent({"lp_holders": []}) is None


def test_normalize_percent_value():
    assert normalize_percent_value("0.25") == 25.0
    assert normalize_percent_value(5) == 5.0
    assert normalize_percent_value(None) is None
    assert normalize_percent_value("junk") is None


def test_holder_stats_excludes_burn_and_lp():
    holders = [
        {"address": BURN, "percent": 40.0},
        {"address": PAIR, "percent": 30.0},
        {"address": "0x" + "a" * 40, "percent": 12.0},
        {"address": "0x" + "b" * 40, "percent": 8.0},
        {"address": "0x" + "c" * 40, "percent": 5.0},
    ]
    stats = holder_stats(holders, {PAIR.lower()})
    assert stats["top1_percent"] == 12.0
    assert stats["top10_percent"] == 25.0
    assert stats["considered"] == 3


def test_holder_stats_whale_concentration():
    holders = [{"address": "0x%040x" % i, "percent": 6.0}
               for i in range(1, 11)]
    stats = holder_stats(holders, set())
    assert stats["top10_percent"] == 60.0


def test_parse_honeypot_response_honeypot():
    data = {
        "honeypotResult": {"isHoneypot": True,
                           "honeypotReason": "sell failed"},
        "simulationResult": {"buyTax": 5, "sellTax": 100,
                             "transferTax": 0},
        "simulationSuccess": True,
    }
    parsed = parse_honeypot_response(data)
    assert parsed["is_honeypot"] is True
    assert parsed["sell_tax_percent"] == 100.0
    assert parsed["buy_tax_percent"] == 5.0


def test_parse_honeypot_response_clean_and_empty():
    parsed = parse_honeypot_response({
        "honeypotResult": {"isHoneypot": False},
        "simulationResult": {"buyTax": 0, "sellTax": 0},
    })
    assert parsed["is_honeypot"] is False
    assert parsed["simulation_success"] is True

    empty = parse_honeypot_response({})
    assert empty["is_honeypot"] is None
    assert empty["sell_tax_percent"] is None
    assert parse_honeypot_response(None)["is_honeypot"] is None
