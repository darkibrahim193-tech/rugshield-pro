import json

import pytest

from rugshield.cli import main, parse_address_file
from rugshield.models import ModuleResult, ScanResult
from rugshield.reports import render_html, render_json, render_plain
from rugshield.scoring import make_finding

ADDRESS = "0xdAC17F958D2ee523a2206206994597C13D831ec7"


def sample_result():
    module = ModuleResult(name="Source Code", status="available",
                          summary="Source code is NOT verified.")
    module.findings.append(make_finding(
        "Source Code", "Source code not verified", 25,
        "Nobody can inspect <script>alert(1)</script> this contract.",
        "Do not buy unverified contracts."))
    result = ScanResult(address=ADDRESS, chain="eth", chain_id=1,
                        scanned_at="2026-12-07 10:00 UTC",
                        modules=[module])
    result.score = 25
    result.level = "MEDIUM"
    result.coverage_percent = 100
    result.confidence = "high"
    return result


def test_json_report_structure():
    payload = json.loads(render_json([sample_result()]))
    assert payload["tool"] == "RUGSHIELD Pro"
    assert payload["version"] == "3.0.6"
    assert payload["risk_score"] == 25
    assert payload["risk_level"] == "MEDIUM"
    assert payload["modules"][0]["findings"][0]["points"] == 25
    assert "DYOR" in payload["disclaimer"]


def test_plain_report_contains_score_and_branding():
    text = render_plain([sample_result()])
    assert "25/100" in text
    assert "DARK IBRAHIM" in text
    assert ADDRESS in text


def test_html_report_escapes_and_brands():
    html = render_html([sample_result()])
    assert "RUGSHIELD" in html
    assert "DARK IBRAHIM" in html
    assert "25/100" in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_parse_address_file(tmp_path):
    batch = tmp_path / "addresses.txt"
    batch.write_text(
        "# comment line\n"
        "%s\n"
        "%s,bsc\n"
        "not-an-address\n"
        "\n" % (ADDRESS, ADDRESS), encoding="utf-8")
    entries, errors = parse_address_file(str(batch), "eth")
    assert entries == [(ADDRESS, "eth"), (ADDRESS, "bsc")]
    assert len(errors) == 1


def test_cli_rejects_invalid_address(capsys):
    assert main(["scan", "0x123", "--no-banner"]) == 2
    assert "ERROR" in capsys.readouterr().err


def test_cli_requires_address_or_file():
    with pytest.raises(SystemExit):
        main(["scan", "--no-banner"])


def test_cli_help_exits_zero(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "RUGSHIELD" in out
