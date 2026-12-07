from rugshield.analyzers.source import (analyze_source_patterns,
                                        extract_functions,
                                        extract_source_text)

DANGEROUS = """
contract ScamToken {
    address public owner;
    mapping(address => bool) public isBlacklisted;
    uint256 public sellTax;
    bool public tradingEnabled;

    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }
    function setSellTax(uint256 tax) external onlyOwner {
        sellTax = tax;
    }
    function blacklistWallet(address wallet) external onlyOwner {
        isBlacklisted[wallet] = true;
    }
    function enableTrading() external onlyOwner {
        tradingEnabled = true;
    }
    function withdrawTokens() external onlyOwner {
        payable(owner).transfer(address(this).balance);
    }
    function kill() external onlyOwner {
        selfdestruct(payable(owner));
    }
    function _transfer(address from, address to, uint256 amount) internal {
        require(!isBlacklisted[from], "blacklisted");
        require(tradingEnabled, "trading not enabled");
    }
}
"""

CLEAN = """
contract CleanToken {
    string public name = "Clean";
    function transfer(address to, uint256 amount) public returns (bool) {
        return true;
    }
    function balanceOf(address account) public view returns (uint256) {
        return 0;
    }
}
"""

CAPPED_TAX = """
contract CappedTax {
    uint256 public buyTax;
    function setBuyTax(uint256 tax) external onlyOwner {
        require(tax <= 10, "tax too high");
        buyTax = tax;
    }
}
"""

HIGH_CAP_TAX = """
contract HighCapTax {
    uint256 public sellTax;
    function setSellTax(uint256 tax) external onlyOwner {
        require(tax <= 50, "tax too high");
        sellTax = tax;
    }
}
"""


def titles(findings):
    return [f.title for f in findings]


def test_extract_functions_finds_names_and_owner_modifier():
    functions = extract_functions(DANGEROUS)
    names = {f.name for f in functions}
    assert {"mint", "setSellTax", "enableTrading"} <= names
    mint = next(f for f in functions if f.name == "mint")
    assert mint.owner_controlled


def test_dangerous_source_flags_major_risks():
    findings = analyze_source_patterns(DANGEROUS)
    found = titles(findings)
    assert "Mint function present" in found
    assert "Blacklist function present" in found
    assert "Owner-controlled trading switch" in found
    assert "Owner withdraw/drain function" in found
    assert "selfdestruct present" in found
    assert "Owner can change tax, no visible cap" in found
    assert "Possible honeypot transfer restrictions" in found
    assert sum(f.points for f in findings) >= 50


def test_clean_source_has_no_risk_points():
    findings = analyze_source_patterns(CLEAN)
    assert sum(f.points for f in findings) == 0
    assert findings[0].severity == "good"


def test_capped_tax_scores_less_than_uncapped():
    capped = analyze_source_patterns(CAPPED_TAX)
    assert "Owner can change tax (capped)" in titles(capped)
    capped_points = sum(f.points for f in capped)
    dangerous_points = sum(
        f.points for f in analyze_source_patterns(DANGEROUS)
        if "tax" in f.title.lower())
    assert capped_points < dangerous_points


def test_tax_cap_above_25_percent_flagged():
    findings = analyze_source_patterns(HIGH_CAP_TAX)
    assert "Owner can raise tax above 25%" in titles(findings)


def test_comments_do_not_trigger_patterns():
    source = """
    contract Innocent {
        // function mint() onlyOwner - just a comment about minting
        function transfer(address to, uint256 amount) public returns (bool) {
            return true;
        }
    }
    """
    findings = analyze_source_patterns(source)
    assert "Mint function present" not in titles(findings)


def test_extract_source_text_standard_json():
    raw = ('{{"language":"Solidity","sources":'
           '{"Token.sol":{"content":"contract Token {}"}}}}')
    assert extract_source_text(raw) == "contract Token {}"
    assert extract_source_text("contract Plain {}") == "contract Plain {}"
    assert extract_source_text("") == ""
