import pytest

from rugshield.utils import (function_selector, is_valid_address,
                             keccak256, to_checksum_address,
                             validate_address)


def test_keccak256_empty_vector():
    assert keccak256(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")


def test_function_selectors():
    assert function_selector("owner()") == "8da5cb5b"
    assert function_selector("totalSupply()") == "18160ddd"
    assert function_selector("balanceOf(address)") == "70a08231"
    assert function_selector("decimals()") == "313ce567"


def test_eip55_checksum_vectors():
    # Official EIP-55 example addresses.
    assert to_checksum_address(
        "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae") == \
        "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"
    assert validate_address(
        "0x52908400098527886E0F7030069857D2E4169EE7") == \
        "0x52908400098527886E0F7030069857D2E4169EE7"


def test_lowercase_address_accepted_and_checksummed():
    result = validate_address("0xdac17f958d2ee523a2206206994597c13d831ec7")
    assert result == "0xdAC17F958D2ee523a2206206994597C13D831ec7"


def test_bad_checksum_rejected():
    with pytest.raises(ValueError):
        # One letter's case flipped from the valid checksum form.
        validate_address("0xdac17F958D2ee523a2206206994597C13D831ec7")


@pytest.mark.parametrize("bad", [
    "",
    "0x123",
    "dac17f958d2ee523a2206206994597c13d831ec7",       # missing 0x
    "0xZZc17f958d2ee523a2206206994597c13d831ec7",     # non-hex
    "0x0000000000000000000000000000000000000000",     # zero address
    "not an address",
])
def test_invalid_addresses_rejected(bad):
    assert not is_valid_address(bad)
    with pytest.raises(ValueError):
        validate_address(bad)
