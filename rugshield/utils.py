"""Address validation, Keccak-256 and small formatting helpers.

Keccak-256 is implemented here in pure Python so the tool stays light
enough for phones (no heavy web3 dependency) while still doing real
EIP-55 checksum validation and real function-selector computation.
"""

from __future__ import annotations

import re
from typing import Optional

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
BURN_ADDRESSES = {
    ZERO_ADDRESS,
    "0x000000000000000000000000000000000000dead",
}

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

# --------------------------------------------------------------------------
# Keccak-256 (original Keccak padding, as used by Ethereum - not NIST SHA3)
# --------------------------------------------------------------------------

_MASK64 = (1 << 64) - 1

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

# Rotation offsets r[x][y]
_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rotl(value: int, shift: int) -> int:
    if shift == 0:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state):
    for rc in _RC:
        # Theta
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        # Rho and Pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(
                    state[x + 5 * y], _ROT[x][y]
                )
        # Chi
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = (
                    b[x + 5 * y]
                    ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
                ) & _MASK64
        # Iota
        state[0] ^= rc
    return state


def keccak256(data: bytes) -> bytes:
    """Return the Keccak-256 hash of ``data`` (Ethereum flavour)."""
    rate = 136  # bytes, for 256-bit output
    # pad10*1 with the Keccak domain suffix 0x01
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8:(i + 1) * 8], "little")
            state[i] ^= lane
        state = _keccak_f1600(state)

    out = bytearray()
    while len(out) < 32:
        for i in range(rate // 8):
            out.extend(state[i].to_bytes(8, "little"))
            if len(out) >= 32:
                break
        if len(out) < 32:
            state = _keccak_f1600(state)
    return bytes(out[:32])


def function_selector(signature: str) -> str:
    """4-byte selector (hex, no 0x) for e.g. ``owner()``."""
    return keccak256(signature.encode("utf-8")).hex()[:8]


# --------------------------------------------------------------------------
# EVM address handling
# --------------------------------------------------------------------------

def to_checksum_address(address: str) -> str:
    """Return the EIP-55 checksummed form of an address."""
    lower = address.lower().replace("0x", "")
    digest = keccak256(lower.encode("ascii")).hex()
    out = ["0x"]
    for char, hash_char in zip(lower, digest):
        if char in "abcdef" and int(hash_char, 16) >= 8:
            out.append(char.upper())
        else:
            out.append(char)
    return "".join(out)


def validate_address(address: str) -> str:
    """Validate an EVM address and return its checksummed form.

    Raises ValueError with a clear message for malformed input, a bad
    EIP-55 checksum, or the zero address.  All-lowercase and
    all-uppercase addresses carry no checksum and are accepted.
    """
    if not address or not isinstance(address, str):
        raise ValueError("Address is empty.")
    candidate = address.strip()
    if not _ADDRESS_RE.match(candidate):
        raise ValueError(
            "'%s' is not a valid EVM address (expected 0x followed by "
            "40 hex characters)." % candidate
        )
    if candidate.lower() == ZERO_ADDRESS:
        raise ValueError("The zero address is not a token contract.")
    body = candidate[2:]
    if body != body.lower() and body != body.upper():
        if to_checksum_address(candidate) != candidate:
            raise ValueError(
                "'%s' has an invalid EIP-55 checksum. Check for typos - "
                "one wrong character sends you to a different contract."
                % candidate
            )
    return to_checksum_address(candidate)


def is_valid_address(address: str) -> bool:
    try:
        validate_address(address)
        return True
    except ValueError:
        return False


def normalize(address: Optional[str]) -> str:
    return (address or "").strip().lower()


# --------------------------------------------------------------------------
# Formatting helpers
# --------------------------------------------------------------------------

def format_usd(value) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "unknown"
    if number >= 1_000_000:
        return "$%.2fM" % (number / 1_000_000)
    if number >= 1_000:
        return "$%.2fK" % (number / 1_000)
    return "$%.2f" % number


def format_percent(value) -> str:
    try:
        return "%.2f%%" % float(value)
    except (TypeError, ValueError):
        return "unknown"


def short_address(address: str) -> str:
    if address and len(address) > 14:
        return address[:8] + "..." + address[-6:]
    return address or ""
