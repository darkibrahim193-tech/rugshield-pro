"""Chain configuration and environment handling for RUGSHIELD."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Chain:
    key: str
    name: str
    chain_id: int
    rpc_url: str
    rpc_env: str
    dex_chain_id: str  # chain id string used by the DexScreener API
    explorer_url: str
    honeypot_supported: bool
    rpc_fallbacks: tuple = ()


CHAINS = {
    "eth": Chain(
        key="eth",
        name="Ethereum",
        chain_id=1,
        rpc_url="https://ethereum-rpc.publicnode.com",
        rpc_fallbacks=("https://eth.llamarpc.com",
                       "https://cloudflare-eth.com"),
        rpc_env="ETH_RPC_URL",
        dex_chain_id="ethereum",
        explorer_url="https://etherscan.io",
        honeypot_supported=True,
    ),
    "bsc": Chain(
        key="bsc",
        name="BNB Smart Chain",
        chain_id=56,
        rpc_url="https://bsc-dataseed.binance.org",
        rpc_env="BSC_RPC_URL",
        dex_chain_id="bsc",
        explorer_url="https://bscscan.com",
        honeypot_supported=True,
    ),
    "polygon": Chain(
        key="polygon",
        name="Polygon",
        chain_id=137,
        rpc_url="https://polygon-rpc.com",
        rpc_env="POLYGON_RPC_URL",
        dex_chain_id="polygon",
        explorer_url="https://polygonscan.com",
        honeypot_supported=False,
    ),
    "arbitrum": Chain(
        key="arbitrum",
        name="Arbitrum One",
        chain_id=42161,
        rpc_url="https://arb1.arbitrum.io/rpc",
        rpc_env="ARBITRUM_RPC_URL",
        dex_chain_id="arbitrum",
        explorer_url="https://arbiscan.io",
        honeypot_supported=False,
    ),
    "base": Chain(
        key="base",
        name="Base",
        chain_id=8453,
        rpc_url="https://mainnet.base.org",
        rpc_env="BASE_RPC_URL",
        dex_chain_id="base",
        explorer_url="https://basescan.org",
        honeypot_supported=True,
    ),
    "optimism": Chain(
        key="optimism",
        name="Optimism",
        chain_id=10,
        rpc_url="https://mainnet.optimism.io",
        rpc_env="OPTIMISM_RPC_URL",
        dex_chain_id="optimism",
        explorer_url="https://optimistic.etherscan.io",
        honeypot_supported=False,
    ),
    "avalanche": Chain(
        key="avalanche",
        name="Avalanche C-Chain",
        chain_id=43114,
        rpc_url="https://api.avax.network/ext/bc/C/rpc",
        rpc_env="AVALANCHE_RPC_URL",
        dex_chain_id="avalanche",
        explorer_url="https://snowtrace.io",
        honeypot_supported=False,
    ),
}

CHAIN_ALIASES = {
    "ethereum": "eth",
    "mainnet": "eth",
    "bnb": "bsc",
    "binance": "bsc",
    "matic": "polygon",
    "arb": "arbitrum",
    "op": "optimism",
    "avax": "avalanche",
}


def get_chain(name: str) -> Chain:
    """Return the Chain for a user-supplied name or raise ValueError."""
    key = CHAIN_ALIASES.get(name.strip().lower(), name.strip().lower())
    if key not in CHAINS:
        supported = ", ".join(sorted(CHAINS))
        raise ValueError(
            "Unsupported chain '%s'. Supported chains: %s" % (name, supported)
        )
    return CHAINS[key]


def load_env() -> None:
    """Load a local .env file when python-dotenv is installed."""
    try:
        from dotenv import load_dotenv

        load_dotenv()
    except Exception:
        # python-dotenv is optional; real environment variables still work.
        pass


def explorer_api_key() -> str:
    """Etherscan V2 key (one free key works for every supported chain)."""
    return (
        os.environ.get("ETHERSCAN_API_KEY", "").strip()
        or os.environ.get("EXPLORER_API_KEY", "").strip()
    )


def rpc_url_for(chain: Chain) -> str:
    """RPC endpoint: environment override first, free public RPC otherwise."""
    return (
        os.environ.get(chain.rpc_env, "").strip()
        or os.environ.get("RUGSHIELD_RPC_URL", "").strip()
        or chain.rpc_url
    )
