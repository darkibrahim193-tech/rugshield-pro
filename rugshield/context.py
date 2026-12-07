"""Shared state passed between analyzers during one scan."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Set

from .clients import ExplorerClient, HttpClient, RpcClient
from .config import Chain


@dataclass
class ScanContext:
    address: str  # checksummed
    chain: Chain
    http: HttpClient
    rpc: RpcClient
    explorer: ExplorerClient

    # Filled in as the scan progresses; analyzers share what they learn.
    contract_code_present: Optional[bool] = None
    bytecode: str = ""
    rpc_unavailable: bool = False
    token_name: Optional[str] = None
    token_symbol: Optional[str] = None
    token_decimals: Optional[int] = None
    total_supply: Optional[int] = None
    goplus: Optional[Dict[str, Any]] = None
    goplus_error: str = ""
    source_text: str = ""
    source_verified: Optional[bool] = None
    contract_name: str = ""
    is_proxy: Optional[bool] = None
    implementation: str = ""
    owner: Optional[str] = None
    creator: Optional[str] = None
    pair_addresses: Set[str] = field(default_factory=set)

    @property
    def address_lower(self) -> str:
        return self.address.lower()
