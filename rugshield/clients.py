"""HTTP, JSON-RPC and block-explorer clients.

Everything here is read-only.  RUGSHIELD never sends a transaction and
never asks for a private key or seed phrase.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import requests

from .config import Chain, explorer_api_key, rpc_url_for
from .utils import function_selector, normalize

log = logging.getLogger("rugshield")

USER_AGENT = "RUGSHIELD/3.0.6 (defensive rug-pull detector; read-only)"


class ApiError(Exception):
    """A remote API failed in a way the user can understand."""


class RpcError(ApiError):
    """A JSON-RPC call failed or reverted."""


class HttpClient:
    """Small requests wrapper with retries and rate-limit handling."""

    # Minimum seconds between requests to the same host (rate-limit
    # manager: be a polite client of free public APIs).
    HOST_INTERVAL = 0.25
    # Shared across instances/threads so batch scans stay polite.
    _throttle_lock = threading.Lock()
    _last_by_host_global = {}

    def __init__(self, timeout: float = 15.0, retries: int = 1):
        self.timeout = timeout
        self.retries = retries
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT,
                                     "Accept": "application/json"})

    def _throttle(self, url: str) -> None:
        host = urlparse(url).netloc
        with self._throttle_lock:
            wait = self.HOST_INTERVAL - (
                time.time()
                - self._last_by_host_global.get(host, 0))
            if wait > 0:
                time.sleep(wait)
            self._last_by_host_global[host] = time.time()

    def get_json(self, url: str, params: Optional[Dict[str, Any]] = None):
        self._throttle(url)
        last_error = None
        for attempt in range(self.retries + 1):
            try:
                response = self.session.get(url, params=params,
                                            timeout=self.timeout)
            except requests.RequestException as exc:
                last_error = ApiError(
                    "Network error contacting %s: %s"
                    % (urlparse(url).netloc, exc.__class__.__name__)
                )
                self._sleep(attempt)
                continue

            if response.status_code == 429:
                wait = self._retry_after(response)
                log.warning("Rate limited by %s, waiting %.1fs",
                            urlparse(url).netloc, wait)
                last_error = ApiError(
                    "Rate limited by %s. Try again in a minute."
                    % urlparse(url).netloc
                )
                if attempt < self.retries:
                    time.sleep(wait)
                    continue
                raise last_error

            if response.status_code >= 500:
                last_error = ApiError(
                    "%s returned HTTP %d" % (urlparse(url).netloc,
                                             response.status_code)
                )
                self._sleep(attempt)
                continue

            if response.status_code >= 400:
                raise ApiError(
                    "%s returned HTTP %d" % (urlparse(url).netloc,
                                             response.status_code)
                )

            try:
                return response.json()
            except ValueError:
                raise ApiError("%s returned non-JSON data"
                               % urlparse(url).netloc)
        raise last_error or ApiError("Request failed: %s" % url)

    def post_json(self, url: str, payload: Dict[str, Any]):
        self._throttle(url)
        last_error = None
        for attempt in range(self.retries + 1):
            try:
                response = self.session.post(url, json=payload,
                                             timeout=self.timeout)
            except requests.RequestException as exc:
                last_error = ApiError(
                    "Network error contacting %s: %s"
                    % (urlparse(url).netloc, exc.__class__.__name__)
                )
                self._sleep(attempt)
                continue
            if response.status_code == 429:
                last_error = ApiError(
                    "Rate limited by %s. Try again in a minute."
                    % urlparse(url).netloc
                )
                if attempt < self.retries:
                    time.sleep(self._retry_after(response))
                    continue
                raise last_error
            if response.status_code >= 400:
                last_error = ApiError(
                    "%s returned HTTP %d" % (urlparse(url).netloc,
                                             response.status_code)
                )
                if response.status_code >= 500:
                    self._sleep(attempt)
                    continue
                raise last_error
            try:
                return response.json()
            except ValueError:
                raise ApiError("%s returned non-JSON data"
                               % urlparse(url).netloc)
        raise last_error or ApiError("Request failed: %s" % url)

    @staticmethod
    def _retry_after(response) -> float:
        try:
            return min(float(response.headers.get("Retry-After", 2)), 10.0)
        except (TypeError, ValueError):
            return 2.0

    @staticmethod
    def _sleep(attempt: int) -> None:
        time.sleep(min(0.5 * (2 ** attempt), 4.0))


class RpcClient:
    """Read-only EVM JSON-RPC client (eth_call / eth_getCode only)."""

    def __init__(self, chain: Chain, http: HttpClient):
        self.chain = chain
        self.http = http
        self.url = rpc_url_for(chain)
        # Fallbacks only when the user did not set their own RPC URL.
        self.fallbacks = list(chain.rpc_fallbacks) \
            if self.url == chain.rpc_url else []
        self._id = 0

    def _post(self, payload):
        last_error = None
        for url in [self.url] + self.fallbacks:
            try:
                return self.http.post_json(url, payload)
            except ApiError as exc:
                last_error = exc
                continue
        raise last_error

    def call(self, method: str, params):
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id,
                   "method": method, "params": params}
        data = self._post(payload)
        if isinstance(data, dict) and data.get("error"):
            error = data["error"]
            message = error.get("message", "RPC error") if isinstance(
                error, dict) else str(error)
            raise RpcError(message)
        if not isinstance(data, dict) or "result" not in data:
            raise RpcError("Unexpected RPC response")
        return data["result"]

    def call_many(self, calls):
        """JSON-RPC batch: [(method, params)] -> [result or None].

        One HTTP request instead of many - much faster on phones and
        slow networks.  Per-call errors become None.
        """
        payload = []
        for method, params in calls:
            self._id += 1
            payload.append({"jsonrpc": "2.0", "id": self._id,
                            "method": method, "params": params})
        data = self._post(payload)
        if not isinstance(data, list):
            raise RpcError("Unexpected RPC batch response")
        by_id = {item.get("id"): item for item in data
                 if isinstance(item, dict)}
        results = []
        for item in payload:
            response = by_id.get(item["id"]) or {}
            if response.get("error") or "result" not in response:
                results.append(None)
            else:
                results.append(response["result"])
        return results

    def eth_call_many(self, to: str, signatures):
        calls = [("eth_call",
                  [{"to": to,
                    "data": "0x" + function_selector(sig)}, "latest"])
                 for sig in signatures]
        return self.call_many(calls)

    def get_code(self, address: str) -> str:
        return self.call("eth_getCode", [address, "latest"]) or "0x"

    def has_code(self, address: str) -> bool:
        code = self.get_code(address)
        return bool(code) and code not in ("0x", "0x0")

    def eth_call(self, to: str, data: str) -> str:
        return self.call("eth_call", [{"to": to, "data": data}, "latest"]) or "0x"

    @staticmethod
    def decode_uint(result) -> Optional[int]:
        if not result or result == "0x":
            return None
        try:
            return int(result, 16)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def decode_address(result) -> Optional[str]:
        if not result or len(result) < 42:
            return None
        return "0x" + result[-40:].lower()

    @staticmethod
    def decode_string(result) -> Optional[str]:
        if not result or result == "0x":
            return None
        try:
            raw = bytes.fromhex(result[2:])
        except ValueError:
            return None
        if len(raw) >= 64:
            length = int.from_bytes(raw[32:64], "big")
            if 0 < length <= len(raw) - 64:
                return raw[64:64 + length].decode("utf-8", "replace")
        text = raw.rstrip(b"\x00").decode("utf-8", "replace").strip()
        return text or None

    def balances_of(self, token: str, holders) -> list:
        calls = []
        for holder in holders:
            data = ("0x" + function_selector("balanceOf(address)")
                    + normalize(holder)[2:].rjust(64, "0"))
            calls.append(("eth_call",
                          [{"to": token, "data": data}, "latest"]))
        return [self.decode_uint(r) for r in self.call_many(calls)]

    def call_uint(self, to: str, signature: str) -> Optional[int]:
        result = self.eth_call(to, "0x" + function_selector(signature))
        if not result or result == "0x":
            return None
        return int(result, 16)

    def call_address(self, to: str, signature: str) -> Optional[str]:
        result = self.eth_call(to, "0x" + function_selector(signature))
        if not result or len(result) < 42:
            return None
        return "0x" + result[-40:].lower()

    def call_string(self, to: str, signature: str) -> Optional[str]:
        result = self.eth_call(to, "0x" + function_selector(signature))
        if not result or result == "0x":
            return None
        raw = bytes.fromhex(result[2:])
        if len(raw) >= 64:
            length = int.from_bytes(raw[32:64], "big")
            if 0 < length <= len(raw) - 64:
                return raw[64:64 + length].decode("utf-8", "replace")
        # bytes32-style symbol/name (older tokens)
        text = raw.rstrip(b"\x00").decode("utf-8", "replace").strip()
        return text or None

    def balance_of(self, token: str, holder: str) -> Optional[int]:
        data = ("0x" + function_selector("balanceOf(address)")
                + normalize(holder)[2:].rjust(64, "0"))
        result = self.eth_call(token, data)
        if not result or result == "0x":
            return None
        return int(result, 16)

    def transaction_count(self, address: str) -> Optional[int]:
        result = self.call("eth_getTransactionCount", [address, "latest"])
        return int(result, 16) if result else None


class ExplorerClient:
    """Etherscan V2 unified API client.

    One free Etherscan API key works for Ethereum, BSC, Polygon,
    Arbitrum and Base through the ``chainid`` parameter.  The key is
    read from the environment / .env and is never printed or logged.
    """

    BASE_URL = "https://api.etherscan.io/v2/api"
    MIN_INTERVAL = 0.34  # stay under the free-tier 3 requests/second

    _rate_lock = threading.Lock()
    _last_call_global = 0.0

    def __init__(self, chain: Chain, http: HttpClient,
                 api_key: Optional[str] = None):
        self.chain = chain
        self.http = http
        self.api_key = api_key if api_key is not None else explorer_api_key()

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def _get(self, module: str, action: str, **params):
        if not self.configured:
            raise ApiError("No explorer API key configured "
                           "(set ETHERSCAN_API_KEY).")
        with self._rate_lock:
            wait = self.MIN_INTERVAL - (
                time.time() - ExplorerClient._last_call_global)
            if wait > 0:
                time.sleep(wait)
            ExplorerClient._last_call_global = time.time()
        query = {
            "chainid": self.chain.chain_id,
            "module": module,
            "action": action,
            "apikey": self.api_key,
        }
        query.update(params)
        data = self.http.get_json(self.BASE_URL, params=query)
        if not isinstance(data, dict):
            raise ApiError("Unexpected explorer response")
        result = data.get("result")
        if str(data.get("status")) != "1":
            message = result if isinstance(result, str) else data.get(
                "message", "Explorer API error")
            if "No records found" in str(message) or "No transactions" in str(message):
                return None
            raise ApiError("Explorer API: %s" % message)
        return result

    def get_source(self, address: str) -> Optional[Dict[str, Any]]:
        try:
            result = self._get("contract", "getsourcecode",
                               address=address)
        except ApiError as exc:
            if "not verified" in str(exc).lower():
                return {"SourceCode": "", "ContractName": "",
                        "Proxy": "0", "Implementation": ""}
            raise
        if isinstance(result, list) and result:
            return result[0]
        return None

    def get_creation(self, address: str) -> Optional[Dict[str, Any]]:
        result = self._get("contract", "getcontractcreation",
                           contractaddresses=address)
        if isinstance(result, list) and result:
            return result[0]
        return None

    def get_token_holders(self, address: str, page: int = 1,
                          offset: int = 100):
        result = self._get("account", "tokenholderlist",
                           contractaddress=address, page=page, offset=offset)
        return result if isinstance(result, list) else None

    def get_transactions(self, address: str, page: int = 1,
                         offset: int = 100, sort: str = "desc"):
        """Normal transactions for an address (deployer intelligence)."""
        result = self._get("account", "txlist", address=address,
                           startblock=0, endblock=99999999,
                           page=page, offset=offset, sort=sort)
        return result if isinstance(result, list) else None

    def get_token_supply(self, address: str) -> Optional[int]:
        result = self._get("stats", "tokensupply", contractaddress=address)
        try:
            return int(result)
        except (TypeError, ValueError):
            return None


def fetch_goplus(http: HttpClient, chain_id: int,
                 address: str) -> Optional[Dict[str, Any]]:
    """Free GoPlus token-security data (no key needed), or None.

    Used as a cross-check / fallback for holder, owner and tax data.
    Fields are parsed defensively by the analyzers; anything missing
    is reported as unavailable, never guessed.
    """
    url = "https://api.gopluslabs.io/api/v1/token_security/%d" % chain_id
    data = http.get_json(url, params={"contract_addresses": normalize(address)})
    if not isinstance(data, dict):
        return None
    result = data.get("result")
    if not isinstance(result, dict):
        return None
    entry = result.get(normalize(address))
    return entry if isinstance(entry, dict) else None
