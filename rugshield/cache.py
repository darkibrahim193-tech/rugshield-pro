"""Local SQLite scan cache with expiry.

Works on Linux, macOS and Windows (pathlib home directory).
Disable per run with --no-cache; tune lifetime with
RUGSHIELD_CACHE_TTL (seconds, default 3600).
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Optional

from .models import ScanResult

DEFAULT_TTL_SECONDS = 3600


def default_cache_path() -> Path:
    override = os.environ.get("RUGSHIELD_CACHE_PATH", "").strip()
    if override:
        return Path(override)
    return Path.home() / ".cache" / "rugshield" / "cache.db"


def cache_ttl() -> int:
    try:
        return max(0, int(os.environ.get("RUGSHIELD_CACHE_TTL",
                                         DEFAULT_TTL_SECONDS)))
    except ValueError:
        return DEFAULT_TTL_SECONDS


class ScanCache:
    def __init__(self, path: Optional[Path] = None,
                 ttl_seconds: Optional[int] = None):
        self.path = Path(path) if path else default_cache_path()
        self.ttl = cache_ttl() if ttl_seconds is None else ttl_seconds

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(str(self.path))
        connection.execute(
            "CREATE TABLE IF NOT EXISTS scans ("
            "cache_key TEXT PRIMARY KEY, created_at REAL, payload TEXT)")
        return connection

    @staticmethod
    def make_key(chain: str, address: str, version: str = "3.0.6",
                 extra: str = "") -> str:
        return "%s:%s:%s:%s" % (version, chain.lower(),
                                address.lower(), extra)

    def get(self, chain: str, address: str,
            extra: str = "") -> Optional[ScanResult]:
        if self.ttl <= 0:
            return None
        try:
            connection = self._connect()
            try:
                row = connection.execute(
                    "SELECT created_at, payload FROM scans "
                    "WHERE cache_key = ?",
                    (self.make_key(chain, address, extra=extra),)
                    ).fetchone()
            finally:
                connection.close()
        except (sqlite3.Error, OSError):
            return None
        if not row:
            return None
        created_at, payload = row
        if time.time() - created_at > self.ttl:
            return None
        try:
            result = ScanResult.from_dict(json.loads(payload))
        except (ValueError, TypeError):
            return None
        result.from_cache = True
        return result

    def put(self, result: ScanResult, extra: str = "") -> None:
        try:
            connection = self._connect()
            try:
                connection.execute(
                    "INSERT OR REPLACE INTO scans "
                    "(cache_key, created_at, payload) VALUES (?, ?, ?)",
                    (self.make_key(result.chain, result.address,
                                   extra=extra),
                     time.time(),
                     json.dumps(result.to_dict())))
                connection.commit()
            finally:
                connection.close()
        except (sqlite3.Error, OSError):
            pass  # cache is an optimisation, never a failure mode
