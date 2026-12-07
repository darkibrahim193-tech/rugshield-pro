"""Locate and load editable data files (weights, patterns, lists).

Search order:
1. $RUGSHIELD_DATA_DIR
2. ./data (current working directory)
3. <project>/data (next to the rugshield package)
4. ~/.rugshield/data
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional


def find_data_file(name: str) -> Optional[Path]:
    candidates = []
    env_dir = os.environ.get("RUGSHIELD_DATA_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir) / name)
    candidates.append(Path.cwd() / "data" / name)
    candidates.append(Path(__file__).resolve().parent.parent / "data" / name)
    candidates.append(Path.home() / ".rugshield" / "data" / name)
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def load_json_data(name: str, default: Any) -> Any:
    path = find_data_file(name)
    if path is None:
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default
