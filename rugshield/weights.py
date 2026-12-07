"""Risk weights loaded from data/weights.yaml (or a --config file).

Weights live in a config file, not in code: edit data/weights.yaml
(or pass --config your-weights.yaml / .json) to tune the scoring.
Code only carries fallback defaults for keys missing from the file.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, Optional

from .data_loader import find_data_file

_WEIGHTS: Dict[str, int] = {}
_LOADED = False


def slugify(title: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", title.lower()).strip("_")
    return slug


def _parse_simple_yaml(text: str) -> Dict[str, int]:
    """Parse the flat 'key: number' subset used by weights.yaml.

    Used when PyYAML is not installed, so the tool still works on a
    bare phone Python.  Supports one optional top-level 'weights:'
    section and # comments.
    """
    weights: Dict[str, int] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip() or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().strip("'\"")
        value = value.strip().strip("'\"")
        if not value:
            continue  # section header such as "weights:"
        try:
            weights[key] = int(float(value))
        except ValueError:
            continue
    return weights


def load_weights(path: Optional[str] = None) -> Dict[str, int]:
    """Load weights from an explicit path or data/weights.yaml."""
    global _WEIGHTS, _LOADED
    weights: Dict[str, int] = {}
    file_path = Path(path) if path else find_data_file("weights.yaml")
    if file_path is not None and Path(file_path).is_file():
        text = Path(file_path).read_text(encoding="utf-8")
        if str(file_path).endswith(".json"):
            data = json.loads(text)
            raw = data.get("weights", data) if isinstance(data, dict) else {}
            for key, value in raw.items():
                try:
                    weights[str(key)] = int(value)
                except (TypeError, ValueError):
                    continue
        else:
            try:
                import yaml

                data = yaml.safe_load(text) or {}
                raw = data.get("weights", data) if isinstance(data, dict) \
                    else {}
                for key, value in raw.items():
                    try:
                        weights[str(key)] = int(value)
                    except (TypeError, ValueError):
                        continue
            except ImportError:
                weights = _parse_simple_yaml(text)
    _WEIGHTS = weights
    _LOADED = True
    return weights


def get_weight(key: str, default: int) -> int:
    if not _LOADED:
        try:
            load_weights()
        except Exception:
            pass
    return _WEIGHTS.get(key, default)


def current_weights() -> Dict[str, int]:
    if not _LOADED:
        load_weights()
    return dict(_WEIGHTS)
