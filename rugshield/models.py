"""Data models shared by every RUGSHIELD module."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


@dataclass
class Finding:
    """One observation produced by an analyzer.

    ``points`` is how much this finding adds to the 0-100 risk score.
    Good/positive findings carry 0 points.
    """

    module: str
    title: str
    severity: str  # critical | high | medium | low | info | good
    points: int
    explanation: str
    recommendation: str = ""
    evidence: str = ""
    confidence: str = "medium"  # low | medium | high
    weight_key: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Finding":
        return cls(
            module=data.get("module", ""),
            title=data.get("title", ""),
            severity=data.get("severity", "info"),
            points=int(data.get("points", 0)),
            explanation=data.get("explanation", ""),
            recommendation=data.get("recommendation", ""),
            evidence=data.get("evidence", ""),
            confidence=data.get("confidence", "medium"),
            weight_key=data.get("weight_key", ""),
        )


@dataclass
class ModuleResult:
    """Result of one detection module.

    ``status`` is ``available``, ``partial`` or ``unavailable``.  A module
    that could not reach its data source reports ``unavailable`` honestly
    instead of guessing.
    """

    name: str
    status: str = "unavailable"
    summary: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)

    @property
    def points(self) -> int:
        return sum(f.points for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "summary": self.summary,
            "points": self.points,
            "data": self.data,
            "findings": [f.to_dict() for f in self.findings],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ModuleResult":
        return cls(
            name=data.get("name", ""),
            status=data.get("status", "unavailable"),
            summary=data.get("summary", ""),
            data=data.get("data") or {},
            findings=[Finding.from_dict(f)
                      for f in data.get("findings") or []],
        )


@dataclass
class ScanResult:
    """Complete scan of one contract address."""

    address: str
    chain: str
    chain_id: int
    scanned_at: str
    modules: List[ModuleResult] = field(default_factory=list)
    score: int = 0
    level: str = "LOW"
    coverage_percent: int = 0
    confidence: str = "low"
    from_cache: bool = False

    @property
    def findings(self) -> List[Finding]:
        out: List[Finding] = []
        for module in self.modules:
            out.extend(module.findings)
        return sorted(out, key=lambda f: f.points, reverse=True)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": "RUGSHIELD Pro",
            "version": "3.0.6",
            "author": "DARK IBRAHIM",
            "address": self.address,
            "chain": self.chain,
            "chain_id": self.chain_id,
            "scanned_at": self.scanned_at,
            "risk_score": self.score,
            "risk_level": self.level,
            "coverage_percent": self.coverage_percent,
            "confidence": self.confidence,
            "from_cache": self.from_cache,
            "modules": [m.to_dict() for m in self.modules],
            "disclaimer": (
                "RUGSHIELD reduces risk but cannot guarantee safety. "
                "This is not financial advice. Always DYOR."
            ),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanResult":
        result = cls(
            address=data.get("address", ""),
            chain=data.get("chain", "eth"),
            chain_id=int(data.get("chain_id", 1)),
            scanned_at=data.get("scanned_at", ""),
            modules=[ModuleResult.from_dict(m)
                     for m in data.get("modules") or []],
        )
        result.score = int(data.get("risk_score", 0))
        result.level = data.get("risk_level", "LOW")
        result.coverage_percent = int(data.get("coverage_percent", 0))
        result.confidence = data.get("confidence", "low")
        result.from_cache = bool(data.get("from_cache", False))
        return result
