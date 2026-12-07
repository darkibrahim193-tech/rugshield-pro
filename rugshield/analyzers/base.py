"""Plugin base class for RUGSHIELD analyzers.

Add your own analyzer by dropping a file into the ``analyzers``
folder with a subclass of :class:`BaseAnalyzer`::

    # rugshield/analyzers/my_check.py
    from .base import BaseAnalyzer
    from ..models import ModuleResult
    from ..scoring import make_finding

    class MyCheck(BaseAnalyzer):
        name = "My Check"
        order = 90          # lower runs earlier

        def analyze(self, ctx):
            result = ModuleResult(name=self.name, status="available",
                                  summary="Checked.")
            result.findings.append(make_finding(
                self.name, "Example finding", 0,
                "What this means in simple language.",
                "What the user should do.",
                evidence="The exact data behind this finding.",
                confidence="high"))
            return result

The scanner discovers plugin classes automatically; no registration
code is needed.  ``ctx`` is a ``rugshield.context.ScanContext`` with
the address, chain, HTTP/RPC/explorer clients and everything earlier
modules learned (owner, creator, source text, pairs, ...).
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import List

from ..context import ScanContext
from ..models import ModuleResult


class BaseAnalyzer:
    """Base class every analyzer plugin should subclass."""

    name = "Unnamed Analyzer"
    order = 100

    def analyze(self, ctx: ScanContext) -> ModuleResult:
        raise NotImplementedError


class FunctionAnalyzer(BaseAnalyzer):
    """Adapter so the built-in function-style analyzers plug in too."""

    def __init__(self, name, func, order):
        self.name = name
        self._func = func
        self.order = order

    def analyze(self, ctx: ScanContext) -> ModuleResult:
        return self._func(ctx)


def discover_plugins() -> List[BaseAnalyzer]:
    """Import analyzer modules and collect BaseAnalyzer subclasses
    that are not part of the built-in set (built-ins are function
    style and are registered explicitly by the scanner)."""
    from . import __path__ as analyzers_path

    plugins: List[BaseAnalyzer] = []
    for module_info in pkgutil.iter_modules(analyzers_path):
        if module_info.name in ("base",):
            continue
        try:
            module = importlib.import_module(
                ".analyzers." + module_info.name, package="rugshield")
        except Exception:
            continue
        for attr in vars(module).values():
            if (isinstance(attr, type)
                    and issubclass(attr, BaseAnalyzer)
                    and attr not in (BaseAnalyzer, FunctionAnalyzer)
                    and attr.__module__ == module.__name__):
                plugins.append(attr())
    plugins.sort(key=lambda plugin: plugin.order)
    return plugins
