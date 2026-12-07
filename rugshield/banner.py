"""RUGSHIELD ASCII banner (shown on every start unless --no-banner)."""

from __future__ import annotations

import sys

BANNER_ART = r"""
 ____  _   _  ____ ____  _   _ ___ _____ _     ____
|  _ \| | | |/ ___/ ___|| | | |_ _| ____| |   |  _ \
| |_) | | | | |  _\___ \| |_| || ||  _| | |   | | | |
|  _ <| |_| | |_| |___) |  _  || || |___| |___| |_| |
|_| \_\\___/ \____|____/|_| |_|___|_____|_____|____/
"""

BANNER_LINES = [
    "   Smart Contract Rug-Pull Detector | Pro v3.0.6",
    "   [ Author: DARK IBRAHIM ]  [ GitHub: darkibrahim193-tech ]",
    "   [ Telegram: @Hunter_1B4H14 ]  [ License: MIT ]",
    "   " + "-" * 49,
    "   WARNING: For educational & defensive use. Not financial advice.",
]


def print_banner(stream=None) -> None:
    """Print the banner in colour when rich is available, plain otherwise."""
    stream = stream or sys.stdout
    try:
        from rich.console import Console
        from rich.text import Text

        console = Console(file=stream, highlight=False)
        console.print(Text(BANNER_ART, style="bold green"))
        styles = ["bold cyan", "white", "white", "green", "bold yellow"]
        for line, style in zip(BANNER_LINES, styles):
            console.print(Text(line, style=style))
        console.print()
    except Exception:
        stream.write(BANNER_ART + "\n")
        for line in BANNER_LINES:
            stream.write(line + "\n")
        stream.write("\n")
