"""Telegram integration for the DARK IBRAHIM Tools Hub Bot.

Drop-in ``/rugcheck <address> [chain]`` command.  No token is handled
here: the host bot owns its token (environment variable only, never
in code or chat).  This module only turns a scan into a chat reply.

Usage inside an existing python-telegram-bot style bot::

    from rugshield.integrations.telegram_bot import handle_rugcheck

    application.add_handler(CommandHandler("rugcheck", handle_rugcheck))

Or synchronously from any bot framework::

    from rugshield.integrations.telegram_bot import rugcheck_text
    reply = rugcheck_text(address, "bsc")
"""

from __future__ import annotations

import asyncio
from typing import List, Optional

from ..models import ScanResult
from ..scanner import scan
from ..utils import validate_address

USAGE = ("Usage: /rugcheck <contract address> [chain]\n"
         "Chains: eth, bsc, polygon, arbitrum, base, optimism, avalanche\n"
         "Example: /rugcheck 0xTokenAddress bsc")


def format_rugcheck_reply(result: ScanResult) -> str:
    """Plain-text Telegram reply for one scan (no Markdown parsing
    surprises from token names or addresses)."""
    lines = [
        "RUGSHIELD Pro v3.0.6 - Rug-Pull Check",
        "Author: DARK IBRAHIM",
        "",
        "Address: %s" % result.address,
        "Chain: %s" % result.chain,
        "RISK SCORE: %d/100 (%s)" % (result.score, result.level),
        "Coverage: %d%% | Confidence: %s"
        % (result.coverage_percent, result.confidence),
        "",
        "Top findings:",
    ]
    shown = 0
    for finding in result.findings:
        if finding.points <= 0:
            continue
        lines.append("- [+%d] %s" % (finding.points, finding.title))
        shown += 1
        if shown >= 6:
            break
    if shown == 0:
        lines.append("- No risk findings. Still DYOR.")
    lines += [
        "",
        "Warning: RUGSHIELD reduces risk but cannot guarantee safety. "
        "Not financial advice. Always DYOR.",
    ]
    return "\n".join(lines)


def rugcheck_text(address: str, chain: str = "eth",
                  timeout: float = 20.0) -> str:
    """Run a scan and return the Telegram reply text."""
    try:
        checksummed = validate_address(address)
    except ValueError as exc:
        return "Invalid address: %s\n\n%s" % (exc, USAGE)
    try:
        result = scan(checksummed, chain, timeout=timeout)
    except ValueError as exc:
        return "Error: %s\n\n%s" % (exc, USAGE)
    return format_rugcheck_reply(result)


def parse_rugcheck_args(args: Optional[List[str]]):
    """Parse '/rugcheck <address> [chain]' arguments."""
    if not args:
        return None, "eth"
    address = args[0]
    chain = args[1].lower() if len(args) > 1 else "eth"
    return address, chain


async def handle_rugcheck(update, context) -> None:
    """python-telegram-bot style async handler (duck-typed, so this
    module imports cleanly without the telegram library installed)."""
    args = getattr(context, "args", None) or []
    address, chain = parse_rugcheck_args(args)
    message = getattr(update, "message", None)
    if address is None:
        if message is not None:
            await message.reply_text(USAGE)
        return
    if message is not None:
        await message.reply_text(
            "Scanning %s on %s ... please wait." % (address, chain))
    reply = await asyncio.to_thread(rugcheck_text, address, chain)
    if message is not None:
        await message.reply_text(reply)
