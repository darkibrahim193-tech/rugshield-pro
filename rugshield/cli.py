"""RUGSHIELD Pro command-line interface.

Examples:
    rugshield scan 0xTokenAddress --chain eth
    rugshield scan 0xTokenAddress --chain bsc --format json
    rugshield scan --file addresses.txt --chain polygon --format html
    rugshield scan --file addresses.txt --watch 3600
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from typing import Dict, List, Optional, Tuple

from . import __version__
from .banner import print_banner
from .config import CHAINS
from .models import ScanResult
from .reports import (print_console, render_html, render_json,
                      render_markdown, render_pdf, render_plain,
                      render_sarif)
from .scanner import scan
from .utils import validate_address

FORMATS = ("console", "json", "html", "markdown", "sarif", "pdf")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rugshield",
        description="RUGSHIELD Pro - Smart Contract Rug-Pull Detector "
                    "by DARK IBRAHIM (defensive, read-only).")
    parser.add_argument("--version", action="version",
                        version="RUGSHIELD Pro %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    scan_parser = sub.add_parser(
        "scan", help="Scan a token contract address for rug-pull risk")
    scan_parser.add_argument(
        "address", nargs="?", default=None,
        help="EVM token contract address (0x...)")
    scan_parser.add_argument(
        "--chain", default="eth",
        help="Chain: %s (default: eth)" % "|".join(sorted(CHAINS)))
    scan_parser.add_argument(
        "--file", default=None, metavar="FILE",
        help="Batch scan: text file with one address per line "
             "(optionally 'address,chain'). Lines starting with # "
             "are ignored.")
    scan_parser.add_argument(
        "--format", choices=FORMATS, default="console",
        help="Output format (default: console)")
    scan_parser.add_argument(
        "--output", default=None, metavar="FILE",
        help="Write the report to this file")
    scan_parser.add_argument(
        "--timeout", type=float, default=15.0,
        help="Per-request timeout in seconds (default: 15)")
    scan_parser.add_argument(
        "--config", default=None, metavar="FILE",
        help="Weights config file (YAML or JSON). "
             "Default: data/weights.yaml")
    scan_parser.add_argument(
        "--no-cache", action="store_true",
        help="Ignore the local scan cache and force a fresh scan")
    scan_parser.add_argument(
        "--concurrency", type=int, default=4,
        help="Batch scan concurrency limit (default: 4)")
    scan_parser.add_argument(
        "--watch", type=int, default=0, metavar="SECONDS",
        help="Watch mode: re-scan every SECONDS and alert when a "
             "risk score changes (Ctrl+C to stop)")
    scan_parser.add_argument(
        "--watch-iterations", type=int, default=0,
        help="Stop watch mode after this many rounds (0 = forever)")
    scan_parser.add_argument(
        "--no-banner", action="store_true", help="Hide the ASCII banner")
    scan_parser.add_argument(
        "--verbose", action="store_true",
        help="Show debug logging on stderr")
    return parser


def parse_address_file(path: str, default_chain: str) \
        -> Tuple[List[Tuple[str, str]], List[str]]:
    """Return ([(address, chain)], [error messages]) from a batch file."""
    entries: List[Tuple[str, str]] = []
    errors: List[str] = []
    with open(path, "r", encoding="utf-8") as handle:
        for number, raw in enumerate(handle, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.replace(",", " ").split()]
            address = parts[0]
            chain = parts[1] if len(parts) > 1 else default_chain
            try:
                entries.append((validate_address(address), chain))
            except ValueError as exc:
                errors.append("Line %d: %s" % (number, exc))
    return entries, errors


async def _scan_many_async(entries, timeout, use_cache, config,
                           concurrency) -> List[ScanResult]:
    """Async batch scan with a concurrency limit (semaphore)."""
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def run_one(address, chain):
        async with semaphore:
            try:
                return await asyncio.to_thread(
                    scan, address, chain, timeout, use_cache, config)
            except ValueError as exc:
                print("ERROR: %s (skipped)" % exc, file=sys.stderr)
                return None

    gathered = await asyncio.gather(
        *(run_one(address, chain) for address, chain in entries))
    return [result for result in gathered if result is not None]


def scan_many(entries, timeout=15.0, use_cache=True, config=None,
              concurrency=4) -> List[ScanResult]:
    if len(entries) == 1:
        address, chain = entries[0]
        try:
            return [scan(address, chain, timeout=timeout,
                         use_cache=use_cache, config=config)]
        except ValueError as exc:
            print("ERROR: %s (skipped)" % exc, file=sys.stderr)
            return []
    return asyncio.run(_scan_many_async(
        entries, timeout, use_cache, config, concurrency))


def score_changes(previous: Dict[str, int],
                  results: List[ScanResult]) -> List[str]:
    """Alert lines for scores that changed since the previous round."""
    alerts = []
    for result in results:
        key = "%s:%s" % (result.chain, result.address.lower())
        old = previous.get(key)
        if old is not None and old != result.score:
            alerts.append(
                "ALERT: %s on %s risk score changed %d -> %d (%s)"
                % (result.address, result.chain, old, result.score,
                   result.level))
    return alerts


def _write_output(args, results: List[ScanResult]) -> int:
    try:
        if args.format == "pdf":
            output = args.output or "rugshield-report.pdf"
            try:
                render_pdf(results, output)
            except RuntimeError as exc:
                print("ERROR: %s" % exc, file=sys.stderr)
                print("PDF skipped honestly; use --format html instead.",
                      file=sys.stderr)
                return 1
            print("PDF report saved to %s" % output)
            return 0

        renderers = {
            "json": render_json,
            "html": render_html,
            "markdown": render_markdown,
            "sarif": render_sarif,
        }
        if args.format in renderers:
            text = renderers[args.format](results)
            default_names = {"html": "rugshield-report.html",
                             "markdown": "rugshield-report.md",
                             "sarif": "rugshield-report.sarif"}
            output = args.output or default_names.get(args.format)
            if output:
                with open(output, "w", encoding="utf-8") as handle:
                    handle.write(text + "\n")
                for result in results:
                    print("%s on %s: %d/100 (%s)"
                          % (result.address, result.chain,
                             result.score, result.level))
                print("%s report saved to %s"
                      % (args.format.upper(), output))
            else:
                print(text)
            return 0

        # console
        if args.output:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(render_plain(results))
            print_console(results)
            print("Text report saved to %s" % args.output)
        else:
            print_console(results)
        return 0
    except OSError as exc:
        print("ERROR: cannot write report: %s" % exc, file=sys.stderr)
        return 1


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command != "scan":
        print_banner()
        parser.print_help()
        return 0

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr)

    if not (1 <= args.timeout <= 120):
        parser.error("--timeout must be between 1 and 120 seconds")
    if args.watch and args.watch < 10:
        parser.error("--watch interval must be at least 10 seconds")
    if not (1 <= args.concurrency <= 32):
        parser.error("--concurrency must be between 1 and 32")

    if not args.no_banner:
        # Keep stdout clean for machine formats; banner on stderr.
        print_banner(stream=sys.stdout if args.format == "console"
                     else sys.stderr)

    entries: List[Tuple[str, str]] = []
    if args.file:
        try:
            entries, errors = parse_address_file(args.file, args.chain)
        except OSError as exc:
            print("ERROR: cannot read batch file: %s" % exc,
                  file=sys.stderr)
            return 2
        for error in errors:
            print("WARNING: %s (skipped)" % error, file=sys.stderr)
        if not entries:
            print("ERROR: no valid addresses found in %s" % args.file,
                  file=sys.stderr)
            return 2
    elif args.address:
        try:
            entries = [(validate_address(args.address), args.chain)]
        except ValueError as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 2
    else:
        parser.error("give a contract address or use --file addresses.txt")

    use_cache = not args.no_cache and not args.watch
    previous: Dict[str, int] = {}
    rounds = 0
    try:
        while True:
            rounds += 1
            if len(entries) > 1:
                print("Scanning %d address(es) with concurrency %d ..."
                      % (len(entries), args.concurrency),
                      file=sys.stderr)
            results = scan_many(entries, timeout=args.timeout,
                                use_cache=use_cache, config=args.config,
                                concurrency=args.concurrency)
            if not results:
                print("ERROR: no scans completed.", file=sys.stderr)
                return 1
            for alert in score_changes(previous, results):
                print(alert)
            previous = {"%s:%s" % (r.chain, r.address.lower()): r.score
                        for r in results}
            exit_code = _write_output(args, results)
            if not args.watch:
                return exit_code
            if args.watch_iterations and rounds >= args.watch_iterations:
                return exit_code
            print("Watch mode: next scan in %d seconds (Ctrl+C to stop)."
                  % args.watch, file=sys.stderr)
            time.sleep(args.watch)
    except KeyboardInterrupt:
        print("\nScan interrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
