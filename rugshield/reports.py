"""Console (rich), JSON and HTML report rendering."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import List

from .models import ScanResult

DISCLAIMER = ("RUGSHIELD reduces risk but cannot guarantee safety. "
              "This is not financial advice. Always DYOR. "
              "Never share your private key or seed phrase with any tool.")


# --------------------------------------------------------------------------
# Plain text (also used for --format console --output file.txt)
# --------------------------------------------------------------------------

def render_plain(results: List[ScanResult]) -> str:
    lines: List[str] = []
    for result in results:
        lines.append("=" * 64)
        lines.append("RUGSHIELD Pro v3.0.6 - Smart Contract Rug-Pull Detector")
        lines.append("Author: DARK IBRAHIM")
        lines.append("Address : %s" % result.address)
        lines.append("Chain   : %s (chain id %d)"
                     % (result.chain, result.chain_id))
        lines.append("Scanned : %s" % result.scanned_at)
        lines.append("RISK SCORE: %d/100  (%s)" % (result.score, result.level))
        lines.append("Coverage: %d%%   Confidence: %s%s"
                     % (result.coverage_percent, result.confidence,
                        "   (cached result)" if result.from_cache else ""))
        lines.append("")
        lines.append("Score breakdown:")
        for module in result.modules:
            lines.append("  %-22s %-12s +%d points  %s"
                         % (module.name, module.status, module.points,
                            module.summary))
        lines.append("")
        lines.append("Findings (highest risk first):")
        for finding in result.findings:
            lines.append("  [+%d] (%s, confidence: %s) %s"
                         % (finding.points, finding.severity.upper(),
                            finding.confidence, finding.title))
            lines.append("       %s" % finding.explanation)
            if finding.evidence:
                lines.append("       Evidence: %s" % finding.evidence)
            if finding.recommendation:
                lines.append("       Advice: %s" % finding.recommendation)
        lines.append("")
        lines.append(DISCLAIMER)
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Rich console
# --------------------------------------------------------------------------

_LEVEL_STYLE = {
    "LOW": "bold green",
    "MEDIUM": "bold yellow",
    "HIGH": "bold orange3",
    "CRITICAL": "bold red",
}
_SEVERITY_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "white",
    "good": "green",
}


def print_console(results: List[ScanResult], stream=None) -> None:
    stream = stream or sys.stdout
    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
    except Exception:
        stream.write(render_plain(results))
        return

    console = Console(file=stream, highlight=False)
    for result in results:
        style = _LEVEL_STYLE.get(result.level, "white")
        header = Text()
        header.append("Address : %s\n" % result.address)
        header.append("Chain   : %s (chain id %d)\n"
                      % (result.chain, result.chain_id))
        header.append("Scanned : %s\n" % result.scanned_at)
        header.append("RISK SCORE: %d/100  (%s)\n"
                      % (result.score, result.level), style=style)
        header.append("Coverage: %d%%   Confidence: %s"
                      % (result.coverage_percent, result.confidence))
        console.print(Panel(header, title="RUGSHIELD Pro v3.0.6 - DARK IBRAHIM",
                            border_style="green"))

        table = Table(title="Score breakdown", show_lines=False)
        table.add_column("Module", style="cyan")
        table.add_column("Status")
        table.add_column("Points", justify="right")
        table.add_column("Summary")
        for module in result.modules:
            table.add_row(module.name, module.status,
                          "+%d" % module.points, module.summary)
        table.add_row("TOTAL (capped at 100)", "",
                      "%d" % result.score, result.level, style=style)
        console.print(table)
        console.print()

        findings_table = Table(title="Findings (highest risk first)",
                               show_lines=True)
        findings_table.add_column("Pts", justify="right")
        findings_table.add_column("Severity")
        findings_table.add_column("Finding")
        for finding in result.findings:
            body = Text()
            body.append(finding.title + "\n", style="bold")
            body.append("Confidence: %s\n" % finding.confidence,
                        style="dim")
            body.append(finding.explanation)
            if finding.evidence:
                body.append("\nEvidence: " + finding.evidence,
                            style="dim")
            if finding.recommendation:
                body.append("\nAdvice: " + finding.recommendation,
                            style="italic")
            findings_table.add_row(
                "+%d" % finding.points,
                Text(finding.severity.upper(),
                     style=_SEVERITY_STYLE.get(finding.severity, "white")),
                body)
        console.print(findings_table)
        console.print(Text(DISCLAIMER, style="bold yellow"))
        console.print()


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------

def render_json(results: List[ScanResult]) -> str:
    payload = [r.to_dict() for r in results]
    if len(payload) == 1:
        payload = payload[0]
    return json.dumps(payload, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# HTML (jinja2, dark DARK IBRAHIM theme)
# --------------------------------------------------------------------------

_EMBEDDED_TEMPLATE = '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>RUGSHIELD Pro Report - DARK IBRAHIM</title>\n<style>\nbody{background:#0a0e0a;color:#d7e0d7;font-family:Consolas,Menlo,monospace;\nmargin:0;padding:24px}\nh1{color:#00ff66;letter-spacing:2px}\n.card{background:#111711;border:1px solid #1f3d24;border-radius:10px;\npadding:20px;margin:20px 0}\n.score{font-size:44px;font-weight:bold}\n.low{color:#00ff66}.medium{color:#ffd400}.high{color:#ff8c00}\n.critical{color:#ff2a2a}\n.bar{background:#1a241a;border-radius:6px;height:18px;overflow:hidden;\nmargin:8px 0 16px 0}\n.bar>div{height:100%}\n.bar .low{background:#00ff66}.bar .medium{background:#ffd400}\n.bar .high{background:#ff8c00}.bar .critical{background:#ff2a2a}\n.mbar{background:#1a241a;border-radius:4px;height:10px;min-width:120px}\n.mbar>div{background:#00cfff;height:100%}\ntable{width:100%;border-collapse:collapse;margin:14px 0}\nth,td{border-bottom:1px solid #243526;padding:8px;text-align:left;\nvertical-align:top}\nth{color:#00cfff;cursor:pointer;user-select:none}\nsmall{color:#8aa38a}\n.warn{color:#ffd400}\na{color:#00cfff}\ndetails{margin:6px 0}\nsummary{cursor:pointer;color:#00ff66}\n</style></head><body>\n<h1>RUGSHIELD Pro</h1>\n<p>Smart Contract Rug-Pull Detector v3.0.6 (Pro Edition)<br>\nAuthor: <b>DARK IBRAHIM</b> (Bug Bounty Hunter &amp; Cyber Security Expert)<br>\nGitHub: <a href="https://github.com/darkibrahim193-tech">darkibrahim193-tech</a>\n| Telegram: @Hunter_1B4H14 | License: MIT</p>\n{% for r in results %}\n<div class="card">\n<p>Address: <b>{{ r.address }}</b><br>\nChain: {{ r.chain }} (chain id {{ r.chain_id }})<br>\nScanned: {{ r.scanned_at }}{% if r.from_cache %} (cached){% endif %}</p>\n<p class="score {{ r.risk_level|lower }}">{{ r.risk_score }}/100\n{{ r.risk_level }}</p>\n<div class="bar"><div class="{{ r.risk_level|lower }}"\nstyle="width:{{ r.risk_score }}%"></div></div>\n<p>Coverage: {{ r.coverage_percent }}% | Confidence: {{ r.confidence }}</p>\n<h2>Score breakdown (click a header to sort)</h2>\n<table class="sortable"><thead><tr><th>Module</th><th>Status</th>\n<th>Points</th><th>Chart</th><th>Summary</th></tr></thead><tbody>\n{% for m in r.modules %}\n<tr><td>{{ m.name }}</td><td>{{ m.status }}</td><td>+{{ m.points }}</td>\n<td><div class="mbar"><div style="width:{{ m.points }}%"></div></div></td>\n<td>{{ m.summary }}</td></tr>\n{% endfor %}</tbody></table>\n<h2>Findings (click a header to sort)</h2>\n<table class="sortable"><thead><tr><th>Pts</th><th>Severity</th>\n<th>Confidence</th><th>Finding</th></tr></thead><tbody>\n{% for m in r.modules %}{% for f in m.findings %}\n<tr><td>+{{ f.points }}</td><td>{{ f.severity|upper }}</td>\n<td>{{ f.confidence }}</td>\n<td><details><summary><b>{{ f.title }}</b> ({{ m.name }})</summary>\n<p>{{ f.explanation }}\n{% if f.evidence %}<br><small>Evidence: {{ f.evidence }}</small>{% endif %}\n{% if f.recommendation %}<br><i>Advice: {{ f.recommendation }}</i>{% endif %}\n</p></details></td></tr>\n{% endfor %}{% endfor %}</tbody></table>\n</div>\n{% endfor %}\n<p class="warn">{{ disclaimer }}</p>\n<script>\ndocument.querySelectorAll("table.sortable").forEach(function(table){\n  table.querySelectorAll("th").forEach(function(th, index){\n    th.addEventListener("click", function(){\n      var rows = Array.from(table.tBodies[0].rows);\n      var numeric = index === 0 || th.textContent.trim() === "Points";\n      rows.sort(function(a, b){\n        var x = a.cells[index].textContent.trim();\n        var y = b.cells[index].textContent.trim();\n        if (numeric) {\n          return (parseFloat(y.replace("+","")) || 0) -\n                 (parseFloat(x.replace("+","")) || 0);\n        }\n        return x.localeCompare(y);\n      });\n      rows.forEach(function(row){ table.tBodies[0].appendChild(row); });\n    });\n  });\n});\n</script>\n</body></html>\n'


def _template_text() -> str:
    candidates = [
        Path.cwd() / "templates" / "report.html.j2",
        Path(__file__).resolve().parent.parent / "templates"
        / "report.html.j2",
    ]
    for candidate in candidates:
        try:
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8")
        except OSError:
            continue
    return _EMBEDDED_TEMPLATE


def render_html(results: List[ScanResult]) -> str:
    payload = [r.to_dict() for r in results]
    try:
        from jinja2 import Environment

        env = Environment(autoescape=True)
        template = env.from_string(_template_text())
        return template.render(results=payload, disclaimer=DISCLAIMER)
    except Exception:
        # Jinja2 missing/broken: fall back to the plain report in <pre>.
        import html

        return ("<!DOCTYPE html><html><head><meta charset='utf-8'>"
                "<title>RUGSHIELD Report - DARK IBRAHIM</title></head>"
                "<body style='background:#0a0e0a;color:#d7e0d7'>"
                "<pre>%s</pre></body></html>"
                % html.escape(render_plain(results)))


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------

def render_markdown(results: List[ScanResult]) -> str:
    lines = ["# RUGSHIELD Pro v3.0.6 - Rug-Pull Risk Report", "",
             "Author: **DARK IBRAHIM** | GitHub: darkibrahim193-tech | "
             "Telegram: @Hunter_1B4H14 | License: MIT", ""]
    for result in results:
        lines += [
            "## %s (%s)" % (result.address, result.chain), "",
            "- **Risk score:** %d/100 (%s)" % (result.score, result.level),
            "- **Coverage:** %d%%" % result.coverage_percent,
            "- **Confidence:** %s" % result.confidence,
            "- **Scanned:** %s%s" % (
                result.scanned_at,
                " (cached)" if result.from_cache else ""), "",
            "### Score breakdown", "",
            "| Module | Status | Points | Summary |",
            "|---|---|---:|---|",
        ]
        for module in result.modules:
            summary = module.summary.replace("|", "\\|")
            lines.append("| %s | %s | +%d | %s |"
                         % (module.name, module.status, module.points,
                            summary))
        lines += ["", "### Findings", "",
                  "| Points | Severity | Confidence | Finding |",
                  "|---:|---|---|---|"]
        for finding in result.findings:
            detail = "**%s** - %s" % (
                finding.title.replace("|", "\\|"),
                finding.explanation.replace("|", "\\|"))
            if finding.evidence:
                detail += "<br>Evidence: %s" % finding.evidence.replace(
                    "|", "\\|")
            if finding.recommendation:
                detail += "<br>Advice: %s" % finding.recommendation.replace(
                    "|", "\\|")
            lines.append("| +%d | %s | %s | %s |"
                         % (finding.points, finding.severity.upper(),
                            finding.confidence, detail))
        lines.append("")
    lines += ["> " + DISCLAIMER, ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------
# SARIF 2.1.0 (for CI / code-scanning tools)
# --------------------------------------------------------------------------

def render_sarif(results: List[ScanResult]) -> str:
    from .weights import slugify

    rules = {}
    sarif_results = []
    for result in results:
        for finding in result.findings:
            if finding.points <= 0:
                continue
            rule_id = finding.weight_key or slugify(finding.title)
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.explanation},
                    "help": {"text": finding.recommendation
                             or finding.explanation},
                    "properties": {"module": finding.module,
                                   "severity": finding.severity},
                }
            level = ("error" if finding.points >= 12 else
                     "warning" if finding.points >= 6 else "note")
            sarif_results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": "%s (+%d points, confidence: %s) %s"
                                    % (finding.title, finding.points,
                                       finding.confidence,
                                       finding.explanation)},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": "%s/%s" % (result.chain,
                                              result.address)},
                    },
                    "logicalLocations": [{
                        "name": result.address,
                        "kind": "contract",
                    }],
                }],
                "properties": {
                    "points": finding.points,
                    "evidence": finding.evidence,
                    "riskScore": result.score,
                    "riskLevel": result.level,
                },
            })
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "RUGSHIELD Pro",
                "version": "3.0.6",
                "informationUri":
                    "https://github.com/darkibrahim193-tech",
                "rules": list(rules.values()),
            }},
            "results": sarif_results,
        }],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# PDF (optional extra: reportlab from requirements-extra.txt)
# --------------------------------------------------------------------------

def render_pdf(results: List[ScanResult], output_path: str) -> str:
    """Write a PDF report. Raises RuntimeError honestly when the
    optional reportlab library is not installed."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (Paragraph, SimpleDocTemplate,
                                        Spacer, Table, TableStyle)
    except ImportError:
        raise RuntimeError(
            "PDF output needs the optional reportlab library: "
            "pip install -r requirements-extra.txt")

    styles = getSampleStyleSheet()
    story = [Paragraph("RUGSHIELD Pro v3.0.6", styles["Title"]),
             Paragraph("Smart Contract Rug-Pull Detector - "
                       "Author: DARK IBRAHIM", styles["Normal"]),
             Spacer(1, 6 * mm)]
    for result in results:
        story.append(Paragraph(
            "%s (%s)" % (result.address, result.chain), styles["Heading2"]))
        story.append(Paragraph(
            "Risk score: <b>%d/100 (%s)</b> | Coverage: %d%% | "
            "Confidence: %s | Scanned: %s"
            % (result.score, result.level, result.coverage_percent,
               result.confidence, result.scanned_at), styles["Normal"]))
        story.append(Spacer(1, 3 * mm))
        rows = [["Module", "Status", "Points", "Summary"]]
        for module in result.modules:
            rows.append([module.name, module.status,
                         "+%d" % module.points, module.summary])
        table = Table(rows, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12351a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(table)
        story.append(Spacer(1, 3 * mm))
        for finding in result.findings:
            story.append(Paragraph(
                "<b>[+%d] %s</b> (%s, confidence: %s)<br/>%s<br/>"
                "<i>Evidence: %s</i><br/><i>Advice: %s</i>"
                % (finding.points,
                   _xml_escape(finding.title),
                   finding.severity.upper(), finding.confidence,
                   _xml_escape(finding.explanation),
                   _xml_escape(finding.evidence),
                   _xml_escape(finding.recommendation)),
                styles["Normal"]))
            story.append(Spacer(1, 2 * mm))
    story.append(Paragraph(_xml_escape(DISCLAIMER), styles["Normal"]))
    document = SimpleDocTemplate(output_path, pagesize=A4)
    document.build(story)
    return output_path


def _xml_escape(text: str) -> str:
    return (text or "").replace("&", "&amp;").replace("<", "&lt;") \
        .replace(">", "&gt;")
