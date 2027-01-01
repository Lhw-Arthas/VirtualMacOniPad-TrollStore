#!/usr/bin/env python3
"""Render a bounded diagnostic summary from the stages that completed."""
import html
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import re


def read_text(logs, name):
    try:
        return (logs / name).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def read_json(logs, name):
    try:
        value = json.loads(read_text(logs, name + ".json"))
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def stage_times(logs):
    result = {}
    for line in read_text(logs, "stages.tsv").splitlines():
        fields = line.split("\t")
        if len(fields) not in (3, 5) or not fields[1].isdigit():
            continue
        stage, stamp, event = fields[:3]
        row = result.setdefault(stage, {})
        row[event] = datetime.fromtimestamp(int(stamp), timezone.utc).strftime("%H:%M:%S")
        if event == "end" and len(fields) == 5:
            row["seconds"], row["status"] = fields[3:]
    return result


def failure_detail(logs, stage):
    lines = read_text(logs, stage + ".log").splitlines()
    selected = [line for line in lines if re.search(
        r"error:|failed for |audit failed|invalid |missing |mismatch|failed at line",
        line, re.I)]
    text = "\n".join((selected or lines[-4:])[:4])
    text = re.sub(r"https?://\S+", "[URL]", text)
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return html.escape(text[:2400]) or "See the corresponding Actions step log."


def summarize(logs, outcomes, run):
    first = next((stage for stage, state in outcomes.items()
                  if state in ("failure", "cancelled")), None)
    lines = ["## VirtualMac 16GB", "",
             f"Diagnostics `tipa-diagnostics-{run}`", ""]
    if first:
        lines.extend([f"**First unsuccessful stage** `{first}` ({outcomes[first]})", "",
                      "<pre>" + failure_detail(logs, first) + "</pre>", ""])
    elif outcomes.get("archive") == "success":
        lines.extend(["Verified `VirtualMac-16GB.tipa` for conditional upload.",
                      "Publication also requires successful diagnostics upload.", ""])
    else:
        lines.extend(["No verified archive is available.", ""])

    products = read_json(logs, "product-audit")
    inputs = read_json(logs, "inputs")
    archive = read_json(logs, "archive")
    if products:
        lines.append(f"- Inspected {len(products.get('products', {}))}/13 products and "
                     f"{len(products.get('destinations', {}))}/14 app paths, "
                     f"{len(products.get('errors', []))} errors.")
    if outcomes.get("guest") == "success":
        lines.append("- Verified 46 GuestTools files, including both Gamepad files.")
    if inputs:
        lines.append(f"- Found {inputs.get('found', '?')}/73 inputs, "
                     f"{len(inputs.get('missing', []))} missing.")
    for name, label in (("sign", "Signed"), ("entitlements", "Audited")):
        report = read_json(logs, name)
        if report:
            lines.append(f"- {label} {report.get('completed', '?')}/27 Mach-O files.")
    if outcomes.get("audit") == "success":
        lines.append("- Checked 66 entitlement values across six processes.")
    if archive:
        lines.append(f"- ZIP members {archive.get('members', '?')}, links "
                     f"{archive.get('links', '?')}, CRC {archive.get('crc', '?')}.")
        if archive.get("sha256"):
            lines.append(f"- SHA-256 `{archive['sha256']}`")

    records = stage_times(logs)
    lines.extend(["", "| Stage | Outcome | Start UTC | End UTC | Seconds | Result |",
                  "|---|---|---|---|---:|---|"])
    for stage, outcome in outcomes.items():
        row = records.get(stage, {})
        values = [stage, outcome] + [row.get(key, "—")
                                     for key in ("start", "end", "seconds", "status")]
        lines.append("| " + " | ".join(values) + " |")
    return "\n".join(lines) + "\n"


def main():
    logs = Path(os.environ["LOGS"])
    raw = os.environ.get("OUTCOMES", "")
    outcomes = {}
    for line in raw.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            outcomes[key] = value
    run = os.environ.get("GITHUB_RUN_ID", "unknown") + "-" + os.environ.get(
        "GITHUB_RUN_ATTEMPT", "unknown")
    (logs / "summary.md").write_text(summarize(logs, outcomes, run), encoding="utf-8")


if __name__ == "__main__":
    main()
