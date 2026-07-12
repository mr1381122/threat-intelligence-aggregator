"""Blocklist, parsed IOC, correlation, and final report export logic."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable


OUTPUT_DIR = Path("outputs")


def actionable_indicators(correlated: Iterable[dict[str, object]]) -> list[dict[str, object]]:
    """Keep only Medium and High severity IOCs for defensive controls."""

    return [item for item in correlated if item["severity"] in {"Medium", "High"}]


def build_parsed_ioc_index(correlated: Iterable[dict[str, object]]) -> dict[str, list[str]]:
    """Build a clean parsed IOC list grouped by security control type."""

    parsed = {
        "ips": [],
        "domains": [],
        "urls": [],
        "hashes": [],
        "emails": [],
    }

    for item in correlated:
        value = str(item["value"])
        ioc_type = str(item["type"])

        if ioc_type == "ip":
            parsed["ips"].append(value)
        elif ioc_type == "domain":
            parsed["domains"].append(value)
        elif ioc_type == "url":
            parsed["urls"].append(value)
        elif ioc_type in {"md5", "sha256"}:
            parsed["hashes"].append(value)
        elif ioc_type == "email":
            parsed["emails"].append(value)

    return {key: sorted(set(values)) for key, values in parsed.items()}


def build_final_report(
    correlated: list[dict[str, object]],
    block_counts: dict[str, int],
) -> dict[str, object]:
    """Build the structured final TI report used by docs and exports."""

    repeated = [item for item in correlated if int(item["total_feed_count"]) >= 2]
    high_risk_ips = [
        item
        for item in correlated
        if item["type"] == "ip" and int(item["total_feed_count"]) >= 5
    ]
    malicious_domains = [
        str(item["value"])
        for item in correlated
        if item["type"] == "domain" and item["severity"] in {"Medium", "High"}
    ]
    repeated_hashes = [
        item
        for item in correlated
        if item["type"] in {"md5", "sha256"} and int(item["total_feed_count"]) >= 2
    ]

    return {
        "summary": {
            "unique_indicators": len(correlated),
            "repeated_indicators": len(repeated),
            "high_severity": sum(1 for item in correlated if item["severity"] == "High"),
            "medium_severity": sum(1 for item in correlated if item["severity"] == "Medium"),
            "low_severity": sum(1 for item in correlated if item["severity"] == "Low"),
            "block_counts": block_counts,
        },
        "high_risk_ips_5_plus_feeds": high_risk_ips,
        "consolidated_malicious_domains": sorted(malicious_domains),
        "hashes_flagged_across_multiple_sources": repeated_hashes,
        "all_repeated_indicators": repeated,
    }


def write_text_report(report: dict[str, object], output_dir: Path) -> None:
    """Write a readable final TI report for quick terminal review."""

    summary = report["summary"]
    lines = [
        "Threat Intelligence Aggregator - Final TI Report",
        "=" * 58,
        f"Unique indicators discovered: {summary['unique_indicators']}",
        f"Repeated indicators: {summary['repeated_indicators']}",
        f"High severity: {summary['high_severity']}",
        f"Medium severity: {summary['medium_severity']}",
        f"Low severity tracked only: {summary['low_severity']}",
        "",
        "High-risk IPs appearing in 5+ feeds:",
    ]

    high_risk_ips = report["high_risk_ips_5_plus_feeds"]
    if high_risk_ips:
        for item in high_risk_ips:
            sources = ", ".join(item["sources"])
            lines.append(f"- {item['value']} ({item['total_feed_count']} feeds): {sources}")
    else:
        lines.append("- None found in this run.")

    lines.extend(["", "Consolidated malicious domain list:"])
    for domain in report["consolidated_malicious_domains"]:
        lines.append(f"- {domain}")

    lines.extend(["", "Hashes flagged across multiple TI sources:"])
    repeated_hashes = report["hashes_flagged_across_multiple_sources"]
    if repeated_hashes:
        for item in repeated_hashes:
            lines.append(f"- {item['value']} ({item['total_feed_count']} feeds, {item['severity']})")
    else:
        lines.append("- None found in this run.")

    block_counts = summary["block_counts"]
    lines.extend(
        [
            "",
            "Deployment blocklist counts:",
            f"- Firewall IPs: {block_counts['ip']}",
            f"- DNS/Web domains: {block_counts['domain']}",
            f"- EDR/AV hashes: {block_counts['hash']}",
            f"- Proxy URLs: {block_counts['url']}",
        ]
    )

    (output_dir / "final_ti_report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def export_blocklists(correlated: list[dict[str, object]], output_dir: Path = OUTPUT_DIR) -> dict[str, int]:
    """
    Export the master JSON database and severity-filtered blocklists.

    Low severity indicators remain in normalized_ioc_db.json for tracking, but
    they are excluded from operational blocklists.
    """

    output_dir.mkdir(parents=True, exist_ok=True)

    actionable = actionable_indicators(correlated)
    blocklists = {
        "ip": output_dir / "blocklist_ip.txt",
        "domain": output_dir / "blocklist_domain.txt",
        "hash": output_dir / "blocklist_hash.txt",
        "url": output_dir / "blocklist_url.txt",
    }

    control_values = {
        "ip": sorted(item["value"] for item in actionable if item["type"] == "ip"),
        "domain": sorted(item["value"] for item in actionable if item["type"] == "domain"),
        "hash": sorted(
            item["value"]
            for item in actionable
            if item["type"] in {"md5", "sha256"}
        ),
        "url": sorted(item["value"] for item in actionable if item["type"] == "url"),
    }

    for control, path in blocklists.items():
        values = [str(value) for value in control_values[control]]
        path.write_text("\n".join(values) + "\n", encoding="utf-8")

    master_db_path = output_dir / "normalized_ioc_db.json"
    master_db_path.write_text(json.dumps(correlated, indent=2), encoding="utf-8")

    parsed_iocs_path = output_dir / "parsed_iocs_by_type.json"
    parsed_iocs_path.write_text(
        json.dumps(build_parsed_ioc_index(correlated), indent=2),
        encoding="utf-8",
    )

    correlation_path = output_dir / "correlation_results_repeated_iocs.json"
    repeated_indicators = [item for item in correlated if int(item["total_feed_count"]) >= 2]
    correlation_path.write_text(json.dumps(repeated_indicators, indent=2), encoding="utf-8")

    block_counts = {control: len(values) for control, values in control_values.items()}
    final_report = build_final_report(correlated, block_counts)
    (output_dir / "final_ti_report.json").write_text(
        json.dumps(final_report, indent=2),
        encoding="utf-8",
    )
    write_text_report(final_report, output_dir)

    return block_counts
