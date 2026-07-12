"""Console reporting for executive summary metrics."""

from __future__ import annotations

from collections import defaultdict

from ti_modules.exporter import OUTPUT_DIR


def print_summary(
    raw_entries_processed: int,
    correlated: list[dict[str, object]],
    block_counts: dict[str, int],
) -> None:
    """Print a clear completion dashboard."""

    severity_counts = defaultdict(int)
    for item in correlated:
        severity_counts[str(item["severity"])] += 1

    print("\n" + "=" * 72)
    print("THREAT INTELLIGENCE AGGREGATOR - EXECUTIVE SUMMARY")
    print("=" * 72)
    print(f"Total raw IOC candidates processed : {raw_entries_processed}")
    print(f"Unique indicators discovered       : {len(correlated)}")
    print(f"High severity indicators           : {severity_counts['High']}")
    print(f"Medium severity indicators         : {severity_counts['Medium']}")
    print(f"Low severity indicators tracked    : {severity_counts['Low']}")
    print("-" * 72)
    print("High-priority blocks deployed by security control layer")
    print(f"Firewall IP blocklist              : {block_counts['ip']}")
    print(f"DNS/Web domain blocklist           : {block_counts['domain']}")
    print(f"EDR/AV hash blocklist              : {block_counts['hash']}")
    print(f"Proxy URL blocklist                : {block_counts['url']}")
    print("-" * 72)
    print(f"Master database exported to        : {OUTPUT_DIR / 'normalized_ioc_db.json'}")
    print("=" * 72 + "\n")
