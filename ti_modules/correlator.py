"""Rule-based IOC correlation and severity assignment."""

from __future__ import annotations

from collections import defaultdict
from typing import Iterable


def severity_from_feed_count(feed_count: int) -> str:
    """Assign severity from distinct source count."""

    if feed_count >= 3:
        return "High"
    if feed_count == 2:
        return "Medium"
    return "Low"


def correlate_indicators(records: Iterable[dict[str, str]]) -> list[dict[str, object]]:
    """
    Correlate normalized IOCs across feeds.

    Correlation is keyed by IOC type and value. The number of unique sources
    determines the total_feed_count and severity.
    """

    grouped: dict[tuple[str, str], set[str]] = defaultdict(set)

    for record in records:
        grouped[(record["type"], record["value"])].add(record["source"])

    correlated: list[dict[str, object]] = []
    for (ioc_type, value), sources in grouped.items():
        sorted_sources = sorted(sources)
        feed_count = len(sorted_sources)
        correlated.append(
            {
                "value": value,
                "type": ioc_type,
                "sources": sorted_sources,
                "total_feed_count": feed_count,
                "severity": severity_from_feed_count(feed_count),
            }
        )

    return sorted(correlated, key=lambda item: (str(item["type"]), str(item["value"])))
