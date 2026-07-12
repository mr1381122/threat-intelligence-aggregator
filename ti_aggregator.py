#!/usr/bin/env python3
"""
Threat Intelligence Aggregator runner.

This file intentionally stays small. Each major action lives in ti_modules/:
feed loading, IOC extraction, validation, normalization, correlation, export,
and reporting.
"""

from __future__ import annotations

from ti_modules.correlator import correlate_indicators
from ti_modules.exporter import export_blocklists
from ti_modules.feeds import load_mock_feeds
from ti_modules.normalizer import parse_and_normalize_feeds
from ti_modules.reporting import print_summary


def main() -> None:
    """Run the full TI aggregation workflow."""

    print("START")

    print("Load IOC Feeds")
    feeds = load_mock_feeds()

    print("Parse Indicators")
    print("Normalize & Validate Data")
    normalized_records, raw_entries_processed = parse_and_normalize_feeds(feeds)

    print("Correlation Engine (Cross-Feed Matching)")
    correlated = correlate_indicators(normalized_records)

    print("Generate Blocklists")
    print("Export Final TI Report")
    block_counts = export_blocklists(correlated)

    print("END")
    print_summary(raw_entries_processed, correlated, block_counts)


if __name__ == "__main__":
    main()
