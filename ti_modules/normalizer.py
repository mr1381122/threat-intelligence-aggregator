"""IOC normalization and feed parsing workflow."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Iterable

from ti_modules.extractor import extract_iocs
from ti_modules.models import Feed
from ti_modules.validator import is_public_ip


def current_utc_timestamp() -> str:
    """Return an ISO 8601 UTC timestamp with timezone information."""

    return datetime.now(timezone.utc).isoformat()


def normalize_indicator(value: str, ioc_type: str, source: str) -> dict[str, str] | None:
    """
    Convert an IOC into the required unified schema.

    The returned object contains exactly:
    {"value", "type", "source", "timestamp"}.
    """

    if ioc_type == "ip":
        if not is_public_ip(value):
            return None
        normalized_value = str(ipaddress.ip_address(value))
    elif ioc_type in {"domain", "md5", "sha256", "email", "url"}:
        normalized_value = value.lower()
    else:
        return None

    return {
        "value": normalized_value,
        "type": ioc_type,
        "source": source,
        "timestamp": current_utc_timestamp(),
    }


def parse_and_normalize_feeds(feeds: Iterable[Feed]) -> tuple[list[dict[str, str]], int]:
    """
    Extract and normalize every IOC from every feed.

    raw_entries_processed counts regex IOC candidates before IP validation and
    source-level de-duplication.
    """

    normalized_records: list[dict[str, str]] = []
    raw_entries_processed = 0
    seen_per_feed: set[tuple[str, str, str]] = set()

    for feed in feeds:
        extracted = extract_iocs(feed.raw_text)

        for ioc_type, values in extracted.items():
            raw_entries_processed += len(values)

            for value in values:
                record = normalize_indicator(value, ioc_type, feed.name)
                if record is None:
                    continue

                dedupe_key = (record["source"], record["type"], record["value"])
                if dedupe_key in seen_per_feed:
                    continue

                seen_per_feed.add(dedupe_key)
                normalized_records.append(record)

    return normalized_records, raw_entries_processed
