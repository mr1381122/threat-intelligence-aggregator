"""Regex patterns used to extract Indicators of Compromise."""

from __future__ import annotations

import re


IOC_PATTERNS = {
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
    ),
    "domain": re.compile(
        r"\b(?!(?:\d{1,3}\.){3}\d{1,3}\b)"
        r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}\b"
    ),
    "url": re.compile(
        r"\bhttps?://(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}"
        r"(?::\d{2,5})?(?:/[^\s\"'<>]*)?"
    ),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "email": re.compile(
        r"\b[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@"
        r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,63}\b"
    ),
}
