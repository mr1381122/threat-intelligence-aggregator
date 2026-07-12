"""Shared data models for the Threat Intelligence Aggregator."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Feed:
    """A single named threat feed containing raw, unstructured text."""

    name: str
    raw_text: str
