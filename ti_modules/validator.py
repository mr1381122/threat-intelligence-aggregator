"""Strict IOC validation rules."""

from __future__ import annotations

import ipaddress


def is_public_ip(value: str) -> bool:
    """
    Validate an IP address and reject unsafe internal ranges.

    ipaddress.is_global excludes private RFC 1918 ranges, loopback, link-local,
    multicast, reserved, unspecified, and other non-public addresses.
    """

    try:
        ip_obj = ipaddress.ip_address(value)
    except ValueError:
        return False

    return ip_obj.is_global
