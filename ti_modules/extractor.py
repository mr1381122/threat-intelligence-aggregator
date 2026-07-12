"""IOC extraction from raw, unstructured threat feed text."""

from __future__ import annotations

from urllib.parse import urlparse

from ti_modules.patterns import IOC_PATTERNS


NON_PUBLIC_DOMAIN_SUFFIXES = {".local", ".localhost", ".internal", ".lan", ".corp", ".home"}


def clean_url(value: str) -> str:
    """Trim common trailing punctuation from URLs extracted from prose."""

    return value.rstrip(".,;:)]}\"'")


def clean_domain(value: str) -> str:
    """Normalize domains by lowercasing and stripping a trailing root dot."""

    return value.lower().rstrip(".")


def domain_from_url(value: str) -> str | None:
    """Return the hostname from a URL for DNS/domain blocklist correlation."""

    parsed = urlparse(value)
    if not parsed.hostname:
        return None
    return clean_domain(parsed.hostname)


def spans_overlap(left: tuple[int, int], right: tuple[int, int]) -> bool:
    """Return True when two regex match spans overlap."""

    return left[0] < right[1] and right[0] < left[1]


def is_public_domain_name(value: str) -> bool:
    """
    Apply lightweight domain hygiene checks.

    The regex catches syntactically valid domains. This extra check removes
    obvious internal namespaces such as lab.local.
    """

    domain = clean_domain(value)
    if any(domain.endswith(suffix) for suffix in NON_PUBLIC_DOMAIN_SUFFIXES):
        return False
    return "." in domain


def extract_iocs(raw_text: str) -> dict[str, set[str]]:
    """
    Extract IOC candidates from raw text using dedicated regex patterns.

    URL and email spans are protected so URL path fragments like update.exe are
    not accidentally treated as domains. URL and email hostnames are still added
    as domain IOCs because DNS/web filters often need them.
    """

    url_matches = list(IOC_PATTERNS["url"].finditer(raw_text))
    email_matches = list(IOC_PATTERNS["email"].finditer(raw_text))
    protected_spans = [match.span() for match in url_matches + email_matches]

    urls = {clean_url(match.group(0)).lower() for match in url_matches}
    emails = {match.group(0).lower() for match in email_matches}
    md5_hashes = {match.group(0).lower() for match in IOC_PATTERNS["md5"].finditer(raw_text)}
    sha256_hashes = {match.group(0).lower() for match in IOC_PATTERNS["sha256"].finditer(raw_text)}
    ipv4_addresses = {match.group(0) for match in IOC_PATTERNS["ipv4"].finditer(raw_text)}

    url_hosts = {host for url in urls if (host := domain_from_url(url))}
    email_domains = {email.rsplit("@", 1)[1] for email in emails}
    domains = {
        clean_domain(match.group(0))
        for match in IOC_PATTERNS["domain"].finditer(raw_text)
        if not any(spans_overlap(match.span(), span) for span in protected_spans)
    }
    domains |= url_hosts
    domains |= email_domains
    domains = {domain for domain in domains if is_public_domain_name(domain)}

    return {
        "ip": ipv4_addresses,
        "domain": domains,
        "url": urls,
        "md5": md5_hashes,
        "sha256": sha256_hashes,
        "email": emails,
    }
