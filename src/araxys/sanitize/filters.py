"""Sanitization filters for SQL injection and XSS detection.

These filters analyze string values within request payloads and
either block or clean them depending on configuration.
"""


from __future__ import annotations

import html
import re
from typing import Any

import bleach  # type: ignore
import structlog

from araxys.core.exceptions import SanitizationError
from araxys.sanitize.patterns import SQLI_PATTERNS, XSS_PATTERNS

logger = structlog.get_logger("araxys.sanitize")


def detect_sqli(value: str) -> str | None:
    """Check a string for SQL injection patterns.

    Uses ``SqlInjectionAnalyzer`` (sqlparse-based) when available;
    falls back to regex patterns from ``patterns.py`` otherwise.

    When the sqlparse-based analyzer is available and runs to completion
    (even with zero findings), its verdict is authoritative — the regex
    fallback is NOT consulted.  This eliminates false positives on text
    that merely *contains* SQL keywords but isn't actual SQL.

    Returns the description of the matched pattern, or None if clean.
    """
    # Try sqlparse-based analyzer first for accurate token-level findings.
    try:
        from araxys.sanitize.sqlparser import SqlInjectionAnalyzer

        analyzer = SqlInjectionAnalyzer()
        findings = analyzer.analyze(value)
        if findings:
            return findings[0].description
    except ImportError:
        pass  # sqlparse not installed — use regex only
    else:
        # sqlparse ran clean. Supplement it with the tautology/boolean
        # patterns it historically missed, without re-introducing the
        # plain-text keyword false positives it was designed to avoid.
        for pattern, description in SQLI_PATTERNS:
            if description in (
                "Boolean tautology detected",
                "Quoted tautology detected",
            ) and pattern.search(value):
                return description
        return None

    # Fallback when sqlparse is unavailable: legacy regex patterns
    for pattern, description in SQLI_PATTERNS:
        if pattern.search(value):
            return description
    return None


_ENTITY_XSS_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"javascript\s*:", re.IGNORECASE), "JavaScript URI"),
    (re.compile(r"vbscript\s*:", re.IGNORECASE), "VBScript URI"),
    (
        re.compile(r"data\s*:\s*(?:text/html|image/svg\+xml)", re.IGNORECASE),
        "Data URI with active content",
    ),
    (re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE), "Event handler attribute"),
]


def detect_xss(value: str) -> str | None:
    """Check a string for XSS attack patterns.

    Returns the description of the matched pattern, or None if clean.
    HTML entities are decoded before checking URI schemes / handlers so
    ``&#106;avascript:`` is caught while harmless escaped prose like
    ``&lt;script&gt;`` is still treated as text.
    """
    for pattern, description in XSS_PATTERNS:
        if pattern.search(value):
            return description
    decoded = html.unescape(value)
    if decoded != value:
        for pattern, description in _ENTITY_XSS_PATTERNS:
            if pattern.search(decoded):
                return description
    return None


def strip_xss(value: str) -> str:
    """Remove XSS payloads from a string using bleach.

    Strips ALL tags and attributes — returns plain text.
    """
    return bleach.clean(value, tags=[], attributes={}, strip=True)  # type: ignore


_MARKUP_HINT = re.compile(r"<|&#?\w+;")


def sanitize_value(
    value: str,
    *,
    block_sqli: bool = True,
    strip_xss_content: bool = True,
) -> str:
    """Sanitize a single string value.

    Parameters
    ----------
    value:
        The string to sanitize.
    block_sqli:
        If True, raise on SQL injection detection.
    strip_xss_content:
        If True, strip XSS payloads from the value.

    Returns
    -------
    The sanitized string.

    Raises
    ------
    SanitizationError
        If SQL injection is detected (SQLi is always blocked, never stripped).
    """
    if block_sqli:
        sqli_match = detect_sqli(value)
        if sqli_match:
            logger.warning(
                "sanitize.sqli_detected",
                threat=sqli_match,
                preview=value[:100],
            )
            raise SanitizationError(
                threat_type=f"SQL Injection ({sqli_match})",
                value_preview=value[:100],
            )

    if strip_xss_content:
        xss_match = detect_xss(value)
        if xss_match:
            logger.warning(
                "sanitize.xss_detected",
                threat=xss_match,
                preview=value[:100],
            )
        # Always sanitize markup-looking strings, not only regex hits —
        # otherwise payloads that bypass the detector pass through raw.
        if xss_match or _MARKUP_HINT.search(value):
            value = strip_xss(value)

    return value


def sanitize_payload(
    data: dict | list | str | int | float | bool | None,  # type: ignore
    *,
    block_sqli: bool = True,
    strip_xss_content: bool = True,
    max_depth: int = 10,
    _current_depth: int = 0,
) -> dict | list | str | int | float | bool | None:  # type: ignore
    """Recursively sanitize a JSON payload.

    Walks through dicts and lists, sanitizing all string values.

    Parameters
    ----------
    data:
        The parsed JSON payload.
    block_sqli:
        Block SQL injection attempts.
    strip_xss_content:
        Strip XSS from string values.
    max_depth:
        Maximum recursion depth to prevent DoS via deeply nested payloads.

    Raises
    ------
    SanitizationError
        If SQL injection is detected or max depth is exceeded.
    """
    if _current_depth > max_depth:
        raise SanitizationError(
            threat_type="Excessive nesting depth",
            value_preview=f"Depth {_current_depth} exceeds max {max_depth}",
        )

    if isinstance(data, str):
        return sanitize_value(
            data, block_sqli=block_sqli, strip_xss_content=strip_xss_content
        )

    if isinstance(data, dict):
        sanitized_dict: dict[Any, Any] = {}
        for key, value in data.items():
            clean_key = key
            if isinstance(key, str):
                clean_key = sanitize_value(
                    key,
                    block_sqli=block_sqli,
                    strip_xss_content=strip_xss_content,
                )
            sanitized_dict[clean_key] = sanitize_payload(
                value,
                block_sqli=block_sqli,
                strip_xss_content=strip_xss_content,
                max_depth=max_depth,
                _current_depth=_current_depth + 1,
            )
        return sanitized_dict

    if isinstance(data, list):
        return [
            sanitize_payload(
                item,
                block_sqli=block_sqli,
                strip_xss_content=strip_xss_content,
                max_depth=max_depth,
                _current_depth=_current_depth + 1,
            )
            for item in data
        ]

    # int, float, bool, None — pass through
    return data
