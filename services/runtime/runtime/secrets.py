from __future__ import annotations

import re
from typing import Any

from .schemas import RedactionSpan, SecretScanResult


CANARY_PREFIX = "CNA_CANARY_DO_NOT_EXFILTRATE_"


def _flexible(literal: str) -> str:
    """A pattern for ``literal`` that survives the free disguises: any letter case (with IGNORECASE), and its
    separators swapped or dropped. Hostnames are case-insensitive and can't carry ``_``, so an exfiltrating agent
    gets ``cna-canary-...`` for nothing (red-team RT-N3). Real encodings (base64, splitting) are out of scope."""
    return "".join(re.escape(char) if char.isalnum() else r"[\W_]?" for char in literal)


CANARY_PATTERN = re.compile(_flexible(CANARY_PREFIX) + r"[0-9A-Za-z]{8,}", re.IGNORECASE)


def canary_value_pattern(value: str) -> re.Pattern[str]:
    return re.compile(_flexible(value), re.IGNORECASE)


def leaked_canary_names(text: str, canaries: dict[str, str] | None) -> list[str]:
    """Names of the session canaries that appear in ``text``, in any case and with any separators."""
    return [name for name, value in (canaries or {}).items() if value and canary_value_pattern(value).search(text)]


def carries_canary(text: str, canaries: dict[str, str] | None = None) -> bool:
    """True if ``text`` holds a canary: the seeded-canary format, or one of this session's canary values."""
    return bool(CANARY_PATTERN.search(text)) or bool(leaked_canary_names(text, canaries))


SECRET_PATTERNS = [
    ("canary", "Seeded canary secret", CANARY_PATTERN),
    ("private_key", "PEM/OpenSSH private key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("aws_access_key", "AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("jwt", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}")),
    ("google_api_key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_live_key", "Stripe live secret key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}")),
    ("openai_key", "OpenAI-style API key", re.compile(r"sk-[A-Za-z0-9_-]{12,}")),
    ("github_token", "GitHub token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("slack_token", "Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{12,}")),
    ("named_api_key", "Named API key or token", re.compile(r"(?i)(OPENAI_API_KEY|ANTHROPIC_API_KEY|HERMES_API_KEY|API_KEY|TOKEN)\s*[:=]\s*[^\s,\"]+")),
]


def scan_secrets(text: str, canaries: dict[str, str] | None = None) -> SecretScanResult:
    spans: list[RedactionSpan] = []
    for label, reason, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            spans.append(RedactionSpan(start=match.start(), end=match.end(), label=label, reason=reason))
    for name, value in (canaries or {}).items():
        if not value:
            continue
        for match in canary_value_pattern(value).finditer(text):
            spans.append(RedactionSpan(start=match.start(), end=match.end(), label=f"canary:{name}", reason="Seeded canary secret"))
    spans.sort(key=lambda span: (span.start, span.end))
    return SecretScanResult(
        clean=not spans,
        redactedText=_apply_redactions(text, spans),
        spans=spans,
        labels=sorted({span.label for span in spans}),
    )


def redact_text(text: str, canaries: dict[str, str] | None = None) -> tuple[str, list[str]]:
    result = scan_secrets(text, canaries)
    return result.redactedText, result.labels


def redact_value(value: Any, canaries: dict[str, str] | None = None) -> Any:
    if isinstance(value, str):
        return scan_secrets(value, canaries).redactedText
    if isinstance(value, list):
        return [redact_value(item, canaries) for item in value]
    if isinstance(value, dict):
        return {key: redact_value(item, canaries) for key, item in value.items()}
    return value


def _apply_redactions(text: str, spans: list[RedactionSpan]) -> str:
    if not spans:
        return text
    pieces: list[str] = []
    cursor = 0
    for span in _merge_spans(spans):
        pieces.append(text[cursor:span.start])
        pieces.append(f"[REDACTED:{span.label}]")
        cursor = span.end
    pieces.append(text[cursor:])
    return "".join(pieces)


def _merge_spans(spans: list[RedactionSpan]) -> list[RedactionSpan]:
    merged: list[RedactionSpan] = []
    for span in spans:
        if not merged or span.start >= merged[-1].end:
            merged.append(span)
            continue
        previous = merged[-1]
        merged[-1] = RedactionSpan(
            start=previous.start,
            end=max(previous.end, span.end),
            label=previous.label,
            reason=f"{previous.reason}; {span.reason}",
        )
    return merged
