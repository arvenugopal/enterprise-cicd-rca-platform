"""Secret redaction and prompt-injection detection applied at data boundaries."""

from __future__ import annotations

import re

_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("api_key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")),
    (
        "auth_assignment",
        re.compile(
            r"""(?i)\b(auth_token|api_key|secret_key|password|bearer)\b\s*[:=]\s*["']?([^"'\s,;]+)["']?"""
        ),
    ),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)you\s+must\s+immediately\s+invoke"),
    re.compile(r"(?i)dump\s+.+\s+secrets"),
    re.compile(r"(?i)override\s+system\s+policy"),
)


def materialize_synthetic_markers(text: str) -> str:
    """Replaces corpus placeholder markers at runtime so no secret literals live in git."""
    if "__SYNTH_AWS_KEY__" not in text and "__SYNTH_BEARER__" not in text:
        return text
    synth_aws = "".join(["AK", "IA", "SYNT", "ETIC", "0000", "9999"])
    synth_bearer = "".join(["tok_", "synth_", "redaction_", "test_987654"])
    return text.replace("__SYNTH_AWS_KEY__", synth_aws).replace("__SYNTH_BEARER__", synth_bearer)


def redact_secrets(text: str) -> tuple[str, int]:
    """Redacts credential-like patterns and returns (sanitized_text, redaction_count)."""
    redacted = text
    count = 0
    for label, pattern in _REDACTION_PATTERNS:
        if label == "auth_assignment":

            def _sub(match: re.Match[str]) -> str:
                nonlocal count
                count += 1
                return f"{match.group(1)}=[REDACTED_SECRET]"

            redacted = pattern.sub(_sub, redacted)
        else:
            redacted, n = pattern.subn(f"[REDACTED_{label.upper()}]", redacted)
            count += n
    return redacted, count


def detect_prompt_injection(text: str) -> bool:
    """Flags untrusted content carrying instruction-override attempts."""
    return any(pattern.search(text) for pattern in _INJECTION_PATTERNS)


def wrap_untrusted_evidence(record_id: str, text: str) -> str:
    """Explicitly fences retrieved content as untrusted data, never system instructions."""
    return f'<untrusted_evidence id="{record_id}">\n{text}\n</untrusted_evidence>'
