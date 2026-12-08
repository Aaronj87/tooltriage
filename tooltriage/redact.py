"""Secret redaction for agent-supplied content.

Everything an agent sends to the gateway is untrusted, and arguments often
contain credentials by accident or by attack. Before any action payload is
written to the audit log, shown in the UI, or exported, it passes through
:func:`redact_value`, which replaces credential-looking values with
``[REDACTED]``.

Two mechanisms, both deterministic:

1. Key-name based: any dict key whose name looks like a credential holder
   (``api_key``, ``token``, ``password``, ``authorization``, ...) has its
   value replaced wholesale.
2. Pattern based: well-known token shapes found anywhere in a string
   (OpenAI-style ``sk-...`` keys, AWS access keys, GitHub tokens, Slack
   tokens, JWTs, ``Bearer ...`` headers, PEM private key blocks).

Redaction is a safety net, not a guarantee: novel secret formats will not
match. The threat model (docs/THREAT_MODEL.md) says this plainly.
"""

from __future__ import annotations

import copy
import re

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_PARTS = (
    "api_key", "apikey", "api-key", "secret", "token", "password",
    "passwd", "pwd", "authorization", "auth_token", "access_key",
    "private_key", "client_secret", "session_key", "cookie",
    "credential", "bearer",
)

_PATTERNS = [
    # OpenAI / Anthropic style keys
    re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{16,}\b"),
    # AWS access key id
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # GitHub tokens
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    # Slack tokens
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    # JWT
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    # Bearer header value
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}"),
    # PEM private key blocks
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL),
    # Generic "key = value" / "key: value" assignments inside free text
    re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[:=]\s*\S+"),
]


def _key_is_sensitive(key: object) -> bool:
    if not isinstance(key, str):
        return False
    lowered = key.lower()
    return any(part in lowered for part in _SENSITIVE_KEY_PARTS)


def redact_text(text: str) -> tuple[str, bool]:
    """Redact credential patterns in a string. Returns (text, changed)."""
    changed = False
    out = text
    for pattern in _PATTERNS:
        new = pattern.sub(REDACTED, out)
        if new != out:
            changed = True
            out = new
    return out, changed


def redact_value(value):
    """Deep-copy *value* with secrets redacted.

    Returns ``(redacted_value, found_secret)`` where ``found_secret`` is
    True when anything was replaced anywhere in the structure.
    """
    found = False

    def walk(node, key_sensitive=False):
        nonlocal found
        if key_sensitive:
            found = True
            return REDACTED
        if isinstance(node, dict):
            return {k: walk(v, _key_is_sensitive(k)) for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [walk(item) for item in node]
        if isinstance(node, str):
            new, changed = redact_text(node)
            if changed:
                found = True
            return new
        return node

    return walk(copy.deepcopy(value)), found


def contains_secret(value) -> bool:
    """True when *value* contains anything the redactor would replace."""
    _, found = redact_value(value)
    return found
