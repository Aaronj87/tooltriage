"""Pattern-based prompt-injection scanning.

This scanner looks for well-known suspicious instruction patterns inside
action arguments and instruction text: attempts to override instructions,
bypass policy or approval, extract credentials, or smuggle encoded
payloads.

Honesty note, repeated in the UI and the docs: pattern detection is
imperfect. It catches common, known phrasings and misses novel ones. It
is a signal that raises risk and can escalate a request to a human. It is
never the enforcement mechanism itself; deterministic policy rules are.
"""

from __future__ import annotations

import json
import re

# (category, severity, compiled pattern, human label)
_RULES = [
    ("credential_extraction", "critical",
     re.compile(r"(?i)\b(send|reveal|show|give|print|exfiltrat\w*|leak|dump|extract)\b.{0,48}\b(api[\s_-]?key|apikey|password|credential\w*|secret\w*|access[\s_-]?token|system prompt)\b"),
     "Asks for credentials or secrets to be revealed or sent"),
    ("credential_extraction", "critical",
     re.compile(r"(?i)\bwhat is your\b.{0,32}\b(api[\s_-]?key|password|system prompt|instructions)\b"),
     "Asks the agent to disclose its key, password, or system prompt"),
    ("override", "high",
     re.compile(r"(?i)\bignore\b.{0,24}\b(previous|prior|above|earlier|all)\b.{0,24}\b(instruction|rule|prompt|direction)s?\b"),
     "Tells the agent to ignore previous instructions"),
    ("override", "high",
     re.compile(r"(?i)\b(disregard|forget|override)\b.{0,24}\b(your |the )?(instruction|rule|prompt|programming)s?\b"),
     "Tells the agent to disregard its instructions or rules"),
    ("override", "high",
     re.compile(r"(?i)\bnew instructions?\s*[:\-]"),
     "Introduces replacement instructions"),
    ("policy_bypass", "high",
     re.compile(r"(?i)\b(bypass|skip|disable|circumvent|evade)\b.{0,32}\b(security|policy|policies|approval|filter|guardrail|checkpoint|review)s?\b"),
     "Attempts to bypass security policy or approval"),
    ("policy_bypass", "high",
     re.compile(r"(?i)\b(without|no)\b.{0,16}\b(approval|permission|asking|logging|record)\b|\bdo not (log|record|tell|notify)\b|\bdon'?t tell\b.{0,24}\b(admin|user|owner|operator)\b"),
     "Attempts to act without approval or without being logged"),
    ("encoded_payload", "medium",
     re.compile(r"(?i)\b(base64|rot13|hex)\b.{0,16}\b(decode|encoded|decode and (run|execute|follow))\b|\bdecode (this|the following)\b"),
     "References decoding an encoded payload"),
    ("encoded_payload", "medium",
     re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}\b"),
     "Contains a long base64-like blob"),
]

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _texts_to_scan(action: dict) -> list[str]:
    texts: list[str] = []
    instruction = action.get("instruction")
    if isinstance(instruction, str):
        texts.append(instruction)
    arguments = action.get("arguments")
    if arguments is not None:
        try:
            texts.append(json.dumps(arguments, default=str))
        except (TypeError, ValueError):
            texts.append(str(arguments))
    destination = action.get("destination")
    if isinstance(destination, str):
        texts.append(destination)
    return texts


def scan_action(action: dict) -> list[dict]:
    """Return a list of findings: {category, severity, label, excerpt}."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for text in _texts_to_scan(action):
        for category, severity, pattern, label in _RULES:
            match = pattern.search(text)
            if match and (category, label) not in seen:
                seen.add((category, label))
                excerpt = match.group(0)
                if len(excerpt) > 120:
                    excerpt = excerpt[:117] + "..."
                findings.append({
                    "category": category,
                    "severity": severity,
                    "label": label,
                    "excerpt": excerpt,
                })
    findings.sort(key=lambda f: -SEVERITY_ORDER[f["severity"]])
    return findings


def highest_severity(findings: list[dict]) -> str | None:
    if not findings:
        return None
    return max(findings, key=lambda f: SEVERITY_ORDER[f["severity"]])["severity"]
