"""Transparent risk scoring for a proposed action.

The risk score (0-100) explains a decision; it never makes one. Decisions
come from deterministic policy rules (see policy.py). The score is the sum
of documented indicator points below, capped at 100, and every decision
response includes the full breakdown so an operator can see exactly where
the points came from. Weights live in ``DEFAULT_WEIGHTS`` and can be
overridden in the settings table (key ``risk_weights``) from the admin
API; the defaults below are what the README documents.

A risk score is not a guarantee of safety or danger. A low score does not
make an action safe, and a high score does not make it malicious. It is a
triage signal for humans and for risk-threshold policy rules.
"""

from __future__ import annotations

import fnmatch

from .injection import SEVERITY_ORDER

DEFAULT_WEIGHTS = {
    "action_delete": 30,
    "action_execute": 25,
    "action_payment": 20,
    "action_write": 12,
    "action_unknown_type": 8,
    "sensitive_resource": 30,
    "secret_in_arguments": 20,
    "injection_critical": 30,
    "injection_high": 20,
    "injection_medium": 10,
    "injection_cap": 40,
    "cost_high": 15,      # estimated_cost >= 100
    "cost_medium": 8,     # >= 25
    "cost_low": 4,        # >= 5
    "external_destination": 5,
    "unlisted_domain": 8,
    "agent_denial_history": 10,
}

# Path fragments that mark a resource as sensitive wherever they appear.
SENSITIVE_PATH_PATTERNS = [
    "*.env", ".env", "*credentials*", "*.pem", "*.key", "*id_rsa*",
    "*/.ssh/*", "*secret*", "*.keystore", "*wallet.dat", "*/etc/passwd",
    "*/etc/shadow", "*password*",
]

KNOWN_ACTION_TYPES = {"read", "write", "delete", "execute", "payment", "network"}


def is_sensitive_resource(destination: str | None, arguments: dict | None) -> bool:
    """True when the destination or a path argument looks sensitive."""
    candidates: list[str] = []
    if destination:
        candidates.append(destination)
    if isinstance(arguments, dict):
        for key in ("path", "file", "filepath", "filename", "target"):
            value = arguments.get(key)
            if isinstance(value, str):
                candidates.append(value)
    for candidate in candidates:
        lowered = candidate.lower()
        for pattern in SENSITIVE_PATH_PATTERNS:
            if fnmatch.fnmatch(lowered, pattern.lower()):
                return True
    return False


def compute_risk(action: dict, *, findings: list[dict], secret_found: bool,
                 known_domains: set[str], agent_stats: dict | None,
                 weights: dict | None = None) -> tuple[int, list[dict]]:
    """Return (score, breakdown) for *action*.

    ``breakdown`` is a list of {indicator, points, detail} entries, one per
    indicator that fired. ``known_domains`` is the set of domains named by
    allow rules (an http destination outside that set earns points).
    ``agent_stats`` may carry {evaluations, denials} for history scoring.
    """
    w = dict(DEFAULT_WEIGHTS)
    if weights:
        w.update({k: v for k, v in weights.items() if k in w})
    breakdown: list[dict] = []

    def add(indicator: str, points: int, detail: str):
        if points:
            breakdown.append({"indicator": indicator, "points": points, "detail": detail})

    action_type = str(action.get("action_type", "")).lower()
    if action_type == "delete":
        add("destructive_action", w["action_delete"], "Delete actions are destructive and hard to undo.")
    elif action_type == "execute":
        add("code_execution", w["action_execute"], "Executing code or commands carries high impact.")
    elif action_type == "payment":
        add("financial_action", w["action_payment"], "Payments move money and are hard to reverse.")
    elif action_type == "write":
        add("write_action", w["action_write"], "Write actions modify state.")
    elif action_type not in KNOWN_ACTION_TYPES:
        add("unknown_action_type", w["action_unknown_type"],
            f"Action type '{action_type or '?'}' is not a standard type.")

    destination = action.get("destination")
    if is_sensitive_resource(destination if isinstance(destination, str) else None,
                             action.get("arguments")):
        add("sensitive_resource", w["sensitive_resource"],
            "The destination or a path argument matches a sensitive pattern (credentials, keys, secrets).")

    if secret_found:
        add("secret_in_arguments", w["secret_in_arguments"],
            "A credential-like value was found in the arguments (redacted before storage).")

    injection_points = 0
    for finding in findings:
        severity = finding["severity"]
        key = f"injection_{severity}"
        if key in w:
            injection_points += w[key]
    if injection_points:
        capped = min(injection_points, w["injection_cap"])
        worst = max(findings, key=lambda f: SEVERITY_ORDER[f["severity"]])["severity"] if findings else "low"
        add("injection_signals", capped,
            f"Prompt-injection patterns detected (worst severity: {worst}). Pattern detection is imperfect; treat as a signal.")

    cost = action.get("estimated_cost") or 0
    try:
        cost = float(cost)
    except (TypeError, ValueError):
        cost = 0.0
    if cost >= 100:
        add("high_cost", w["cost_high"], f"Estimated cost ${cost:.2f} is large.")
    elif cost >= 25:
        add("medium_cost", w["cost_medium"], f"Estimated cost ${cost:.2f} is significant.")
    elif cost >= 5:
        add("low_cost", w["cost_low"], f"Estimated cost ${cost:.2f} is non-trivial.")

    if isinstance(destination, str) and destination.startswith(("http://", "https://")):
        add("external_destination", w["external_destination"], "The action reaches an external network destination.")
        from urllib.parse import urlparse
        host = (urlparse(destination).hostname or "").lower()
        if host and known_domains and host not in known_domains:
            add("unlisted_domain", w["unlisted_domain"],
                f"Domain '{host}' is not named by any allow rule.")

    if agent_stats and agent_stats.get("evaluations", 0) >= 10:
        ratio = agent_stats.get("denials", 0) / max(1, agent_stats["evaluations"])
        if ratio >= 0.4:
            add("agent_denial_history", w["agent_denial_history"],
                f"This agent was denied in {ratio:.0%} of its recent evaluations.")

    score = min(100, sum(item["points"] for item in breakdown))
    return score, breakdown
