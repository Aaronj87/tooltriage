"""The deterministic policy engine.

A rule is a set of conditions plus an effect (``allow``, ``deny``, or
``require_approval``). Every condition present in a rule must match for
the rule to match (logical AND). Supported condition keys:

- ``agent``: exact agent name, or ``"*"``
- ``tool``: exact tool name, or ``"*"``
- ``action_type``: a string or list of strings (``read``, ``write``,
  ``delete``, ``execute``, ``payment``, ``network``)
- ``destination_domain``: list of hostnames; matches when the
  destination URL's host is in the list
- ``destination_pattern``: glob matched against the destination string
- ``path_pattern``: list of globs matched against the destination and any
  path-like argument (``path``, ``file``, ``filepath``, ``filename``,
  ``target``)
- ``path_inside_workspace``: true matches when the action's path resolves
  inside the configured workspace root
- ``path_outside_workspace``: true matches when it resolves outside
- ``argument_pattern``: regular expression searched in the JSON dump of
  the arguments
- ``min_cost`` / ``max_cost``: estimated cost thresholds (USD)
- ``risk_min``: matches when the computed risk score is >= the value
- ``min_injection_severity``: ``low`` | ``medium`` | ``high`` |
  ``critical``; matches when the worst injection finding is at least
  that severe

Decision semantics (also in the README; the tests pin them):

1. Any matching ``deny`` rule -> DENY. Deny always wins.
2. Else any matching ``require_approval`` rule -> REQUIRE_APPROVAL.
3. Else any matching ``allow`` rule -> ALLOW.
4. Else DENY (default deny: nothing is allowed unless a rule allows it).

Within one effect tier, the lowest ``priority`` number is cited as the
primary reason. Priority never lets an allow outrank a deny.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
from urllib.parse import urlparse

from .injection import SEVERITY_ORDER

EFFECT_TIERS = {"deny": 0, "require_approval": 1, "allow": 2}
PATH_ARGUMENT_KEYS = ("path", "file", "filepath", "filename", "target")


def action_paths(action: dict) -> list[str]:
    paths: list[str] = []
    destination = action.get("destination")
    if isinstance(destination, str) and destination:
        paths.append(destination)
    arguments = action.get("arguments")
    if isinstance(arguments, dict):
        for key in PATH_ARGUMENT_KEYS:
            value = arguments.get(key)
            if isinstance(value, str) and value:
                paths.append(value)
    return paths


def _path_within(path: str, root: str) -> bool:
    normalized = os.path.normpath(path)
    normalized_root = os.path.normpath(root)
    return normalized == normalized_root or normalized.startswith(normalized_root + os.sep)


def rule_matches(rule: dict, action: dict, *, risk_score: int,
                 worst_injection: str | None, workspace_root: str) -> bool:
    conditions = rule.get("conditions") or {}

    agent_cond = conditions.get("agent")
    if agent_cond and agent_cond != "*" and agent_cond != action.get("agent"):
        return False

    tool_cond = conditions.get("tool")
    if tool_cond and tool_cond != "*" and tool_cond != action.get("tool"):
        return False

    type_cond = conditions.get("action_type")
    if type_cond:
        allowed_types = type_cond if isinstance(type_cond, list) else [type_cond]
        if str(action.get("action_type", "")).lower() not in [str(t).lower() for t in allowed_types]:
            return False

    domains = conditions.get("destination_domain")
    if domains:
        destination = action.get("destination") or ""
        host = ""
        if isinstance(destination, str) and destination.startswith(("http://", "https://")):
            host = (urlparse(destination).hostname or "").lower()
        if host not in [str(d).lower() for d in domains]:
            return False

    dest_pattern = conditions.get("destination_pattern")
    if dest_pattern:
        destination = action.get("destination") or ""
        if not fnmatch.fnmatch(str(destination), str(dest_pattern)):
            return False

    path_patterns = conditions.get("path_pattern")
    if path_patterns:
        patterns = path_patterns if isinstance(path_patterns, list) else [path_patterns]
        paths = action_paths(action)
        if not any(fnmatch.fnmatch(p, pat) for p in paths for pat in patterns):
            return False

    if conditions.get("path_inside_workspace") or conditions.get("path_outside_workspace"):
        paths = [p for p in action_paths(action) if not p.startswith(("http://", "https://"))]
        if not paths:
            return False
        inside = all(_path_within(p, workspace_root) for p in paths)
        if conditions.get("path_inside_workspace") and not inside:
            return False
        if conditions.get("path_outside_workspace") and inside:
            return False

    arg_pattern = conditions.get("argument_pattern")
    if arg_pattern:
        try:
            haystack = json.dumps(action.get("arguments") or {}, default=str)
        except (TypeError, ValueError):
            haystack = str(action.get("arguments"))
        if not re.search(str(arg_pattern), haystack):
            return False

    cost = action.get("estimated_cost") or 0
    try:
        cost = float(cost)
    except (TypeError, ValueError):
        cost = 0.0
    if conditions.get("min_cost") is not None and cost < float(conditions["min_cost"]):
        return False
    if conditions.get("max_cost") is not None and cost > float(conditions["max_cost"]):
        return False

    if conditions.get("risk_min") is not None and risk_score < int(conditions["risk_min"]):
        return False

    min_severity = conditions.get("min_injection_severity")
    if min_severity:
        if worst_injection is None:
            return False
        if SEVERITY_ORDER[worst_injection] < SEVERITY_ORDER[str(min_severity)]:
            return False

    return True


def decide(matched_rules: list[dict]) -> tuple[str, dict | None]:
    """Apply the documented precedence to the matched rules.

    Returns (decision, primary_rule) where decision is one of
    ``allow``, ``deny``, ``require_approval``. With no matched rules the
    decision is the default: deny.
    """
    if not matched_rules:
        return "deny", None
    ordered = sorted(matched_rules,
                     key=lambda r: (EFFECT_TIERS[r["effect"]], r.get("priority", 100), r["id"]))
    primary = ordered[0]
    return primary["effect"], primary


def known_domains(rules: list[dict]) -> set[str]:
    """Domains named by any allow rule (used by the risk scorer)."""
    domains: set[str] = set()
    for rule in rules:
        if rule.get("effect") == "allow":
            for domain in (rule.get("conditions") or {}).get("destination_domain") or []:
                domains.add(str(domain).lower())
    return domains
