"""ToolTriage: a security checkpoint for autonomous AI agents.

ToolTriage sits between AI agents and the tools they want to use. Every
proposed action is evaluated against deterministic security policies
before anything runs, and the decision is ALLOW, DENY, or
REQUIRE_APPROVAL, with the matched rules, a transparent risk breakdown,
and a full audit record.

The executor in this build is a stub by design: ToolTriage evaluates
and mediates; real tool execution belongs to the caller, on the other
side of the security boundary.
"""

__version__ = "0.1.0"
