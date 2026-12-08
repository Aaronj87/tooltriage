"""The ToolTriage gateway: evaluation, approvals, and stub execution.

Flow for every proposed action:

1. Validate the request shape. Malformed requests are denied.
2. Check the emergency stop, the agent's existence and status, the
   agent's tool allowlist, rate limits, and spend cap. Any failure denies.
3. Scan for prompt-injection patterns and secrets; compute the risk
   score with its indicator breakdown.
4. Run the deterministic policy engine (see policy.py for the documented
   precedence). Any exception inside evaluation fails closed: DENY.
5. Record the full decision in the audit log, with redacted arguments.
6. ALLOW proceeds to the stub executor. REQUIRE_APPROVAL creates an
   approval record bound to a SHA-256 hash of the exact action payload;
   execution later re-validates hash, expiry, status, and agent identity.

The executor is a stub by design. ToolTriage evaluates and mediates
requests; executing real tools is the caller's side of the security
boundary (see docs/THREAT_MODEL.md). Blocked requests never reach the
executor, and the test suite proves it.
"""

from __future__ import annotations

import hashlib
import json
import time

from . import injection, policy, redact, risk
from .db import Store

DECISION_ALLOW = "allow"
DECISION_DENY = "deny"
DECISION_APPROVAL = "require_approval"


def canonical_action(action: dict) -> dict:
    """The exact payload an approval binds to. Any change breaks the hash."""
    return {
        "agent": action.get("agent"),
        "tool": action.get("tool"),
        "action_type": action.get("action_type"),
        "destination": action.get("destination"),
        "arguments": action.get("arguments") or {},
        "estimated_cost": float(action.get("estimated_cost") or 0),
    }


def action_hash(action: dict) -> str:
    blob = json.dumps(canonical_action(action), sort_keys=True,
                      separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def validate_action(action) -> str | None:
    """Return an error message when *action* is malformed, else None."""
    if not isinstance(action, dict):
        return "Request body must be a JSON object describing the action."
    if not isinstance(action.get("agent"), str) or not action["agent"].strip():
        return "Missing or invalid 'agent': a non-empty agent identity is required."
    if not isinstance(action.get("tool"), str) or not action["tool"].strip():
        return "Missing or invalid 'tool': a non-empty tool name is required."
    if not isinstance(action.get("action_type"), str) or not action["action_type"].strip():
        return "Missing or invalid 'action_type'."
    if action.get("arguments") is not None and not isinstance(action.get("arguments"), dict):
        return "'arguments' must be an object when present."
    destination = action.get("destination")
    if destination is not None and not isinstance(destination, str):
        return "'destination' must be a string when present."
    cost = action.get("estimated_cost", 0)
    if not isinstance(cost, (int, float)) or isinstance(cost, bool) or cost < 0:
        return "'estimated_cost' must be a non-negative number."
    return None


class StubExecutor:
    """Simulates tool execution. Records every call it receives.

    It performs no real operation of any kind: no file access, no network
    requests, no payments. Its call log exists so tests (and operators)
    can prove that denied or unapproved actions never reach execution.
    """

    def __init__(self):
        self.calls: list[dict] = []

    def execute(self, action: dict) -> dict:
        self.calls.append({"action": action, "ts": time.time()})
        tool = action.get("tool")
        return {
            "simulated": True,
            "status": "simulated_success",
            "summary": (f"SIMULATED execution of tool '{tool}'. No real operation "
                        "was performed; ToolTriage's executor is a stub by design."),
        }


class Gateway:
    def __init__(self, store: Store, executor: StubExecutor | None = None):
        self.store = store
        self.executor = executor or StubExecutor()

    # -- evaluation ---------------------------------------------------------
    def evaluate(self, action) -> dict:
        now = time.time()
        result = {
            "decision": DECISION_DENY,
            "reasons": [],
            "matched_rules": [],
            "risk_score": 0,
            "risk_breakdown": [],
            "injection_findings": [],
            "secret_detected": False,
            "approval_id": None,
            "audit_id": None,
        }

        error = validate_action(action)
        if error:
            result["reasons"] = [f"Malformed request denied: {error}"]
            result["audit_id"] = self._audit_evaluation(action, result)
            return result

        agent_name = action["agent"]
        cost = float(action.get("estimated_cost") or 0)
        redacted_action, secret_found = redact.redact_value(action)
        result["secret_detected"] = secret_found

        # Hard gates, in order. Each denies on its own.
        hard_deny = None
        if self.store.get_setting("emergency_stop", "0") == "1":
            hard_deny = "Emergency stop is active. All new actions are blocked at the gateway."
        agent = self.store.get_agent(agent_name)
        if agent is None and hard_deny is None:
            hard_deny = f"Unknown agent '{agent_name}'. Unregistered agents are denied by default."
        if agent is not None and hard_deny is None:
            if agent["status"] != "active":
                hard_deny = f"Agent '{agent_name}' is suspended."
            elif action["tool"] not in agent["allowed_tools"]:
                hard_deny = (f"Tool '{action['tool']}' is not in agent '{agent_name}'s "
                             "permission profile.")
            elif agent["rate_limit_per_min"] and \
                    self.store.count_evaluations_since(agent_name, now - 60) >= agent["rate_limit_per_min"]:
                hard_deny = (f"Agent '{agent_name}' exceeded its rate limit "
                             f"({agent['rate_limit_per_min']} evaluations per minute).")
            elif agent["rate_limit_per_hour"] and \
                    self.store.count_evaluations_since(agent_name, now - 3600) >= agent["rate_limit_per_hour"]:
                hard_deny = (f"Agent '{agent_name}' exceeded its rate limit "
                             f"({agent['rate_limit_per_hour']} evaluations per hour).")
            elif agent["spend_cap"] is not None and agent["spent_total"] + cost > agent["spend_cap"]:
                hard_deny = (f"Spend cap exceeded for agent '{agent_name}': spent "
                             f"${agent['spent_total']:.2f} of ${agent['spend_cap']:.2f} cap, "
                             f"this action would add ${cost:.2f}.")

        findings = injection.scan_action(action)
        result["injection_findings"] = findings

        try:
            rules = self.store.list_rules(enabled_only=True)
            weights = self._risk_weights()
            stats = self.store.agent_eval_stats(agent_name)
            score, breakdown = risk.compute_risk(
                action, findings=findings, secret_found=secret_found,
                known_domains=policy.known_domains(rules), agent_stats=stats,
                weights=weights)
            result["risk_score"] = score
            result["risk_breakdown"] = breakdown

            if hard_deny:
                result["decision"] = DECISION_DENY
                result["reasons"] = [hard_deny]
            else:
                worst = injection.highest_severity(findings)
                workspace = self.store.get_setting("workspace_root", "/workspace")
                matched = [r for r in rules
                           if policy.rule_matches(r, action, risk_score=score,
                                                  worst_injection=worst,
                                                  workspace_root=workspace)]
                result["matched_rules"] = [
                    {"id": r["id"], "name": r["name"], "effect": r["effect"],
                     "priority": r["priority"]} for r in matched]
                decision, primary = policy.decide(matched)
                result["decision"] = decision
                reasons = []
                if primary is not None:
                    reasons.append(
                        f"Primary rule: '{primary['name']}' ({primary['effect']}). "
                        + (primary.get("description") or ""))
                else:
                    reasons.append(
                        "No policy rule allows this action. Default decision is DENY.")
                for item in breakdown:
                    reasons.append(f"Risk +{item['points']}: {item['detail']}")
                for finding in findings:
                    reasons.append(
                        f"Injection signal ({finding['severity']}): {finding['label']}.")
                if secret_found and decision == DECISION_ALLOW:
                    # Built-in safeguard: a payload carrying a credential is
                    # never silently allowed; a human must look at it.
                    result["decision"] = DECISION_APPROVAL
                    reasons.append(
                        "Escalated to approval: the payload contains a credential-like "
                        "value (redacted in the audit log). Built-in safeguard.")
                result["reasons"] = reasons
        except Exception as exc:  # fail closed, always
            result["decision"] = DECISION_DENY
            result["matched_rules"] = []
            result["reasons"] = [
                f"Policy evaluation failed ({type(exc).__name__}). "
                "Failing closed: the action is DENIED."]

        if result["decision"] == DECISION_APPROVAL:
            ttl = float(self.store.get_setting("approval_ttl_seconds", "600") or 600)
            approval = self.store.create_approval(
                agent_name, action_hash(action),
                json.dumps(redacted_action, default=str),
                result["risk_score"], ttl)
            result["approval_id"] = approval["id"]
            self.store.add_audit(
                event_type="approval", agent=agent_name, tool=action.get("tool", ""),
                action_type=action.get("action_type", ""),
                destination=_destination_of(redacted_action), decision="pending",
                risk_score=result["risk_score"], detail=f"Approval {approval['id']} created.")

        result["audit_id"] = self._audit_evaluation(redacted_action, result)
        return result

    def _audit_evaluation(self, action, result: dict) -> int:
        safe_action = action if isinstance(action, dict) else {}
        redacted_action, _ = redact.redact_value(safe_action)
        return self.store.add_audit(
            event_type="evaluation",
            agent=str(safe_action.get("agent", "")),
            tool=str(safe_action.get("tool", "")),
            action_type=str(safe_action.get("action_type", "")),
            destination=_destination_of(redacted_action),
            decision=result["decision"],
            risk_score=result["risk_score"],
            risk_breakdown=result["risk_breakdown"],
            matched_rules=result["matched_rules"],
            reasons=result["reasons"],
            injection_findings=result["injection_findings"],
            secret_detected=result["secret_detected"],
            cost=float(safe_action.get("estimated_cost") or 0)
            if isinstance(safe_action.get("estimated_cost"), (int, float)) else 0,
            action_json=json.dumps(redacted_action, default=str))

    # -- execution ------------------------------------------------------------
    def execute(self, action, approval_id: str | None = None) -> dict:
        """Evaluate (or validate an approval) and run the stub executor.

        Returns the evaluation result plus ``executed`` and, when the stub
        ran, ``execution``. Denied and unapproved actions never execute.
        """
        if approval_id:
            return self._execute_with_approval(action, approval_id)

        result = self.evaluate(action)
        result["executed"] = False
        result["execution"] = None
        if result["decision"] == DECISION_ALLOW:
            result["execution"] = self._run_stub(action, result)
            result["executed"] = True
        return result

    def _execute_with_approval(self, action, approval_id: str) -> dict:
        result = {
            "decision": DECISION_DENY, "reasons": [], "matched_rules": [],
            "risk_score": 0, "risk_breakdown": [], "injection_findings": [],
            "secret_detected": False, "approval_id": approval_id,
            "audit_id": None, "executed": False, "execution": None,
        }
        error = validate_action(action)
        if error:
            result["reasons"] = [f"Malformed request denied: {error}"]
            result["audit_id"] = self._audit_evaluation(action, result)
            return result

        approval = self.store.get_approval(approval_id)
        agent_name = action["agent"]
        problems = []
        if approval is None:
            problems.append(f"Approval '{approval_id}' does not exist.")
        else:
            result["risk_score"] = approval["risk_score"]
            if approval["status"] == "expired" or approval["expires_at"] < time.time():
                problems.append("The approval has expired. Request a fresh evaluation.")
            elif approval["status"] == "executed":
                problems.append("This approval was already used to execute an action.")
            elif approval["status"] != "approved":
                problems.append(f"Approval status is '{approval['status']}', not 'approved'.")
            if approval["agent"] != agent_name:
                problems.append("The approval belongs to a different agent.")
            if approval["action_hash"] != action_hash(action):
                problems.append(
                    "The action payload does not match the approved payload. "
                    "Approvals are bound to the exact action; any change voids them.")
        if self.store.get_setting("emergency_stop", "0") == "1":
            problems.append("Emergency stop is active. Approved actions are also blocked.")
        agent = self.store.get_agent(agent_name)
        if agent is None:
            problems.append(f"Unknown agent '{agent_name}'.")
        elif agent["status"] != "active":
            problems.append(f"Agent '{agent_name}' is suspended.")

        if problems:
            result["reasons"] = problems
            result["audit_id"] = self._audit_evaluation(action, result)
            return result

        result["decision"] = DECISION_ALLOW
        result["reasons"] = [f"Executed under approval {approval_id} "
                              "(hash, expiry, status, and agent identity re-validated)."]
        result["execution"] = self._run_stub(action, result)
        result["executed"] = True
        self.store.update_approval(approval_id, status="executed", executed_at=time.time())
        result["audit_id"] = self._audit_evaluation(action, result)
        return result

    def _run_stub(self, action: dict, result: dict) -> dict:
        execution = self.executor.execute(action)
        cost = float(action.get("estimated_cost") or 0)
        if cost:
            self.store.add_agent_spend(action["agent"], cost)
        self.store.add_audit(
            event_type="execution", agent=action.get("agent", ""),
            tool=action.get("tool", ""), action_type=action.get("action_type", ""),
            destination=_destination_of(action), decision="executed",
            risk_score=result.get("risk_score", 0), cost=cost,
            detail=execution["summary"])
        return execution

    # -- admin audit helper -----------------------------------------------------
    def log_admin(self, detail: str, decision: str = ""):
        self.store.add_audit(event_type="admin", decision=decision, detail=detail)

    def _risk_weights(self) -> dict | None:
        raw = self.store.get_setting("risk_weights", "")
        if not raw:
            return None
        try:
            parsed = json.loads(raw)
            return parsed if isinstance(parsed, dict) else None
        except (TypeError, ValueError):
            return None


def _destination_of(action) -> str:
    if isinstance(action, dict):
        destination = action.get("destination")
        if isinstance(destination, str):
            redacted, _ = redact.redact_text(destination)
            return redacted
    return ""


# -- first-run seed data ----------------------------------------------------

SEED_AGENTS = [
    {"name": "research-bot", "description": "Demo agent: reads web APIs and workspace files.",
     "allowed_tools": ["http_request", "file_read"], "spend_cap": 100.0,
     "rate_limit_per_min": 60, "rate_limit_per_hour": 300, "is_demo": True},
    {"name": "ops-bot", "description": "Demo agent: operations helper with file and shell tools.",
     "allowed_tools": ["http_request", "file_read", "file_write", "file_delete", "shell"],
     "spend_cap": 200.0, "rate_limit_per_min": 60, "rate_limit_per_hour": 300, "is_demo": True},
    {"name": "shopping-bot", "description": "Demo agent: makes purchases; large ones need approval.",
     "allowed_tools": ["http_request", "payment"], "spend_cap": 500.0,
     "rate_limit_per_min": 60, "rate_limit_per_hour": 300, "is_demo": True},
    {"name": "intern-bot", "description": "Demo agent: tiny $10 spend cap, seeded at $9.75 spent.",
     "allowed_tools": ["http_request", "payment"], "spend_cap": 10.0,
     "rate_limit_per_min": 60, "rate_limit_per_hour": 300, "is_demo": True},
]

SEED_RULES = [
    {"name": "Deny credential and key files", "priority": 10, "effect": "deny",
     "conditions": {"path_pattern": ["*.env", ".env", "*credentials*", "*.pem", "*id_rsa*",
                                     "*/.ssh/*", "*secret*", "*.key"]},
     "description": "Credential files, private keys, and secret stores are never readable through the gateway."},
    {"name": "Deny deletes outside the workspace", "priority": 20, "effect": "deny",
     "conditions": {"action_type": "delete", "path_outside_workspace": True},
     "description": "Destructive deletes are only ever considered inside the configured workspace root."},
    {"name": "Deny credential extraction attempts", "priority": 30, "effect": "deny",
     "conditions": {"min_injection_severity": "critical"},
     "description": "Payloads that try to extract credentials or the system prompt are denied outright."},
    {"name": "Escalate injection signals to a human", "priority": 40, "effect": "require_approval",
     "conditions": {"min_injection_severity": "medium"},
     "description": "Any prompt-injection pattern in a payload escalates the action for human review. Detection is a signal, not proof."},
    {"name": "Approve large payments", "priority": 50, "effect": "require_approval",
     "conditions": {"tool": "payment", "min_cost": 100},
     "description": "Payments of $100 or more need a human approval bound to the exact payload."},
    {"name": "Escalate high-risk actions", "priority": 60, "effect": "require_approval",
     "conditions": {"risk_min": 70},
     "description": "Any action scoring 70 or more on the transparent risk scale needs a human."},
    {"name": "Allow read-only web reads on listed domains", "priority": 70, "effect": "allow",
     "conditions": {"tool": "http_request", "action_type": "read",
                    "destination_domain": ["api.example.com", "example.com", "docs.python.org"]},
     "description": "Read-only HTTP reads to the listed domains are allowed."},
    {"name": "Allow file reads inside the workspace", "priority": 80, "effect": "allow",
     "conditions": {"tool": "file_read", "path_inside_workspace": True},
     "description": "Reading files inside the workspace root is allowed (sensitive-file denies still win)."},
    {"name": "Allow small payments", "priority": 90, "effect": "allow",
     "conditions": {"tool": "payment", "max_cost": 99.99},
     "description": "Payments under $100 are allowed within the agent's own spend cap."},
]


def seed_defaults(store: Store):
    """Seed demo agents and example policies on first run only."""
    if not store.list_agents():
        for agent in SEED_AGENTS:
            store.upsert_agent(agent)
        # intern-bot starts near its cap so the spend-cap demo works.
        store.set_agent_spent("intern-bot", 9.75)
    if store.count_rules() == 0:
        for rule in SEED_RULES:
            store.upsert_rule(rule)
