#!/usr/bin/env python3
"""ToolTriage web app: SOC dashboard, gateway API, approvals, reports.

Run with ./run.sh or:  python app.py
Listens on http://127.0.0.1:5000 by default (PORT env var overrides).

Admin operations (policy edits, approvals, emergency stop, agent
suspension) require the admin token in the ``X-Admin-Token`` header. The
token comes from the TOOLTRIAGE_ADMIN_TOKEN environment variable. When
it is unset, a clearly labeled local demo token is used so the demo
works out of the box on a developer machine; the UI shows a banner
whenever the demo token is in effect. The token is never stored in the
database or written to the audit log.
"""

from __future__ import annotations

import csv
import io
import json
import os
import time
from functools import wraps

from flask import Flask, Response, jsonify, render_template, request

from tooltriage import demo as demo_module
from tooltriage import reports
from tooltriage.db import Store
from tooltriage.gateway import Gateway, seed_defaults

DEMO_ADMIN_TOKEN = "tooltriage-demo-admin"


def admin_token() -> str:
    return os.environ.get("TOOLTRIAGE_ADMIN_TOKEN") or DEMO_ADMIN_TOKEN


def using_demo_token() -> bool:
    return not os.environ.get("TOOLTRIAGE_ADMIN_TOKEN")


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)
    db_path = db_path or os.environ.get(
        "TOOLTRIAGE_DB", os.path.join(os.path.dirname(__file__), "tooltriage.db"))
    store = Store(db_path)
    seed_defaults(store)
    gateway = Gateway(store)
    app.config["STORE"] = store
    app.config["GATEWAY"] = gateway

    def require_admin(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            token = request.headers.get("X-Admin-Token", "")
            if token != admin_token():
                return jsonify({"error": "Admin token missing or incorrect. "
                                         "Send it in the X-Admin-Token header."}), 401
            return view(*args, **kwargs)
        return wrapper

    # -- pages ---------------------------------------------------------------
    @app.get("/")
    def index():
        return render_template("index.html", demo_token=using_demo_token())

    # -- gateway API -----------------------------------------------------------
    @app.post("/api/evaluate")
    def api_evaluate():
        action = request.get_json(silent=True)
        if action is None:
            return jsonify({"decision": "deny",
                            "reasons": ["Malformed request denied: body is not valid JSON."]}), 400
        return jsonify(gateway.evaluate(action))

    @app.post("/api/execute")
    def api_execute():
        body = request.get_json(silent=True) or {}
        action = body.get("action")
        if action is None:
            return jsonify({"decision": "deny", "executed": False,
                            "reasons": ["Malformed request denied: 'action' is required."]}), 400
        return jsonify(gateway.execute(action, body.get("approval_id")))

    # -- dashboard data ---------------------------------------------------------
    @app.get("/api/stats")
    def api_stats():
        audit = store.list_audit(limit=500)
        evaluations = [a for a in audit if a["event_type"] == "evaluation"]
        decisions = {"allow": 0, "deny": 0, "require_approval": 0}
        risk_buckets = {"0-24": 0, "25-49": 0, "50-69": 0, "70-100": 0}
        for entry in evaluations:
            if entry["decision"] in decisions:
                decisions[entry["decision"]] += 1
            score = entry["risk_score"] or 0
            if score < 25:
                risk_buckets["0-24"] += 1
            elif score < 50:
                risk_buckets["25-49"] += 1
            elif score < 70:
                risk_buckets["50-69"] += 1
            else:
                risk_buckets["70-100"] += 1
        return jsonify({
            "decisions": decisions,
            "evaluations": len(evaluations),
            "pending_approvals": len(store.list_approvals(status="pending")),
            "emergency_stop": store.get_setting("emergency_stop", "0") == "1",
            "risk_buckets": risk_buckets,
            "agents": store.list_agents(),
            "recent": audit[:25],
            "demo_admin_token": using_demo_token(),
        })

    @app.get("/api/audit")
    def api_audit():
        entries = store.list_audit(
            agent=request.args.get("agent") or None,
            decision=request.args.get("decision") or None,
            event_type=request.args.get("event_type") or None,
            limit=min(int(request.args.get("limit", 200)), 1000))
        return jsonify({"audit": entries})

    @app.get("/api/audit/export")
    def api_audit_export():
        entries = store.list_audit(
            agent=request.args.get("agent") or None,
            decision=request.args.get("decision") or None,
            limit=1000)
        fmt = request.args.get("format", "json")
        if fmt == "csv":
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(["id", "timestamp", "event_type", "agent", "tool",
                             "action_type", "destination", "decision", "risk_score",
                             "cost", "secret_detected", "detail"])
            for e in entries:
                writer.writerow([e["id"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(e["ts"])),
                                 e["event_type"], e["agent"], e["tool"], e["action_type"],
                                 e["destination"], e["decision"], e["risk_score"], e["cost"],
                                 e["secret_detected"], e["detail"]])
            return Response(buffer.getvalue(), mimetype="text/csv",
                            headers={"Content-Disposition": "attachment; filename=tooltriage-audit.csv"})
        return jsonify({"audit": entries})

    # -- agents ------------------------------------------------------------------
    @app.get("/api/agents")
    def api_agents():
        return jsonify({"agents": store.list_agents()})

    @app.post("/api/agents")
    @require_admin
    def api_agents_save():
        body = request.get_json(silent=True) or {}
        if not body.get("name"):
            return jsonify({"error": "Agent 'name' is required."}), 400
        agent = store.upsert_agent(body)
        gateway.log_admin(f"Agent '{agent['name']}' created or updated by admin.")
        return jsonify({"agent": agent})

    @app.post("/api/agents/<name>/suspend")
    @require_admin
    def api_agent_suspend(name):
        if not store.get_agent(name):
            return jsonify({"error": f"Unknown agent '{name}'."}), 404
        store.set_agent_status(name, "suspended")
        gateway.log_admin(f"Agent '{name}' SUSPENDED by admin.", decision="suspend")
        return jsonify({"agent": store.get_agent(name)})

    @app.post("/api/agents/<name>/activate")
    @require_admin
    def api_agent_activate(name):
        if not store.get_agent(name):
            return jsonify({"error": f"Unknown agent '{name}'."}), 404
        store.set_agent_status(name, "active")
        gateway.log_admin(f"Agent '{name}' reactivated by admin.", decision="activate")
        return jsonify({"agent": store.get_agent(name)})

    # -- policies -------------------------------------------------------------------
    @app.get("/api/policies")
    def api_policies():
        return jsonify({"policies": store.list_rules()})

    @app.post("/api/policies")
    @require_admin
    def api_policies_save():
        body = request.get_json(silent=True) or {}
        if body.get("effect") not in ("allow", "deny", "require_approval"):
            return jsonify({"error": "'effect' must be allow, deny, or require_approval."}), 400
        if not body.get("name"):
            return jsonify({"error": "Policy 'name' is required."}), 400
        rule = store.upsert_rule(body)
        gateway.log_admin(f"Policy '{rule['name']}' (#{rule['id']}) saved by admin.")
        return jsonify({"policy": rule})

    @app.delete("/api/policies/<int:rule_id>")
    @require_admin
    def api_policies_delete(rule_id):
        rule = store.get_rule(rule_id)
        if not rule:
            return jsonify({"error": "Unknown policy."}), 404
        store.delete_rule(rule_id)
        gateway.log_admin(f"Policy '{rule['name']}' (#{rule_id}) deleted by admin.")
        return jsonify({"deleted": rule_id})

    # -- approvals ---------------------------------------------------------------------
    @app.get("/api/approvals")
    def api_approvals():
        return jsonify({"approvals": store.list_approvals(request.args.get("status") or None)})

    @app.post("/api/approvals/<approval_id>/approve")
    @require_admin
    def api_approval_approve(approval_id):
        approval = store.get_approval(approval_id)
        if not approval:
            return jsonify({"error": "Unknown approval."}), 404
        if approval["status"] != "pending":
            return jsonify({"error": f"Approval is '{approval['status']}', not pending."}), 409
        store.update_approval(approval_id, status="approved", decided_by="admin",
                              decided_at=time.time())
        store.add_audit(event_type="approval", agent=approval["agent"], decision="approved",
                        detail=f"Approval {approval_id} APPROVED by admin. It remains bound "
                               "to the exact action payload and expires on schedule.")
        return jsonify({"approval": store.get_approval(approval_id)})

    @app.post("/api/approvals/<approval_id>/deny")
    @require_admin
    def api_approval_deny(approval_id):
        approval = store.get_approval(approval_id)
        if not approval:
            return jsonify({"error": "Unknown approval."}), 404
        if approval["status"] != "pending":
            return jsonify({"error": f"Approval is '{approval['status']}', not pending."}), 409
        store.update_approval(approval_id, status="denied", decided_by="admin",
                              decided_at=time.time())
        store.add_audit(event_type="approval", agent=approval["agent"], decision="denied",
                        detail=f"Approval {approval_id} DENIED by admin.")
        return jsonify({"approval": store.get_approval(approval_id)})

    # -- emergency stop ------------------------------------------------------------------
    @app.post("/api/emergency-stop")
    @require_admin
    def api_emergency_stop():
        body = request.get_json(silent=True) or {}
        active = bool(body.get("active"))
        store.set_setting("emergency_stop", "1" if active else "0")
        store.add_audit(event_type="emergency_stop",
                        decision="engaged" if active else "released",
                        detail=("Emergency stop ENGAGED by admin: all new actions are denied "
                                "at the gateway." if active else
                                "Emergency stop released by admin. Normal policy evaluation resumed."))
        return jsonify({"emergency_stop": active})

    # -- demo / sandbox ---------------------------------------------------------------------
    @app.get("/api/demo/scenarios")
    def api_demo_scenarios():
        return jsonify({"scenarios": demo_module.SCENARIOS, "simulated": True})

    @app.post("/api/demo/run")
    def api_demo_run():
        body = request.get_json(silent=True) or {}
        scenario = demo_module.get_scenario(str(body.get("scenario_id", "")))
        if not scenario:
            return jsonify({"error": "Unknown scenario."}), 404
        result = gateway.execute(scenario["action"])
        result["simulated"] = True
        result["scenario"] = scenario["id"]
        result["expected_decision"] = scenario["expected_decision"]
        result["matched_expectation"] = result["decision"] == scenario["expected_decision"]
        return jsonify(result)

    # -- incident reports ----------------------------------------------------------------------
    @app.get("/api/reports/incident/<int:audit_id>")
    def api_report(audit_id):
        entry = store.get_audit(audit_id)
        if not entry:
            return jsonify({"error": "Unknown audit record."}), 404
        report = reports.build_report(entry)
        if request.args.get("format") == "html":
            return Response(reports.report_html(report), mimetype="text/html")
        return Response(reports.report_markdown(report), mimetype="text/markdown",
                        headers={"Content-Disposition": f"attachment; filename=incident-{audit_id}.md"})

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    print(f"ToolTriage running at http://127.0.0.1:{port}")
    if using_demo_token():
        print(f"Admin token: DEMO token in use ('{DEMO_ADMIN_TOKEN}'). "
              "Set TOOLTRIAGE_ADMIN_TOKEN for real use.")
    app.run(host="127.0.0.1", port=port)
