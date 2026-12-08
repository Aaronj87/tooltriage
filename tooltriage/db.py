"""SQLite storage for ToolTriage.

One file, four kinds of records: agents, policy rules, approvals, and the
audit log, plus a small settings table. All access goes through this
module so the rest of the code never writes raw SQL inline.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    description TEXT DEFAULT '',
    allowed_tools TEXT DEFAULT '[]',
    spend_cap REAL,
    spent_total REAL NOT NULL DEFAULT 0,
    rate_limit_per_min INTEGER,
    rate_limit_per_hour INTEGER,
    status TEXT NOT NULL DEFAULT 'active',
    is_demo INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 100,
    enabled INTEGER NOT NULL DEFAULT 1,
    conditions TEXT NOT NULL DEFAULT '{}',
    effect TEXT NOT NULL,
    description TEXT DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    action_hash TEXT NOT NULL,
    action_json TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    decided_by TEXT,
    decided_at REAL,
    executed_at REAL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    event_type TEXT NOT NULL,
    agent TEXT DEFAULT '',
    tool TEXT DEFAULT '',
    action_type TEXT DEFAULT '',
    destination TEXT DEFAULT '',
    decision TEXT DEFAULT '',
    risk_score INTEGER,
    risk_breakdown TEXT DEFAULT '[]',
    matched_rules TEXT DEFAULT '[]',
    reasons TEXT DEFAULT '[]',
    injection_findings TEXT DEFAULT '[]',
    secret_detected INTEGER NOT NULL DEFAULT 0,
    cost REAL NOT NULL DEFAULT 0,
    action_json TEXT DEFAULT '',
    detail TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

DEFAULT_SETTINGS = {
    "emergency_stop": "0",
    "approval_ttl_seconds": "600",
    "workspace_root": "/workspace",
    "risk_weights": "",
}


class Store:
    """Thread-safe SQLite store (one connection, serialized by a lock)."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            for key, value in DEFAULT_SETTINGS.items():
                self._conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (key, value))
            self._conn.commit()

    # -- settings ---------------------------------------------------------
    def get_setting(self, key: str, default: str = "") -> str:
        with self._lock:
            row = self._conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str):
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))
            self._conn.commit()

    # -- agents -----------------------------------------------------------
    def upsert_agent(self, agent: dict) -> dict:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """INSERT INTO agents (name, description, allowed_tools, spend_cap,
                       rate_limit_per_min, rate_limit_per_hour, status, is_demo, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(name) DO UPDATE SET
                       description = excluded.description,
                       allowed_tools = excluded.allowed_tools,
                       spend_cap = excluded.spend_cap,
                       rate_limit_per_min = excluded.rate_limit_per_min,
                       rate_limit_per_hour = excluded.rate_limit_per_hour,
                       status = excluded.status""",
                (agent["name"], agent.get("description", ""),
                 json.dumps(agent.get("allowed_tools", [])),
                 agent.get("spend_cap"), agent.get("rate_limit_per_min"),
                 agent.get("rate_limit_per_hour"), agent.get("status", "active"),
                 1 if agent.get("is_demo") else 0, now))
            self._conn.commit()
        return self.get_agent(agent["name"])

    def get_agent(self, name: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM agents WHERE name = ?", (name,)).fetchone()
        return _agent_row(row) if row else None

    def list_agents(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM agents ORDER BY name").fetchall()
        return [_agent_row(r) for r in rows]

    def set_agent_status(self, name: str, status: str):
        with self._lock:
            self._conn.execute("UPDATE agents SET status = ? WHERE name = ?", (status, name))
            self._conn.commit()

    def add_agent_spend(self, name: str, amount: float):
        with self._lock:
            self._conn.execute(
                "UPDATE agents SET spent_total = spent_total + ? WHERE name = ?", (amount, name))
            self._conn.commit()

    def set_agent_spent(self, name: str, amount: float):
        with self._lock:
            self._conn.execute(
                "UPDATE agents SET spent_total = ? WHERE name = ?", (amount, name))
            self._conn.commit()

    # -- rules ------------------------------------------------------------
    def upsert_rule(self, rule: dict) -> dict:
        now = time.time()
        with self._lock:
            if rule.get("id"):
                self._conn.execute(
                    """UPDATE rules SET name = ?, priority = ?, enabled = ?, conditions = ?,
                       effect = ?, description = ?, updated_at = ? WHERE id = ?""",
                    (rule["name"], rule.get("priority", 100), 1 if rule.get("enabled", True) else 0,
                     json.dumps(rule.get("conditions", {})), rule["effect"],
                     rule.get("description", ""), now, rule["id"]))
                rule_id = rule["id"]
            else:
                cursor = self._conn.execute(
                    """INSERT INTO rules (name, priority, enabled, conditions, effect,
                       description, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (rule["name"], rule.get("priority", 100), 1 if rule.get("enabled", True) else 0,
                     json.dumps(rule.get("conditions", {})), rule["effect"],
                     rule.get("description", ""), now, now))
                rule_id = cursor.lastrowid
            self._conn.commit()
        return self.get_rule(rule_id)

    def get_rule(self, rule_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM rules WHERE id = ?", (rule_id,)).fetchone()
        return _rule_row(row) if row else None

    def list_rules(self, enabled_only: bool = False) -> list[dict]:
        query = "SELECT * FROM rules"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY priority ASC, id ASC"
        with self._lock:
            rows = self._conn.execute(query).fetchall()
        return [_rule_row(r) for r in rows]

    def delete_rule(self, rule_id: int):
        with self._lock:
            self._conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
            self._conn.commit()

    def count_rules(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) AS c FROM rules").fetchone()["c"]

    # -- approvals ----------------------------------------------------------
    def create_approval(self, agent: str, action_hash: str, action_json: str,
                        risk_score: int, ttl_seconds: float) -> dict:
        approval_id = uuid.uuid4().hex
        now = time.time()
        with self._lock:
            self._conn.execute(
                """INSERT INTO approvals (id, agent, action_hash, action_json, risk_score,
                       status, created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (approval_id, agent, action_hash, action_json, risk_score, now, now + ttl_seconds))
            self._conn.commit()
        return self.get_approval(approval_id)

    def get_approval(self, approval_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if not row:
            return None
        approval = dict(row)
        if approval["status"] == "pending" and approval["expires_at"] < time.time():
            self.update_approval(approval_id, status="expired")
            approval["status"] = "expired"
        return approval

    def update_approval(self, approval_id: str, **fields):
        if not fields:
            return
        assignments = ", ".join(f"{key} = ?" for key in fields)
        with self._lock:
            self._conn.execute(
                f"UPDATE approvals SET {assignments} WHERE id = ?",
                (*fields.values(), approval_id))
            self._conn.commit()

    def list_approvals(self, status: str | None = None) -> list[dict]:
        query = "SELECT * FROM approvals"
        params: tuple = ()
        if status:
            query += " WHERE status = ?"
            params = (status,)
        query += " ORDER BY created_at DESC LIMIT 200"
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        out = []
        for row in rows:
            approval = dict(row)
            if approval["status"] == "pending" and approval["expires_at"] < time.time():
                approval["status"] = "expired"
            out.append(approval)
        return out

    # -- audit --------------------------------------------------------------
    def add_audit(self, **entry) -> int:
        with self._lock:
            cursor = self._conn.execute(
                """INSERT INTO audit (ts, event_type, agent, tool, action_type, destination,
                       decision, risk_score, risk_breakdown, matched_rules, reasons,
                       injection_findings, secret_detected, cost, action_json, detail)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (entry.get("ts", time.time()), entry.get("event_type", ""),
                 entry.get("agent", ""), entry.get("tool", ""), entry.get("action_type", ""),
                 entry.get("destination", ""), entry.get("decision", ""),
                 entry.get("risk_score"), json.dumps(entry.get("risk_breakdown", [])),
                 json.dumps(entry.get("matched_rules", [])), json.dumps(entry.get("reasons", [])),
                 json.dumps(entry.get("injection_findings", [])),
                 1 if entry.get("secret_detected") else 0, entry.get("cost", 0) or 0,
                 entry.get("action_json", ""), entry.get("detail", "")))
            self._conn.commit()
            return cursor.lastrowid

    def list_audit(self, *, agent: str | None = None, decision: str | None = None,
                   event_type: str | None = None, since: float | None = None,
                   limit: int = 200) -> list[dict]:
        clauses, params = [], []
        if agent:
            clauses.append("agent = ?")
            params.append(agent)
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        if since:
            clauses.append("ts >= ?")
            params.append(since)
        query = "SELECT * FROM audit"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [_audit_row(r) for r in rows]

    def get_audit(self, audit_id: int) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM audit WHERE id = ?", (audit_id,)).fetchone()
        return _audit_row(row) if row else None

    def count_evaluations_since(self, agent: str, since: float) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM audit WHERE agent = ? AND event_type = 'evaluation' AND ts >= ?",
                (agent, since)).fetchone()
        return row["c"]

    def agent_eval_stats(self, agent: str, limit: int = 50) -> dict:
        with self._lock:
            rows = self._conn.execute(
                "SELECT decision FROM audit WHERE agent = ? AND event_type = 'evaluation' "
                "ORDER BY id DESC LIMIT ?", (agent, limit)).fetchall()
        denials = sum(1 for r in rows if r["decision"] == "deny")
        return {"evaluations": len(rows), "denials": denials}


def _agent_row(row) -> dict:
    agent = dict(row)
    agent["allowed_tools"] = json.loads(agent.get("allowed_tools") or "[]")
    agent["is_demo"] = bool(agent.get("is_demo"))
    return agent


def _rule_row(row) -> dict:
    rule = dict(row)
    rule["conditions"] = json.loads(rule.get("conditions") or "{}")
    rule["enabled"] = bool(rule.get("enabled"))
    return rule


def _audit_row(row) -> dict:
    entry = dict(row)
    for key in ("risk_breakdown", "matched_rules", "reasons", "injection_findings"):
        try:
            entry[key] = json.loads(entry.get(key) or "[]")
        except (TypeError, ValueError):
            entry[key] = []
    entry["secret_detected"] = bool(entry.get("secret_detected"))
    return entry
