"""ToolTriage Python SDK: a thin client for the gateway API.

Standard library only. Typical use from an agent codebase::

    from tooltriage.sdk import ToolTriageClient

    shield = ToolTriageClient("http://127.0.0.1:5000")
    result = shield.execute({
        "agent": "research-bot",
        "tool": "http_request",
        "action_type": "read",
        "destination": "https://api.example.com/v1/weather",
        "arguments": {"method": "GET"},
        "estimated_cost": 0.01,
    })
    if result["executed"]:
        ...  # the gateway allowed it (and, in this build, simulated it)

The gateway in this repository never performs real tool operations: its
executor is a stub. In a real deployment, the caller executes the tool
itself only after the gateway returns ``executed``/``allow`` — the
gateway is the checkpoint, not the tool runner.
"""

from __future__ import annotations

import json
import urllib.request


class ToolTriageError(Exception):
    pass


class ToolTriageClient:
    def __init__(self, base_url: str = "http://127.0.0.1:5000", admin_token: str | None = None,
                 timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.admin_token = admin_token
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: dict | None = None,
                 admin: bool = False) -> dict:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method,
            headers={"Content-Type": "application/json"})
        if admin:
            if not self.admin_token:
                raise ToolTriageError("This call needs an admin token; pass admin_token=...")
            request.add_header("X-Admin-Token", self.admin_token)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = {"error": body}
            parsed["_status"] = exc.code
            return parsed
        except urllib.error.URLError as exc:
            raise ToolTriageError(f"Cannot reach ToolTriage at {self.base_url}: {exc}") from exc

    # -- agent-facing ------------------------------------------------------
    def evaluate(self, action: dict) -> dict:
        """Ask the checkpoint for a decision without executing anything."""
        return self._request("POST", "/api/evaluate", action)

    def execute(self, action: dict, approval_id: str | None = None) -> dict:
        """Evaluate and, when allowed or validly approved, pass the gate."""
        payload = {"action": action}
        if approval_id:
            payload["approval_id"] = approval_id
        return self._request("POST", "/api/execute", payload)

    def audit(self, **filters) -> dict:
        query = "&".join(f"{k}={v}" for k, v in filters.items() if v is not None)
        path = "/api/audit" + (f"?{query}" if query else "")
        return self._request("GET", path)

    # -- admin ---------------------------------------------------------------
    def approve(self, approval_id: str) -> dict:
        return self._request("POST", f"/api/approvals/{approval_id}/approve", {}, admin=True)

    def deny_approval(self, approval_id: str) -> dict:
        return self._request("POST", f"/api/approvals/{approval_id}/deny", {}, admin=True)

    def set_emergency_stop(self, active: bool) -> dict:
        return self._request("POST", "/api/emergency-stop", {"active": active}, admin=True)
