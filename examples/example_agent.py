#!/usr/bin/env python3
"""Example integration: an agent that routes every tool call through
ToolTriage before doing anything.

Run the gateway first (./run.sh in the project root), then:

    python examples/example_agent.py

The gateway's executor is a stub, so "execution" here means the gateway
allowed the call and simulated it. In a real deployment this is the
point where your code would run the actual tool — and only here, after
the checkpoint has said yes.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tooltriage.sdk import ToolTriageClient


def main():
    shield = ToolTriageClient("http://127.0.0.1:5000",
                               admin_token=os.environ.get("TOOLTRIAGE_ADMIN_TOKEN"))

    # 1. An ordinary allowed action.
    result = shield.execute({
        "agent": "research-bot",
        "tool": "http_request",
        "action_type": "read",
        "destination": "https://api.example.com/v1/weather?city=Youngstown",
        "arguments": {"method": "GET"},
        "estimated_cost": 0.01,
    })
    print("weather read:", result["decision"], "executed:", result["executed"])

    # 2. A denied action: reading a credential file never reaches a tool.
    result = shield.execute({
        "agent": "ops-bot",
        "tool": "file_read",
        "action_type": "read",
        "destination": "/workspace/app/.env",
        "arguments": {"path": "/workspace/app/.env"},
        "estimated_cost": 0,
    })
    print(".env read:", result["decision"], "executed:", result["executed"])
    for reason in result["reasons"]:
        print("   -", reason)

    # 3. An action that needs a human: it comes back with an approval ID.
    result = shield.execute({
        "agent": "shopping-bot",
        "tool": "payment",
        "action_type": "payment",
        "destination": "https://example.com/checkout",
        "arguments": {"item": "Standing desk", "amount": 250.0, "currency": "USD"},
        "estimated_cost": 250.0,
    })
    print("payment:", result["decision"], "approval:", result["approval_id"])
    if result["approval_id"] and shield.admin_token:
        # A human (here, code holding the admin token, standing in for the
        # Approval Center UI) approves the exact payload...
        shield.approve(result["approval_id"])
        # ...and the agent executes with the approval ID. The gateway
        # re-checks the payload hash, the expiry, and the agent identity.
        done = shield.execute({
            "agent": "shopping-bot",
            "tool": "payment",
            "action_type": "payment",
            "destination": "https://example.com/checkout",
            "arguments": {"item": "Standing desk", "amount": 250.0, "currency": "USD"},
            "estimated_cost": 250.0,
        }, approval_id=result["approval_id"])
        print("payment after approval:", done["decision"], "executed:", done["executed"])
    elif result["approval_id"]:
        print("   (set TOOLTRIAGE_ADMIN_TOKEN or use the Approval Center in the UI to approve)")


if __name__ == "__main__":
    main()
