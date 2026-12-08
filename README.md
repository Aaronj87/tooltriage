# ToolTriage

A security checkpoint between AI agents and the tools they want to use: every proposed tool call is policy-checked, risk-scored, and either allowed, denied, or escalated to a human before anything runs.

![Python](https://img.shields.io/badge/python-3.12-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Language](https://img.shields.io/badge/language-Python-yellow)
[![CI](https://github.com/Aaronj87/tooltriage/actions/workflows/ci.yml/badge.svg)](https://github.com/Aaronj87/tooltriage/actions/workflows/ci.yml)

![ToolTriage sandbox escalating a prompt injection attempt to a human](docs/screenshots/02-sandbox.png)

## Overview

Autonomous agents are usually handed tool access first and asked questions later. ToolTriage reverses that: the agent submits each proposed action (agent, tool, action type, destination, arguments, estimated cost) to the checkpoint, and gets back ALLOW, DENY, or REQUIRE_APPROVAL with the matched policy rules, a transparent risk breakdown, and a full audit record. Risky actions wait for a human, and the approval is bound to the exact action payload, so approving one payment does not quietly approve a different one.

Two design commitments run through the project. First, every decision is explainable: the response names the rule that decided it and shows each risk indicator that contributed points. Second, the executor is a stub by design. ToolTriage evaluates and mediates; it never performs the action itself. That keeps the demo safe to run and keeps the security boundary honest: integrating a real executor behind the checkpoint is a deliberate, separate decision.

## Key features

- **Policy engine**: ordered rules over agent, tool, action type, destination domain, and cost, with allow, deny, and require-approval effects. Ships with a sensible seeded policy set you can edit in the UI or API.
- **Risk scoring**: additive, itemized scoring (financial actions, external destinations, destructive verbs, injection signals, and more). Every point is explained in the response.
- **Prompt-injection screening**: pattern-based detection over tool arguments, with severity levels. It is labeled in the UI as a signal, not proof.
- **Secret detection**: payloads are scanned for credential shapes before evaluation, and audit records are redacted.
- **Spend controls**: per-agent spend caps and rate limits. The seeded intern-bot sits at $9.75 of a $10 cap so the cap behavior is one click away.
- **Human approval center**: pending approvals with the full action payload, approve and deny actions, payload-bound approval IDs, and expiry.
- **Emergency stop**: one admin action that denies everything at the gateway until released.
- **Audit log and incident reports**: every evaluation is recorded and exportable; any audit entry can be rendered as an incident report.
- **Security sandbox**: nine seeded scenarios (prompt injection, env-file read, API key in payload, large payment, spend cap, destructive delete, credential extraction, emergency stop, and an authorized read) that run through the real policy engine with their expected decisions shown.
- **Python SDK** for submitting actions from agent code (`tooltriage/sdk.py`, example in `examples/example_agent.py`).

## Installation and Quick Start

Requirements: Python 3.12 (CI uses 3.12) and Git. Runtime dependency: Flask. No API key or external account is needed.

### Linux and macOS

```bash
git clone https://github.com/Aaronj87/tooltriage.git
cd tooltriage
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Or the launcher, which creates the virtualenv on first run:

```bash
bash run.sh
```

### Windows PowerShell

```powershell
git clone https://github.com/Aaronj87/tooltriage.git
cd tooltriage
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Or simply:

```powershell
.\run.ps1
```

Then open **http://127.0.0.1:5000**.

**Demo admin token.** Until you set your own, admin actions (approvals, policy edits, emergency stop) use the built-in demo token `tooltriage-demo-admin`, and the UI shows a banner saying so. Set `TOOLTRIAGE_ADMIN_TOKEN` for any real use.

### Environment variables

| Variable | Required | Purpose |
| --- | --- | --- |
| `TOOLTRIAGE_ADMIN_TOKEN` | No | Admin token for approvals, policies, and the emergency stop. Falls back to the public demo token, with a warning banner. |
| `TOOLTRIAGE_DB` | No | Path to the SQLite database (default `tooltriage.db` in the project directory). |
| `PORT` | No | Port to bind (default 5000). |

## Using ToolTriage

**Run the sandbox scenarios.** Open the Sandbox tab, pick "Prompt injection in a tool argument", and click Evaluate only. The decision panel shows the verdict, risk breakdown, matched rules, and injection findings. Try "Spend cap" and "Read a .env file" for denials, and the authorized API read for a clean allow.

**Evaluate an action through the API:**

```bash
curl -X POST http://127.0.0.1:5000/api/evaluate \
  -H 'Content-Type: application/json' \
  -d '{"agent": "shopping-bot", "tool": "payment", "action_type": "payment",
       "arguments": {"amount": 25, "to": "vendor@example.com"}}'
```

The response carries the decision, matched rules, reasons, and the itemized risk breakdown.

**Work the approval flow.** Submit an action that scores into REQUIRE_APPROVAL, then open the Approval Center, review the payload, and approve or deny it. Execution with the approval ID only succeeds for that exact payload.

**Write policies.** The Policies tab and `POST /api/policies` create rules over agent, tool, action type, and destination domains. `examples/example_policies.json` shows the format.

## Screenshots

Operations dashboard with live decision stats and the agent roster:

![Operations dashboard](docs/screenshots/01-operations.png)

Approval Center with pending escalations:

![Approval Center](docs/screenshots/03-approvals.png)

Audit log of evaluated actions:

![Audit log](docs/screenshots/04-audit-log.png)

## Technology stack

- Python 3.12, Flask 3
- SQLite for policies, agents, approvals, and the audit log
- Vanilla HTML, CSS, and JavaScript frontend
- pytest for tests, GitHub Actions for CI

## Architecture

- `app.py` is the Flask application and REST API, including admin-token checks.
- `tooltriage/gateway.py` is the checkpoint: evaluation pipeline, approval handling, and the stub executor.
- `tooltriage/policy.py` evaluates ordered policy rules, including the workspace path containment check, which resolves symlinks on both the candidate path and the workspace root before comparing them.
- `tooltriage/risk.py` computes the itemized risk score. `tooltriage/injection.py` screens arguments for prompt-injection patterns. `tooltriage/redact.py` scrubs credentials from stored records.
- `tooltriage/db.py` is the SQLite store. `tooltriage/demo.py` defines the seeded agents, policies, and sandbox scenarios. `tooltriage/reports.py` renders incident reports.
- `docs/THREAT_MODEL.md` describes what the checkpoint is and is not designed to stop.

## API summary

| Endpoint | Purpose |
| --- | --- |
| `POST /api/evaluate` | Evaluate an action without executing |
| `POST /api/execute` | Evaluate and run the stub executor if allowed (or with a valid approval) |
| `GET /api/stats` | Decision totals and agent states |
| `GET /api/audit`, `GET /api/audit/export` | Audit log and export |
| `GET/POST /api/agents`, `POST /api/agents/<name>/suspend` / `activate` | Manage agents |
| `GET/POST /api/policies`, `DELETE /api/policies/<id>` | Manage policy rules |
| `GET /api/approvals`, `POST /api/approvals/<id>/approve` / `deny` | Human approval flow |
| `POST /api/emergency-stop` | Engage or release the emergency stop (admin) |
| `GET /api/demo/scenarios`, `POST /api/demo/run` | Seeded sandbox scenarios |
| `GET /api/reports/incident/<audit_id>` | Incident report for one audit entry |

## Running the tests

```bash
python -m pytest -q
```

The suite (58 tests) covers the policy engine, risk scoring, injection screening, redaction, the approval flow, the workspace path containment check (including a symlink escape regression test), and the HTTP API.

## Security and privacy

ToolTriage is a security tool, so its own posture matters. The honest summary (full detail in [SECURITY.md](SECURITY.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)):

- **The executor is a stub.** Nothing real is ever executed, in the demo or through the API. Do not mistake an ALLOW from the stub for a safe integration; a real executor must be added deliberately, behind the same checkpoint.
- **Admin actions need the admin token.** With no token configured, the app runs in an openly labeled demo mode with a public demo token. Set `TOOLTRIAGE_ADMIN_TOKEN` before any non-demo use.
- **Approvals are payload-bound and expire**, so a human approves one specific action, not a category of future actions.
- **Secrets in payloads are detected and redacted** in stored audit records. Detection is pattern-based and incomplete; treat it as a safety net, not a guarantee.
- **Injection screening is heuristic.** It flags known patterns with severity levels and escalates; it does not prove a payload is clean.
- **Local only by default.** Binds to 127.0.0.1. There is no user account system.

## Current limitations

- Stub executor by design: ToolTriage decides, it does not act. Wiring real tools is future integration work.
- Pattern-based injection and secret detection will miss novel phrasings and formats.
- Single-node SQLite design; no distributed policy enforcement or shared state across replicas.
- Risk weights are sensible defaults, not calibrated against production incident data.

## License

MIT. See [LICENSE](LICENSE).
