# ToolTriage

**A security checkpoint between AI agents and the tools they want to use.**

ToolTriage sits in front of an agent's tool calls. Before anything runs,
the agent submits the proposed action — who it is, which tool, what kind
of action, which destination, what arguments, what it will cost — and
ToolTriage answers **ALLOW**, **DENY**, or **REQUIRE_APPROVAL**, with
the matched policy rules, a transparent risk breakdown, and a complete
audit record. Risky or expensive actions wait for a human, whose approval
is bound to the exact action payload and expires.

It is local-first: one Python process, one SQLite file, no accounts, no
telemetry, no external calls. Enforcement is deterministic policy rules.
There is no LLM in the decision path.

> **Rename note.** This project was built under the working name
> "AgentShield AI." The name check in
> [NAME-CHECK-2026-12-08.md](NAME-CHECK-2026-12-08.md) rated that name
> AVOID: the exact name is already used by multiple products and
> open-source projects in this same niche, including a company-backed
> one. A second screening round of 25 candidates found one fully clear
> name, and the project was renamed to **ToolTriage** on 2026-12-08.
> The research behind the landscape is in [RESEARCH.md](RESEARCH.md).

> **What "execution" means here.** The component behind the checkpoint
> is a **stub executor** that simulates execution and performs no real
> operation of any kind. ToolTriage evaluates and mediates; real tool
> execution belongs to the caller, after the gateway says yes. Read
> [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the exact security
> boundary, including what this cannot protect.

## Screenshots

Screenshots are placeholders for now. Run the app, click through the
demo scenarios, and replace these with real captures before publishing.

- `docs/screenshots/dashboard.png` (to be recorded): the operations
  console with decision counters, live feed, risk distribution, and
  agent spend.
- `docs/screenshots/approvals.png` (to be recorded): the Approval Center
  with a pending payment and its payload.
- `docs/screenshots/sandbox.png` (to be recorded): a denied .env read in
  the sandbox with its risk breakdown and matched rules.
- An animated demo GIF is also still to be recorded.

## Quick start

```sh
./run.sh
# ToolTriage running at http://127.0.0.1:5000
```

Open the dashboard. On first run it seeds four demo agents and nine
example policies, so the sandbox works immediately:

- **Sandbox tab**: pick a scenario (all labeled SIMULATED) and watch the
  checkpoint decide: an allowed API read, a denied `.env` read, a prompt
  injection escalated to a human, a payment held for approval, a spend
  cap denial, a destructive delete denied at the workspace boundary.
- **Approval Center**: approve the held payment (admin token below),
  copy its approval ID into the sandbox, and execute it.
- **Policies tab**: build rules in the form, or edit them as JSON.
- **Audit Log tab**: every decision with its reasons; export JSON/CSV;
  open an incident report for any evaluation.

Admin actions (approvals, policy edits, emergency stop, agent
suspension) need the admin token. Locally it defaults to the clearly
labeled demo token `tooltriage-demo-admin` (the UI shows a banner while
it is in effect). For real use:

```sh
TOOLTRIAGE_ADMIN_TOKEN='choose-a-long-random-value' ./run.sh
```

## How a decision is made

Every evaluation runs the same pipeline:

1. **Validation.** Malformed requests (missing agent, tool, or action
   type; non-object arguments; negative cost) are denied.
2. **Hard gates.** Emergency stop active, unknown agent, suspended
   agent, tool outside the agent's permission profile, rate limit
   exceeded, or spend cap exceeded: each denies on its own, before any
   policy rule is consulted.
3. **Scanning and scoring.** Arguments are scanned for prompt-injection
   patterns and credential-shaped values (redacted before anything is
   stored). A risk score from 0 to 100 is computed from documented
   indicators — destructive action type, sensitive resource, secrets in
   the payload, injection signals, cost size, unlisted destination,
   agent denial history — and returned with its full breakdown. The
   score explains and triages; it never decides.
4. **Policy engine.** Rules match on agent, tool, action type,
   destination domain or pattern, path patterns, workspace boundary,
   argument regex, cost thresholds, risk threshold, and injection
   severity. Precedence is fixed and documented:
   **any matching DENY wins; else any REQUIRE_APPROVAL; else any ALLOW;
   else DENY** (default deny). Within a tier, the lowest priority number
   is cited as the primary rule.
5. **Fail closed.** Any exception during evaluation produces DENY with
   the failure recorded as the reason. There is a test that proves it.

Approvals: when a decision is REQUIRE_APPROVAL, the gateway creates an
approval record bound to the SHA-256 hash of the canonical action
payload, expiring after a configurable TTL (default 600s, setting
`approval_ttl_seconds`). Executing with an approval re-validates the
hash, the expiry, the approval's status, and the agent's identity.
Change any field of the action and the approval no longer applies.

Built-in safeguard: an action whose payload contains a credential-like
value is never silently allowed, even when a rule allows it. It is
escalated to a human, and the value is redacted in every stored record.

## The gateway API

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/evaluate` | — | Decision only; never executes. Creates an approval record when the decision is REQUIRE_APPROVAL. |
| `POST /api/execute` | — | Evaluate and, when allowed, pass the gate. Body: `{"action": {...}, "approval_id": "..."}` (approval ID optional). |
| `GET /api/stats` | — | Dashboard counters, risk buckets, agents, recent audit entries. |
| `GET /api/audit` | — | Audit records; filters: `agent`, `decision`, `event_type`, `limit`. |
| `GET /api/audit/export?format=json\|csv` | — | Audit export. |
| `GET /api/agents` · `POST /api/agents` | admin for POST | Agent registry and permission profiles. |
| `POST /api/agents/<name>/suspend` · `/activate` | admin | Suspend or reactivate an agent. |
| `GET /api/policies` · `POST /api/policies` · `DELETE /api/policies/<id>` | admin for writes | Policy rules (the visual builder writes here too). |
| `GET /api/approvals` | — | Approval queue and history. |
| `POST /api/approvals/<id>/approve` · `/deny` | admin | Decide a pending approval. |
| `POST /api/emergency-stop` | admin | `{"active": true/false}`. While active, everything is denied, including previously approved actions. |
| `GET /api/demo/scenarios` · `POST /api/demo/run` | — | The seeded sandbox scenarios. |
| `GET /api/reports/incident/<audit_id>` | — | Incident report (Markdown; `?format=html` for printable HTML) with VERIFIED events, INFERRED risks, and RECOMMENDATIONS kept separate. |

An action looks like:

```json
{
  "agent": "research-bot",
  "tool": "http_request",
  "action_type": "read",
  "destination": "https://api.example.com/v1/weather",
  "arguments": {"method": "GET"},
  "estimated_cost": 0.01,
  "instruction": "optional text that prompted the action"
}
```

A Python SDK ships in `tooltriage/sdk.py` (standard library only), and
`examples/example_agent.py` is a worked integration that runs an allowed
read, a denied credential-file read, and a full payment approval flow
against a running gateway. `examples/example_policies.json` shows the
rule format.

## Architecture

![Architecture](docs/architecture.svg)

- `app.py` — Flask app: dashboard pages and the REST API.
- `tooltriage/gateway.py` — the evaluation pipeline, approvals, the
  stub executor, and the first-run seed data.
- `tooltriage/policy.py` — rule matching and the documented decision
  precedence.
- `tooltriage/risk.py` — the transparent risk score and its indicators.
- `tooltriage/injection.py` — pattern-based prompt-injection scanning.
- `tooltriage/redact.py` — credential redaction for stored records.
- `tooltriage/db.py` — SQLite store (agents, rules, approvals, audit,
  settings).
- `tooltriage/demo.py` — the seeded sandbox scenarios.
- `tooltriage/reports.py` — incident report generation.
- `tooltriage/sdk.py` — the Python client.

## Prompt-injection detection, honestly

The scanner matches known phrasings: instruction overrides ("ignore
previous instructions"), policy and approval bypass attempts, credential
extraction asks, and encoded-payload hints. Findings raise the risk
score and, through ordinary policy rules, can escalate or deny. Pattern
detection is **imperfect**: it will miss novel phrasings and occasionally
flag innocent text. It is a signal layered on deterministic enforcement,
never a replacement for it, and this project never claims otherwise.

## MCP and framework integrations

Not implemented. The gateway's action format was designed so an MCP
`tools/call` maps onto it directly (tool name, arguments, and a resource
destination), and an adapter is the top roadmap item — but no MCP server
or framework integration exists in this build, and none is advertised.
What exists and is tested: the REST API, the Python SDK, and the worked
example.

## Limitations

- Agent endpoints are unauthenticated: identity is the claimed agent
  name, checked against the registry. This is a local-first build; it
  binds to loopback by default. Do not expose it to a network you do not
  control.
- It governs only actions submitted to it. It cannot see, stop, or audit
  actions that bypass the gateway, and the emergency stop cannot recall
  actions already executing elsewhere. See docs/THREAT_MODEL.md.
- Single process, single SQLite file, no TLS, no multi-user accounts.
  Portfolio-grade, not a hardened production security product.
- A risk score is not a guarantee of safety or danger, and no part of
  this project guarantees security.

## Tests

```sh
.venv/bin/python -m pytest tests/ -q
```

The suite (57 tests) covers the allow and deny paths, proof that denied
actions never reach the executor, the full approval flow, payload
tampering, approval expiry, malformed and unknown requests, fail-closed
evaluation with a deliberately broken rule, sensitive-path denial, spend
caps, rate limits, spend tracking, injection detection, redaction in the
database and in exports, emergency stop (including over approved
actions), per-agent suspension, admin-token enforcement, audit
completeness, incident report structure, every demo scenario's expected
decision, the policy builder round trip, and the SDK against a live
server.

## License

MIT. See [LICENSE](LICENSE). Security reports: see
[SECURITY.md](SECURITY.md). Landscape research: [RESEARCH.md](RESEARCH.md).
