# ToolTriage threat model

Read this before deploying ToolTriage anywhere real. It states plainly
what the system does, what it does not do, and where its boundary is.

## What ToolTriage is

A checkpoint. An agent (or code acting for one) submits a proposed
action — agent identity, tool, action type, destination, arguments,
estimated cost — to the gateway before the action runs. The gateway
evaluates the action against deterministic policies and returns ALLOW,
DENY, or REQUIRE_APPROVAL, with reasons. Allowed actions proceed;
escalated actions wait for a human whose approval is bound to the exact
action payload and expires.

In this open-source build, the component behind the checkpoint is a
**stub executor** that simulates execution and performs no real
operation. ToolTriage's job is evaluation and mediation. Real tool
execution belongs to the caller, on the other side of the boundary,
after the gateway says yes.

## The security boundary

ToolTriage can only govern actions that are actually submitted to it.

- An agent that calls tools directly, without routing through the
  gateway, is **not** governed. There is no interception magic: no
  kernel hooks, no network proxying, no process monitoring.
- Actions already executing when the emergency stop engages are **not**
  stopped. The stop blocks new evaluations and executions at the
  gateway, nothing else.
- A caller that receives an ALLOW and then runs a *different* action
  than the one evaluated is outside the model. Payload-bound approvals
  protect the approval path (any change voids the approval), but the
  plain ALLOW path trusts the caller to execute what it submitted.

## Threats addressed

- An agent (prompt-injected, misconfigured, or simply wrong) proposing
  actions outside its permission profile: unknown tools, suspended
  agents, spend over cap, request floods over rate limits.
- Access to sensitive files (credential stores, keys, `.env` files) via
  policy deny rules on path patterns.
- Irreversible or expensive actions (large payments, destructive
  deletes) proceeding without a human: approval rules plus payload-bound,
  expiring approvals.
- Prompt-injection text riding inside tool arguments: pattern scanning
  raises risk and escalates; deterministic rules still make the decision.
- Secrets leaking into logs: credential-shaped values are redacted
  before audit storage and export.
- Post-incident confusion: every evaluation, decision, approval, and
  execution is in a structured audit log with the full rationale.

## Threats NOT addressed

- **A malicious or compromised caller with gateway access** that submits
  accurate descriptions of harmful actions a policy happens to allow.
  Policies are only as good as their author.
- **Novel prompt-injection phrasings.** The scanner is pattern-based. It
  catches common override, bypass, and extraction phrasing and misses
  the rest. It is a signal, never the enforcement.
- **The admin token holder.** Whoever holds the admin token can change
  policies, approve anything, and release the emergency stop. Protect it
  like a root password. (Agent endpoints are unauthenticated in this
  local-first build; identity is the claimed `agent` string, checked
  against the registry. Do not expose this build to a network you do not
  control. Binding is loopback by default.)
- **Model reasoning.** ToolTriage never inspects chain-of-thought and
  makes no claim about an agent's intent. It evaluates the observable
  action only.
- **Side channels in the caller's own stack**: the agent's own logs, the
  tool's own telemetry, and the destination service are all outside this
  boundary. In particular, a secret that appears in a payload was
  redacted in ToolTriage's records, but it may still exist in the
  agent's records; rotate it.
- **Denial of service against the gateway itself**, beyond the per-agent
  rate limits it enforces on evaluations.

## Fail-closed design

- Default decision is DENY: nothing is allowed unless a rule allows it.
- Any exception during policy evaluation produces DENY, and the failure
  is recorded as the reason.
- Malformed, unknown-agent, and ambiguous requests are denied.
- Approvals expire; expired, denied, used, or payload-mismatched
  approvals cannot execute anything.

## Data handling

- All state is one local SQLite file. No telemetry, no external calls.
- Audit records store redacted arguments only. The admin token is never
  written to the database or the audit log.
- Audit content is agent-supplied and untrusted: the dashboard renders
  it with text-safe DOM APIs, and exports should be opened with the same
  caution as any untrusted data.

## Honest limitations

This is a portfolio-grade, local-first implementation, not a hardened
production security product. It has no TLS, no multi-user accounts, no
HA, and a single-process SQLite store. Get an independent security
review before using it to gate anything that matters, and read
SECURITY.md for how to report problems.
