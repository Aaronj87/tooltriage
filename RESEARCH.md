# Research: AI agent security, guardrails, and gateways

Date: 2026-12-08. Written before the build, from vendor docs, papers, and
project pages found by web search on that date. This file records what the
landscape looks like and where AgentShield can honestly differ. It only
claims differentiation that the shipped code in this repository actually
delivers (see the checklist at the bottom).

## The established players

### Guardrails AI (guardrails-ai/guardrails)
An open-source Python framework (Apache 2.0) for validating LLM inputs and
outputs. A "Guard" chains validators from the Guardrails Hub (100+
community validators: PII detection, toxicity, JSON/schema checks,
jailbreak detection and more). On failure it can raise, filter, fix, or
re-ask the model. A paid Guardrails Pro tier adds hosted observability.
Layer: it validates what a model says, before and after generation. It is
not a tool-call authorization gateway: it does not decide whether an agent
may run a specific tool against a specific resource, hold the call for a
human, or track per-agent spend.

### Meta LlamaFirewall (PurpleLlama)
An open-source, system-level guardrail framework for agents, used in
production at Meta (paper: arXiv 2505.03574). Three scanners: PromptGuard 2
(a fine-tuned classifier for jailbreaks and prompt injection),
AlignmentCheck (an experimental LLM-based auditor that inspects agent
reasoning for goal hijacking), and CodeShield (static analysis of
agent-generated code). Layer: detection and classification of risky
content and reasoning. It does not provide a permission system, human
approval workflow, spending caps, or an operator dashboard; its strongest
components need ML models and, for AlignmentCheck, an LLM call per check.

### NVIDIA NeMo Guardrails
An open-source toolkit (Apache 2.0) for programmable guardrails in
conversational LLM apps, configured in Colang, a purpose-built dialog
modeling language. Five rail types: input, dialog, retrieval, execution,
and output rails. Execution rails can check tool calls, which is the
closest overlap with AgentShield, but the center of gravity is steering
conversation flow and content, configuration is code (Colang files), and
there is no visual policy builder, approval queue, per-agent budget, or
SOC-style audit console out of the box.

### Permit.io MCP Gateway (commercial)
A hosted proxy in front of MCP servers. Each tool call is authorized
against Permit.io's policy decision point (RBAC/ABAC/ReBAC), with user
consent grants, trust ceilings, optional admin approvals, an optional LLM
judge, and a full audit log. This is the closest commercial analogue to
AgentShield's checkpoint idea. Differences: it is a hosted, multi-service
product (gateway, consent service, Redis, two Postgres databases, a cloud
control plane), it is MCP-only, and the policy engine lives in Permit.io's
platform rather than in the box you run.

### Open-source MCP gateways and gates (a crowded long tail)
Web search on 2026-12-08 surfaced many small projects in this exact space:
"Secure MCP Gateway" (FastAPI, RBAC, human approval for destructive
calls, audit trail), "Turnstile" (an MCP policy/audit/budget gateway,
default-deny), several projects literally named AgentGate, "Agent Action
Gate" (payload-bound approvals and signed audit records in front of MCP
servers), "agentward" (a permission control plane for agent tool calls),
and Solo.io's "agentshield" (attack-path analysis over Kubernetes/AWS
infrastructure). Two lessons: (1) the checkpoint concept itself is not
novel, and this README and RESEARCH file do not claim it is; (2) most of
the small projects are MCP-protocol proxies, several are single-purpose,
and few combine all of: a visual policy builder, per-agent spend and rate
limits, expiring payload-bound human approvals, a policy sandbox with
seeded attack scenarios, and an incident report generator in one
local-first app with no external services.

## Where AgentShield honestly differentiates

Only items the code in this repository implements and its tests verify:

- **Pre-execution checkpoint for any tool call, not just MCP.** The
  gateway evaluates a plain JSON action (agent, tool, action type,
  destination, arguments, estimated cost) over REST. MCP is a documented
  roadmap item, not a claim.
- **Three deterministic decisions with reasons.** ALLOW, DENY, or
  REQUIRE_APPROVAL, always with the matched rules, a risk indicator
  breakdown, and plain-language reasons. Enforcement is deterministic
  rules; the risk score explains, it does not decide, and no LLM sits in
  the decision path.
- **Visual policy builder plus the same rules as JSON.** Non-programmers
  can create rules in a form; the engine reads exactly the store the
  builder writes.
- **Human approvals bound to the exact action.** An approval is tied to a
  SHA-256 hash of the canonical action payload and expires after a
  configurable TTL. Change any field and the approval no longer applies;
  the gateway re-validates hash, expiry, and agent identity at execution
  time.
- **Per-agent budgets and rate limits as policy, enforced in the engine.**
  Spend caps, cumulative spend tracking, and per-minute/per-hour rate
  limits are first-class, not an afterthought.
- **A sandbox first.** Every demo scenario is simulated end to end. The
  gateway's executor is a stub by design: AgentShield evaluates and
  mediates; real tool execution stays on the caller's side of the
  boundary. Blocked requests provably never reach the stub executor (see
  the test suite).
- **Local-first SOC console.** One Python process, one SQLite file, no
  accounts, no telemetry, no external calls. Fail-closed and default-deny
  are the documented and tested defaults.
- **Incident reports that separate fact from inference.** Reports label
  VERIFIED events (from the audit log), INFERRED risks, and
  RECOMMENDATIONS as three distinct sections.

## What AgentShield does not claim

- It does not guarantee security. It enforces the policies you write, for
  the actions that pass through it. Actions that bypass the gateway are
  outside its boundary (see docs/THREAT_MODEL.md).
- Its prompt-injection detection is pattern matching: a useful signal
  layered on deterministic enforcement, not a replacement for it, and it
  will miss novel phrasings.
- It does not inspect model reasoning or chain-of-thought. It evaluates
  the proposed action and its arguments, which are observable.
