# Publishing checklist (for when Aaron approves)

Nothing in this project has been published. This file holds the
suggested GitHub metadata so publication is a copy and paste job later.

## Suggested repository name

## Suggested repository name

**tooltriage**

RESOLVED (2026-12-08): the project was renamed from the working name
"AgentShield AI" to **ToolTriage**. The original name was rated AVOID
in the name check (NAME-CHECK-2026-12-08.md): it is used by Solo.io's
agentshield, a commercial platform at agent-shield.com, a popular
open-source config auditor, and more, all in AI agent security. A
round 2 screen of 25 fresh candidates found one fully CLEAR name,
ToolTriage, which also describes the product: every tool request is
sorted into ALLOW, DENY, or REQUIRE_APPROVAL. The CAUTION fallback
ToolTurnstile was not needed.

## Suggested repository description

A local-first security checkpoint for AI agents: deterministic policy
rules decide ALLOW, DENY, or REQUIRE_APPROVAL for every tool call before
it runs, with payload-bound human approvals, per-agent spend and rate
limits, a transparent risk score, and a full audit log. No LLM in the
decision path.

## Suggested topics

ai-agents, agent-security, llm-security, prompt-injection, guardrails,
policy-engine, human-in-the-loop, ai-safety, flask, python, local-first,
developer-tools, open-source

## Before publishing

- [x] Decide the final name (see NAME-CHECK-2026-12-08.md) and rename.
      Done 2026-12-08: renamed to ToolTriage.
- [ ] Record real screenshots into docs/screenshots/ and update the README.
- [ ] Record the animated demo GIF and link it in the README.
- [ ] Run the full test suite one more time.
- [ ] Confirm no keys, local data, or databases are in the repo
      (.gitignore covers .venv, .env, and *.db).
- [ ] Get Aaron's explicit approval to publish.
