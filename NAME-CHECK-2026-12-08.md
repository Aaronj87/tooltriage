# Name Check: "AgentShield AI" and alternatives

Date: 2026-12-08
Screening only. Nothing was renamed and nothing was published. The project
is built under the working name "AgentShield AI" as instructed; this file
records why that name should not be published as-is.

## Method and limits

Each candidate was checked with web searches for the exact name plus AI,
agent, security, software, GitHub, and trademark terms. Checks covered:
established GitHub projects using the name in a similar space, live
products and companies, PyPI/npm packages, and obvious trademark signals.
This is a web screen, not certified legal clearance. A CLEAR verdict means
"nothing found in this screen," not a legal guarantee.

## Verdict for "AgentShield AI": AVOID

"AgentShield" is one of the most crowded names in AI agent security.
Exact-name uses found on 2026-12-08, several of them in this project's
exact niche:

- **Solo.io agentshield** (github.com/agentshield-dev/agentshield,
  Apache 2.0, announced Oct 2026): open-source attack-path security for
  AI agents over Kubernetes and AWS, with human approval of fixes. Same
  name, same field, backed by a company.
- **affaan-m/agentshield**: a popular open-source security auditor for AI
  agent configurations (Claude Code setups, MCP server risks), shipped as
  a CLI, GitHub Action, and GitHub App.
- **AgentShield Rust engine** (crate `agent-shield` 1.0.0 GA on docs.rs,
  GitHub org aiconnai): an offline security engine that finds risky
  behavior in MCP and AI agent extensions before they ship.
- **agent-shield.com**: a commercial "AgentShield — AI Agent Security
  Platform" selling real-time monitoring, a policy engine, and a Python
  SDK. That description is nearly identical to this project's pitch.
- **AGENTSHIELD™ at agenticdefense.us**: a commercial endpoint security
  product for autonomous AI agents that literally styles the name with a
  ™ symbol and sells per-device subscriptions.
- **zyron-agentshield on PyPI**: an unrelated DAST/pentest framework
  published under the AgentShield name by Zyron Security.
- **AgentShield (academic)**: an arXiv paper, "AgentShield:
  Deception-based Compromise Detection for Tool-using LLM Agents," with a
  public GitHub repository of the same name.
- Plus at least two hackathon projects named AgentShield (an in-kernel
  defense mesh; a pre-execution security firewall for blockchain agents —
  the second one's tagline is uncomfortably close to this project's).

Publishing this project as "AgentShield AI" would collide with a company
product, a commercial platform with the same description, and multiple
open-source projects in the same niche. Verdict: **AVOID**. Rename before
any publication.

## Alternatives screened

### 1. ToolTurnstile — CAUTION (best of this round)
- No product, company, GitHub project, or package named "ToolTurnstile"
  was found.
- Caveats: the bare word "Turnstile" is used by an MCP policy/audit/
  budget gateway (by Lekh007, listed on Glama) doing a similar job, and
  Cloudflare Turnstile is a famous security product, so the root word is
  both crowded and trademark-heavy. The compound is free; the root is
  not quiet.

### 2. AgentCheckpoint — CAUTION
- No exact-name product or GitHub project surfaced in this screen.
- Caveats: "checkpoint" is a generic term in ML (model checkpoints) and
  several nearby projects exist under "agentcheck" (config scanners and
  an MCP workbench), so search results and word of mouth would be noisy.
  Descriptive rather than distinctive.

### 3. AgentGate — AVOID
- Multiple live projects: an open-source self-hosted tool-call gateway
  (github.com/mohitdebian/AgentGate), a GitHub Action that blocks risky
  agent PRs (piyush97/agentgate), an MCP security and governance gateway
  (Hitesh-Beniwal/agentgate), `panoptes-agentgate` and `agentgate-ci` on
  PyPI, and a hackathon project. Saturated.

### 4. AgentSentinel — AVOID
- A funded project "Agent Sentinel: Out-of-Band Safety Gateway for Cloud
  AI Agents" (agentsentinel.co) describes almost exactly this product,
  and `agentsentinel-ai` is published on PyPI. Taken in-niche.

### 5. AgentWarden — AVOID
- juangh123/AgentWarden is an established security gate for agent skills
  and MCP configs (npm `agentwarden-cli`, GitHub Marketplace action), and
  `agentward` on PyPI is a permission control plane for agent tool calls.
  Taken in-niche.

## Recommendation

Do not publish under "AgentShield AI." Of the names screened here,
ToolTurnstile is the only one whose exact compound is unused, but its
root word carries real baggage (Cloudflare). AgentCheckpoint is quiet but
generic. A fuller coined-name screen (like the three-round, 50-name
screen run for the MemVitals project) is recommended before publication;
this file's job was to judge the working name honestly, and the verdict
is AVOID.

## Round 2 screen (2026-12-08)

Aaron authorized picking the best sounding name that matches the project
closest and is safe to use, with a CAUTION name not good enough if a
fully CLEAR name can be found. A fresh batch of 25 candidates was
screened with the same method as round 1. Themes: checkpoint, gate,
permissions, approval, inspection and customs metaphors, plus coined
compounds. "Shield", "Sentinel", "Warden", and "Gatekeeper" roots were
avoided as saturated.

### CLEAR (1)

- **ToolTriage**: no product, company, GitHub project, PyPI/npm/crates
  package, or live site uses this exact name. "Triage" appears as a
  generic word inside unrelated agent skills and scanners, and one
  unrelated API has an internal endpoint method named toolTriage
  (tool deduplication), but nothing is named ToolTriage. The word fits
  the product: every incoming tool request is sorted into ALLOW, DENY,
  or REQUIRE_APPROVAL, which is exactly what triage means.

### CAUTION (11)

- **ToolCustoms**: exact compound unused, but a hackathon project named
  "Customs" is a policy checkpoint for browser agents (approve/refuse),
  and `skill-customs` is on PyPI gating agent skills. Same niche, same
  root idea.
- **ToolPassport**: exact compound unused, but "passport" for agents is
  crowded: multiple "Agent Passport" projects, OpenAgentAudit identity
  passports, machine-identity passport products.
- **ToolVerdict**: exact name is a live AI-tools review site (different
  field), and "Verdict" agent tooling exists (Balanov/verdict,
  stainless-code/verdict for tool-call retries).
- **ToolSluice**: exact compound unused, but "Sluice" is used by an
  agent verification queue and several MCP servers.
- **ToolTicket**: exact name exists only as a Go package inside an agent
  framework (agentflow-go); "Ticket Tool" products exist in other
  fields. The word also reads as a support ticket, a weak fit.
- **RunPermit**: exact name unused, but the "permit" root in agent
  authorization is crowded (Permit.io, Permit0, permitd, agent-permit).
- **ActionPermit**: exact name appears only as a Rust struct and a
  TACACS+ constant; same crowded "permit" space as RunPermit.
- **ActionCustoms**: no exact product; shares the "Customs" near
  neighbor problem described under ToolCustoms.
- **ClearToCall**: exact name unused; a "Cleared to Call" agent skill
  exists in the phone-call compliance niche.
- **VouchPoint**: exact name unused, but "Vouch" is busy in agent
  approval tooling (a review-gated knowledge base, mitchellh/vouch).
- **PermissionPost**: exact name unused, but close neighbors Permission
  Slip ("the approval gate for AI agents") and PermissionOS (an MCP
  approval gateway) crowd the "Permission" space in this niche.

### AVOID (13)

- **ToolBooth**: Toolbooth (toolbooth.io) is a live MCP server product
  selling pay-per-call tools to AI agents.
- **ToolVisa**: PyPI `toolvisa` was flagged as a malicious package
  (Snyk), and Visa Inc. ships agent tooling. Toxic and trademark-heavy.
- **ToolChaperone**: agent-chaperone is a live runtime firewall for AI
  coding agents that screens tool calls; a second "Project Chaperone"
  is a similar agent safety harness.
- **ToolWarrant**: toolwarrant is a live Go control plane for MCP
  tool-use approvals, and `tool-call-warrant` on PyPI issues
  pre-execution ALLOW/DENY/CONFIRM verdicts. Taken in-niche.
- **ToolPreflight**: `toolpreflight` on PyPI is a live pre-flight
  checker for MCP servers and AI agent tools. Taken in-niche.
- **PermitDesk**: multiple live products (a permitting CRM at
  getpermitdesk.com, permitdesk.io, permitdesk.com).
- **Permitto**: an existing access-control app by eSmart Systems, and
  it sits next to permit0 (an agent action authorization layer) and
  Permit.io.
- **CallClearance**: callclearance.com is a live pre-call allow/block
  compliance product for AI voice agents with its own MCP server.
- **GrantCheck**: `grantcheck` is a live PyPI tool, and "GrantCheck" is
  a published AI product name (JMIR paper, UMass Chan).
- **AskFirst**: an AskFirst VS Code extension, an AskFirst agent on AWS
  Builder Center, ask-first agent skills, and an ask-first Claude Code
  mod that gates actions behind approval. Taken in-niche.
- **OkToRun**: oktorun.ai is a live product with this exact name.
- **VetPoint**: Petco's VetPoint app and a VetPoint healthcare product
  already use the name.
- **GatePass**: many live products and apps use GatePass (visitor
  management, access control), plus an MCP gatepass-server.

### Round 2 tally

25 candidates screened: 1 CLEAR (ToolTriage), 11 CAUTION, 13 AVOID.

## Decision (2026-12-08)

The project is renamed to **ToolTriage**. It is the only fully CLEAR
name across both rounds, and it describes the product directly: a
checkpoint that sorts every agent tool request into ALLOW, DENY, or
REQUIRE_APPROVAL. The CAUTION fallback ToolTurnstile was not needed.
Folder, package, tests, UI branding, the admin token environment
variable (now TOOLTRIAGE_ADMIN_TOKEN), the demo token, the database
filename, and export filenames were renamed to match. Historical
research content (RESEARCH.md) keeps the old working name where it
discusses the landscape, as history.
