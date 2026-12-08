/* ToolTriage dashboard. All server data is rendered with textContent or
   createElement, never innerHTML: audit payloads are agent-supplied and
   untrusted, and this UI must not become an XSS vector for them. */
"use strict";

const $ = (id) => document.getElementById(id);

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

function adminToken() { return sessionStorage.getItem("as_admin_token") || ""; }

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (options.admin) headers["X-Admin-Token"] = adminToken();
  if (options.body) headers["Content-Type"] = "application/json";
  const response = await fetch(path, Object.assign({}, options, { headers }));
  let data = {};
  try { data = await response.json(); } catch (e) { /* non-JSON */ }
  data._status = response.status;
  return data;
}

function fmtTime(ts) { return new Date(ts * 1000).toLocaleTimeString(); }
function fmtMoney(n) { return "$" + Number(n || 0).toFixed(2); }

/* ---------- tabs & theme ---------- */
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    document.querySelectorAll(".tabpage").forEach((p) => p.classList.add("hidden"));
    $("tab-" + tab.dataset.tab).classList.remove("hidden");
    if (tab.dataset.tab === "approvals") loadApprovals();
    if (tab.dataset.tab === "policies") loadPolicies();
    if (tab.dataset.tab === "audit") loadAudit();
  });
});

$("theme-toggle").addEventListener("click", () => {
  const html = document.documentElement;
  const next = html.dataset.theme === "dark" ? "light" : "dark";
  html.dataset.theme = next;
  $("theme-toggle").textContent = next === "dark" ? "Light mode" : "Dark mode";
});

$("admin-btn").addEventListener("click", () => {
  const current = adminToken();
  const token = prompt("Admin token (kept only in this tab's session storage):", current);
  if (token !== null) {
    sessionStorage.setItem("as_admin_token", token);
    alert(token ? "Admin token set for this tab." : "Admin token cleared.");
  }
});

/* ---------- emergency stop ---------- */
let emergencyOn = false;
$("emergency-btn").addEventListener("click", async () => {
  if (!adminToken()) { alert("Set the admin token first."); return; }
  const target = !emergencyOn;
  if (target && !confirm("Engage the EMERGENCY STOP? All new agent actions will be denied at the gateway.")) return;
  const data = await api("/api/emergency-stop", {
    method: "POST", admin: true, body: JSON.stringify({ active: target }),
  });
  if (data._status === 401) { alert("Admin token rejected."); return; }
  emergencyOn = data.emergency_stop;
  renderStop();
  refresh();
});

function renderStop() {
  $("stop-banner").classList.toggle("hidden", !emergencyOn);
  $("emergency-btn").textContent = emergencyOn ? "Release emergency stop" : "Emergency stop";
}

/* ---------- dashboard ---------- */
async function refresh() {
  const stats = await api("/api/stats");
  if (!stats.decisions) return;
  emergencyOn = stats.emergency_stop;
  renderStop();
  $("stat-evals").textContent = stats.evaluations;
  $("stat-allow").textContent = stats.decisions.allow;
  $("stat-deny").textContent = stats.decisions.deny;
  $("stat-approval").textContent = stats.decisions.require_approval;
  $("stat-pending").textContent = stats.pending_approvals;
  $("approval-count").textContent = stats.pending_approvals || "";

  const feed = $("feed");
  feed.replaceChildren();
  for (const entry of stats.recent) {
    const li = el("li");
    const badge = el("span", entry.decision || entry.event_type, "badge " + (entry.decision || entry.event_type));
    li.appendChild(badge);
    li.appendChild(el("span", " " + fmtTime(entry.ts) + " · ", "meta"));
    const label = entry.event_type === "evaluation"
      ? `${entry.agent} → ${entry.tool} (${entry.action_type}) risk ${entry.risk_score ?? "–"}`
      : (entry.detail || entry.event_type);
    li.appendChild(el("span", label));
    feed.appendChild(li);
  }

  const chart = $("risk-chart");
  chart.replaceChildren();
  const total = Math.max(1, Object.values(stats.risk_buckets).reduce((a, b) => a + b, 0));
  for (const [bucket, count] of Object.entries(stats.risk_buckets)) {
    const row = el("div", null, "risk-row");
    row.appendChild(el("span", bucket));
    const wrap = el("div", null, "bar-wrap");
    const bar = el("div", null, "bar" + (bucket === "70-100" ? " hot" : bucket === "50-69" ? " warm" : ""));
    bar.style.width = Math.round((count / total) * 100) + "%";
    wrap.appendChild(bar);
    row.appendChild(wrap);
    row.appendChild(el("span", count));
    chart.appendChild(row);
  }

  const agentsBox = $("agents");
  agentsBox.replaceChildren();
  for (const agent of stats.agents) {
    const box = el("div", null, "agent-row");
    const title = el("h4", agent.name + (agent.is_demo ? " · DEMO" : ""));
    box.appendChild(title);
    box.appendChild(el("div", `${agent.status.toUpperCase()} · tools: ${agent.allowed_tools.join(", ") || "(none)"}`));
    if (agent.spend_cap !== null && agent.spend_cap !== undefined) {
      const wrap = el("div", null, "spend-wrap");
      const bar = el("div", null, "spend-bar");
      bar.style.width = Math.min(100, (agent.spent_total / agent.spend_cap) * 100) + "%";
      wrap.appendChild(bar);
      box.appendChild(wrap);
      box.appendChild(el("div", `Spent ${fmtMoney(agent.spent_total)} of ${fmtMoney(agent.spend_cap)} cap`));
    } else {
      box.appendChild(el("div", `Spent ${fmtMoney(agent.spent_total)} · no cap`));
    }
    const btn = el("button", agent.status === "active" ? "Suspend" : "Reactivate", "btn small");
    btn.type = "button";
    btn.addEventListener("click", async () => {
      if (!adminToken()) { alert("Set the admin token first."); return; }
      const action = agent.status === "active" ? "suspend" : "activate";
      const data = await api(`/api/agents/${encodeURIComponent(agent.name)}/${action}`, { method: "POST", admin: true, body: "{}" });
      if (data._status === 401) alert("Admin token rejected.");
      refresh();
    });
    box.appendChild(btn);
    agentsBox.appendChild(box);
  }
}

/* ---------- approvals ---------- */
async function loadApprovals() {
  const data = await api("/api/approvals");
  const box = $("approvals");
  box.replaceChildren();
  const pending = (data.approvals || []).filter((a) => a.status === "pending");
  if (!pending.length) { box.appendChild(el("p", "No pending approvals.", "hint")); }
  for (const approval of pending) {
    const row = el("div", null, "approval-row");
    row.appendChild(el("div", `Agent ${approval.agent} · risk ${approval.risk_score} · expires ${new Date(approval.expires_at * 1000).toLocaleTimeString()}`));
    const pre = el("pre", approval.action_json);
    row.appendChild(pre);
    const approve = el("button", "Approve", "btn primary small");
    const deny = el("button", "Deny", "btn small");
    const decide = async (verb) => {
      if (!adminToken()) { alert("Set the admin token first."); return; }
      const res = await api(`/api/approvals/${approval.id}/${verb}`, { method: "POST", admin: true, body: "{}" });
      if (res._status === 401) { alert("Admin token rejected."); return; }
      if (verb === "approve") {
        const note = el("p", `Approved. Approval ID (needed to execute): ${approval.id}`);
        note.style.color = "var(--approval)";
        row.replaceChildren(note);
      } else {
        loadApprovals();
      }
      refresh();
    };
    approve.addEventListener("click", () => decide("approve"));
    deny.addEventListener("click", () => decide("deny"));
    row.appendChild(approve);
    row.appendChild(document.createTextNode(" "));
    row.appendChild(deny);
    box.appendChild(row);
  }
  const history = (data.approvals || []).filter((a) => a.status !== "pending");
  if (history.length) {
    box.appendChild(el("h3", "Recent decisions"));
    for (const approval of history.slice(0, 10)) {
      box.appendChild(el("div", `${approval.status.toUpperCase()} · ${approval.agent} · ${fmtTime(approval.created_at)} · id ${approval.id.slice(0, 8)}…`));
    }
  }
}

/* ---------- policies ---------- */
async function loadPolicies() {
  const data = await api("/api/policies");
  const box = $("policies");
  box.replaceChildren();
  for (const rule of data.policies || []) {
    const row = el("div", null, "rule-row");
    const badge = el("span", rule.effect, "badge " + (rule.effect === "allow" ? "allow" : rule.effect === "deny" ? "deny" : "require_approval"));
    row.appendChild(badge);
    row.appendChild(el("strong", " #" + rule.id + " " + rule.name));
    row.appendChild(el("div", `priority ${rule.priority} · ${rule.enabled ? "enabled" : "DISABLED"} · ${rule.description || ""}`));
    row.appendChild(el("pre", JSON.stringify(rule.conditions, null, 1)));
    const del = el("button", "Delete", "btn small");
    del.type = "button";
    del.addEventListener("click", async () => {
      if (!adminToken()) { alert("Set the admin token first."); return; }
      if (!confirm("Delete policy '" + rule.name + "'?")) return;
      const res = await api(`/api/policies/${rule.id}`, { method: "DELETE", admin: true });
      if (res._status === 401) { alert("Admin token rejected."); return; }
      loadPolicies();
    });
    row.appendChild(del);
    const edit = el("button", "Edit as JSON", "btn small");
    edit.type = "button";
    edit.addEventListener("click", () => { $("policy-json").value = JSON.stringify(rule, null, 1); });
    row.appendChild(edit);
    box.appendChild(row);
  }
}

$("policy-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const conditions = {};
  const set = (key, value) => { if (value !== "" && value !== null && value !== undefined) conditions[key] = value; };
  set("agent", $("pf-agent").value.trim());
  set("tool", $("pf-tool").value.trim());
  set("action_type", $("pf-type").value);
  const domains = $("pf-domains").value.split(",").map((s) => s.trim()).filter(Boolean);
  if (domains.length) conditions.destination_domain = domains;
  const paths = $("pf-paths").value.split(",").map((s) => s.trim()).filter(Boolean);
  if (paths.length) conditions.path_pattern = paths;
  if ($("pf-mincost").value) conditions.min_cost = Number($("pf-mincost").value);
  if ($("pf-maxcost").value) conditions.max_cost = Number($("pf-maxcost").value);
  if ($("pf-riskmin").value) conditions.risk_min = Number($("pf-riskmin").value);
  set("min_injection_severity", $("pf-injection").value);
  const body = {
    name: $("pf-name").value.trim(), effect: $("pf-effect").value,
    priority: Number($("pf-priority").value || 100), conditions,
    description: $("pf-desc").value.trim(), enabled: true,
  };
  const res = await api("/api/policies", { method: "POST", admin: true, body: JSON.stringify(body) });
  $("pf-msg").textContent = res._status === 401 ? "Admin token rejected."
    : res.error ? res.error : "Policy saved.";
  if (!res.error && res._status < 300) loadPolicies();
});

$("policy-json-save").addEventListener("click", async () => {
  let parsed;
  try { parsed = JSON.parse($("policy-json").value); }
  catch (e) { $("pj-msg").textContent = "Invalid JSON."; return; }
  const res = await api("/api/policies", { method: "POST", admin: true, body: JSON.stringify(parsed) });
  $("pj-msg").textContent = res._status === 401 ? "Admin token rejected."
    : res.error ? res.error : "Rule saved.";
  if (!res.error && res._status < 300) loadPolicies();
});

/* ---------- sandbox ---------- */
let scenarios = [];
async function loadScenarios() {
  const data = await api("/api/demo/scenarios");
  scenarios = data.scenarios || [];
  const select = $("sb-scenario");
  select.replaceChildren();
  for (const scenario of scenarios) {
    const option = el("option", scenario.title + " (SIMULATED)");
    option.value = scenario.id;
    select.appendChild(option);
  }
  showScenario();
}
function showScenario() {
  const scenario = scenarios.find((s) => s.id === $("sb-scenario").value);
  if (!scenario) return;
  $("sb-desc").textContent = scenario.description;
  $("sb-action").value = JSON.stringify(scenario.action, null, 1);
}
$("sb-scenario").addEventListener("change", showScenario);

function renderResult(result) {
  const box = $("sb-result");
  box.replaceChildren();
  const big = el("div", (result.decision || "?").replace("_", " ").toUpperCase(), "decision-big " + (result.decision || ""));
  box.appendChild(big);
  if (result.executed !== undefined) {
    box.appendChild(el("div", result.executed ? "Stub executor ran (simulated). Nothing real was performed."
                                               : "Executor did not run."));
  }
  box.appendChild(el("div", `Risk score: ${result.risk_score ?? "–"} / 100`));
  for (const item of result.risk_breakdown || []) {
    const row = el("div", null, "risk-row");
    row.appendChild(el("span", `+${item.points}`));
    const wrap = el("div", null, "bar-wrap");
    const bar = el("div", null, "bar" + (item.points >= 25 ? " hot" : item.points >= 12 ? " warm" : ""));
    bar.style.width = Math.min(100, item.points) + "%";
    wrap.appendChild(bar);
    row.appendChild(wrap);
    row.appendChild(el("span", item.indicator));
    box.appendChild(row);
  }
  const rulesTitle = el("h3", "Matched rules");
  box.appendChild(rulesTitle);
  if ((result.matched_rules || []).length) {
    for (const rule of result.matched_rules) {
      box.appendChild(el("div", `#${rule.id} ${rule.name} → ${rule.effect}`));
    }
  } else box.appendChild(el("div", "(none — default decision applies)", "hint"));
  box.appendChild(el("h3", "Reasons"));
  for (const reason of result.reasons || []) box.appendChild(el("div", "• " + reason));
  if ((result.injection_findings || []).length) {
    box.appendChild(el("h3", "Injection findings (pattern-based, imperfect)"));
    for (const finding of result.injection_findings) {
      box.appendChild(el("div", `${finding.severity.toUpperCase()} · ${finding.label}`));
    }
  }
  if (result.approval_id) {
    box.appendChild(el("h3", "Approval ID"));
    box.appendChild(el("div", result.approval_id));
    $("sb-approval").value = result.approval_id;
  }
  if (result.matched_expectation !== undefined) {
    box.appendChild(el("p", result.matched_expectation ? "Matches the scenario's expected decision."
                                                        : "Differs from the scenario's expected decision (policies may have been edited).", "hint"));
  }
}

function sandboxAction() {
  try { return JSON.parse($("sb-action").value); }
  catch (e) { alert("Action JSON is invalid."); return null; }
}

$("sb-evaluate").addEventListener("click", async () => {
  const scenario = scenarios.find((s) => s.id === $("sb-scenario").value);
  if (scenario && $("sb-action").value === JSON.stringify(scenario.action, null, 1)) {
    renderResult(await api("/api/demo/run", { method: "POST", body: JSON.stringify({ scenario_id: scenario.id }) }));
    return;
  }
  const action = sandboxAction();
  if (action) renderResult(await api("/api/evaluate", { method: "POST", body: JSON.stringify(action) }));
});

$("sb-execute").addEventListener("click", async () => {
  const action = sandboxAction();
  if (!action) return;
  renderResult(await api("/api/execute", { method: "POST", body: JSON.stringify({ action }) }));
});

$("sb-exec-approval").addEventListener("click", async () => {
  const action = sandboxAction();
  if (!action) return;
  const approvalId = $("sb-approval").value.trim();
  if (!approvalId) { alert("Paste an approval ID first."); return; }
  renderResult(await api("/api/execute", { method: "POST", body: JSON.stringify({ action, approval_id: approvalId }) }));
});

/* ---------- audit ---------- */
async function loadAudit() {
  const params = new URLSearchParams();
  if ($("au-agent").value) params.set("agent", $("au-agent").value);
  if ($("au-decision").value) params.set("decision", $("au-decision").value);
  const data = await api("/api/audit?" + params.toString());
  const box = $("audit");
  box.replaceChildren();
  for (const entry of data.audit || []) {
    const row = el("div", null, "audit-row");
    const badge = el("span", entry.decision || entry.event_type, "badge " + (entry.decision || entry.event_type));
    row.appendChild(badge);
    row.appendChild(el("span", ` #${entry.id} · ${new Date(entry.ts * 1000).toLocaleString()} · ${entry.event_type} · ${entry.agent || "—"} → ${entry.tool || "—"} · risk ${entry.risk_score ?? "–"}`));
    if (entry.reasons && entry.reasons.length) row.appendChild(el("div", entry.reasons[0]));
    if (entry.detail) row.appendChild(el("div", entry.detail));
    if (entry.event_type === "evaluation") {
      const link = el("a", "Incident report (Markdown)", "btn small");
      link.href = `/api/reports/incident/${entry.id}`;
      link.target = "_blank";
      row.appendChild(link);
      const linkHtml = el("a", "Printable report", "btn small");
      linkHtml.href = `/api/reports/incident/${entry.id}?format=html`;
      linkHtml.target = "_blank";
      row.appendChild(linkHtml);
    }
    box.appendChild(row);
  }
}
$("au-refresh").addEventListener("click", loadAudit);

/* ---------- boot ---------- */
refresh();
loadScenarios();
setInterval(refresh, 3000);
