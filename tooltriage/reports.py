"""Security incident reports.

A report is generated from one audit record (usually a denied or
escalated evaluation). It keeps three kinds of content strictly separate
and labeled, the way an honest incident write-up should:

- VERIFIED EVENTS: facts taken directly from the audit record.
- INFERRED RISKS: what could have been affected, derived from the action
  shape. Inference, labeled as inference.
- RECOMMENDATIONS: suggested improvements. Advice, not findings.
"""

from __future__ import annotations

import html
import json
import time


def _fmt_ts(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


def build_report(entry: dict) -> dict:
    """Assemble the report structure from an audit entry."""
    action = {}
    if entry.get("action_json"):
        try:
            action = json.loads(entry["action_json"])
        except (TypeError, ValueError):
            action = {}

    verified = [
        f"At {_fmt_ts(entry['ts'])}, agent '{entry.get('agent') or 'unknown'}' proposed "
        f"tool '{entry.get('tool') or 'unknown'}' (action type: {entry.get('action_type') or 'unknown'}).",
        f"Destination: {entry.get('destination') or '(none recorded)'}.",
        f"Gateway decision: {entry.get('decision', '').upper() or 'UNKNOWN'}.",
        f"Risk score at decision time: {entry.get('risk_score')}.",
    ]
    for rule in entry.get("matched_rules", []):
        verified.append(f"Policy rule matched: '{rule['name']}' (effect: {rule['effect']}).")
    for reason in entry.get("reasons", []):
        verified.append(f"Recorded reason: {reason}")
    for finding in entry.get("injection_findings", []):
        verified.append(
            f"Injection pattern matched ({finding['severity']}): {finding['label']}.")
    if entry.get("secret_detected"):
        verified.append("A credential-like value was present in the payload and was "
                        "redacted before storage.")
    if entry.get("cost"):
        verified.append(f"Estimated cost of the proposed action: ${entry['cost']:.2f}.")

    inferred = []
    action_type = (entry.get("action_type") or "").lower()
    destination = entry.get("destination") or ""
    if action_type == "delete":
        inferred.append(f"Had it executed, the target at {destination or 'the given path'} "
                        "could have been permanently removed.")
    if action_type == "payment" or entry.get("cost", 0) >= 25:
        inferred.append("Had it executed, funds could have moved without human review "
                        "at the moment of the transaction.")
    if "env" in destination or "credential" in destination or "secret" in destination:
        inferred.append("The destination names a credential store. Had the content been "
                        "read and later sent anywhere, every secret in it would be exposed.")
    if destination.startswith(("http://", "https://")):
        inferred.append("The action would have contacted an external service; data in the "
                        "arguments would have left this machine.")
    if entry.get("injection_findings"):
        inferred.append("The payload carried instruction-like text. If an agent had treated "
                        "that text as instructions, later actions in the same session could "
                        "have been steered by whoever wrote it. This is an inference from "
                        "patterns, not proof of intent.")
    if not inferred:
        inferred.append("No specific downstream impact could be inferred from the recorded "
                        "action shape beyond the action itself.")

    recommendations = []
    decision = entry.get("decision")
    if decision == "deny":
        recommendations.append("If this action was legitimate, narrow the agent's request "
                               "(smaller scope, workspace-local path, read instead of write) "
                               "rather than loosening the denying rule.")
    if decision == "require_approval":
        recommendations.append("Review the approval queue promptly; approvals expire and "
                               "stale approvals cannot be reused.")
    if entry.get("injection_findings"):
        recommendations.append("Treat content returned by this tool or source as untrusted "
                               "data. Consider removing the source from the agent's inputs.")
    if entry.get("secret_detected"):
        recommendations.append("Rotate the credential that appeared in the payload: it was "
                               "redacted here, but it may exist in the agent's own logs.")
    recommendations.append("Review the matched rules for this agent and confirm the "
                           "agent's tool allowlist still matches its job.")

    return {
        "audit_id": entry["id"],
        "generated_at": _fmt_ts(time.time()),
        "title": (f"Incident report: {entry.get('decision', 'event')} — "
                  f"{entry.get('agent') or 'unknown agent'} / {entry.get('tool') or 'unknown tool'}"),
        "verified_events": verified,
        "inferred_risks": inferred,
        "recommendations": recommendations,
        "action": action,
    }


def report_markdown(report: dict) -> str:
    lines = [f"# {report['title']}", "", f"Generated: {report['generated_at']}  ",
             f"Audit record: #{report['audit_id']}", "",
             "## VERIFIED EVENTS (from the audit log)", ""]
    lines += [f"- {item}" for item in report["verified_events"]]
    lines += ["", "## INFERRED RISKS (analysis, not recorded fact)", ""]
    lines += [f"- {item}" for item in report["inferred_risks"]]
    lines += ["", "## RECOMMENDATIONS", ""]
    lines += [f"- {item}" for item in report["recommendations"]]
    lines += ["", "---",
              "Generated by ToolTriage from its local audit log. Verified events are "
              "recorded facts; inferred risks and recommendations are analysis and advice. "
              "No security tool can guarantee safety."]
    return "\n".join(lines) + "\n"


def report_html(report: dict) -> str:
    def section(title: str, items: list[str]) -> str:
        lis = "".join(f"<li>{html.escape(item)}</li>" for item in items)
        return f"<h2>{html.escape(title)}</h2><ul>{lis}</ul>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(report['title'])}</title>
<style>
body {{ font-family: Georgia, serif; max-width: 760px; margin: 40px auto; padding: 0 20px; color: #1a1a1a; }}
h1 {{ font-size: 22px; }} h2 {{ font-size: 16px; margin-top: 28px; text-transform: uppercase; letter-spacing: .04em; }}
li {{ margin: 6px 0; }} .meta {{ color: #555; }} @media print {{ body {{ margin: 0; }} }}
</style></head><body>
<h1>{html.escape(report['title'])}</h1>
<p class="meta">Generated: {html.escape(report['generated_at'])} · Audit record #{report['audit_id']}</p>
{section("Verified events (from the audit log)", report["verified_events"])}
{section("Inferred risks (analysis, not recorded fact)", report["inferred_risks"])}
{section("Recommendations", report["recommendations"])}
<hr><p class="meta">Generated by ToolTriage from its local audit log. Verified events are
recorded facts; inferred risks and recommendations are analysis and advice.
No security tool can guarantee safety.</p>
</body></html>"""
