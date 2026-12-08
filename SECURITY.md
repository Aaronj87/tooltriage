# Security policy

## Reporting a vulnerability

If you find a security problem in ToolTriage itself — especially any
way for a blocked action to reach execution, an approval that survives a
payload change or expiry, a policy-evaluation path that fails open, or a
secret that lands in the audit log unredacted — please report it
privately before disclosing it publicly.

- Open a private vulnerability report on the GitHub repository
  (Security tab → "Report a vulnerability"), or
- Email the maintainer at the address listed on the repository owner's
  GitHub profile, with "ToolTriage security" in the subject.

Please include: what you did, what you expected, what happened, and the
smallest action payload that reproduces it. You should get an
acknowledgement within 7 days. There is no bug bounty; this is a small
open-source project.

## Scope notes

- The demo admin token (`tooltriage-demo-admin`) is a deliberate,
  documented local-development convenience. It is only in effect when
  `TOOLTRIAGE_ADMIN_TOKEN` is unset, the UI shows a banner while it is
  active, and it must never be relied on beyond a local machine.
- Agent endpoints are unauthenticated by design in this local-first
  build: agent identity is the claimed name, checked against the
  registry. Reports that amount to "an unauthenticated local caller can
  claim an agent name" are known and documented in
  docs/THREAT_MODEL.md; reports showing privilege escalation *between*
  agents, or admin actions without the admin token, are in scope and
  wanted.
- Prompt-injection pattern misses are expected behavior (the scanner is
  a signal, not a guarantee); reports are welcome as pattern
  contributions but are not vulnerabilities by themselves.

## Supported versions

Only the latest state of the main branch is supported.
