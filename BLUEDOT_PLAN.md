# BlueDot Career Transition Grant — ARGUS Guard plan

Prepared 26 December 2026. Nothing submitted. This is the working plan to
build evidence first, then apply — not a cold application.

## The idea in one paragraph

AI agents are gaining real power: email, files, payments, code execution.
The security layer that decides what an agent may do, what needs a human yes,
and what must be blocked is still immature. ARGUS Guard is that checkpoint:
a policy engine + tamper-evident audit log between an agent and its tools.
It extends my ARGUS research (autonomous intrusion detection, Python/Scapy)
from defending networks to defending against compromised or mistaken agents.

## Hypothesis to test

A transparent, rule-based policy checkpoint with human-approval gates can
block the majority of prompt-injection-driven harmful actions in a labelled
test set while keeping false positives low enough that users leave it on.
If rules alone plateau, measure exactly where, then add semantic detection.

## Evidence already in hand (truthful)

- BSc Computer Science, Caleb University (2023); MSc Cybersecurity in
  progress, CGPA 4.60/5.0, expected February 2027.
- ARGUS autonomous cyber-defense project (Python/Scapy IDS; ~96% simulated
  damage reduction — simulation only, stated as such).
- ARGUS Guard v0.1 prototype: policy engine, audit log, tests, demo
  (built 26 Dec 2026 with AI assistance — disclose this honestly).
- Cybersecurity certificates (COPHILD, IBM) and NYSC IT teaching year.

## 12-week build-and-evidence sprint (before applying)

Weeks 1–2: Publish ARGUS Guard on GitHub with README + demo. Write one
public post: "What happens when a webpage tells your AI agent to email your
password?" with real demo output.
Weeks 3–4: Build labelled test set (200+ actions: benign, injection-driven,
destructive, exfiltration). Publish precision/recall + false-positive rate.
Weeks 5–6: BlueDot AI safety / AI security course material; weekly notes
published. Apply to AI Security Bootcamp if eligible (deadline was
17 Jan 2027 for Mar 2027 cohort — verify before relying on it).
Weeks 7–9: Semantic detection layer; re-run evaluation; publish comparison.
Weeks 10–11: One adapter for a real agent framework; get 3–5 outside users
to try it; collect feedback quotes.
Week 12: Write up results, finalise grant application with real numbers.

## Grant-period plan (if funded, ~6 months full-time)

1. Harden ARGUS Guard: permission profiles, MCP adapter, egress monitoring.
2. Independent evaluation with a larger, adversarial test set.
3. Open-source release + documentation + community feedback loop.
4. Monthly public progress reports; final report with measured results.

## Budget shape (confirm real numbers before applying)

Ask only what the plan needs. Indicative 6-month full-time budget to refine:
living costs in Lagos, laptop/equipment, internet/power, course fees,
conference/bootcamp travel, evaluation tooling. A credible ask is likely in
the $25k–$45k range — far below the $200k ceiling, which strengthens the
application. Final figures must be Olakunle's real costs.

## Risks / honest answers

- "No prior AI safety experience": true — that is what the grant is for;
  the bridge is cybersecurity → AI security, with ARGUS as evidence.
- "Rules can be evaded": true — the plan measures evasion and adds layers.
- Full-time commitment: grant requires going full-time on the transition;
  confirm timing against MSc completion (Feb 2027) and job applications.

## Next actions

1. Olakunle reviews the prototype and this plan; learn to explain every part.
2. Publish to GitHub under @michael5-dot (new repo, honest README).
3. Start the labelled test set + first public write-up.
4. Re-check BlueDot page + AISB eligibility/deadlines before applying.
