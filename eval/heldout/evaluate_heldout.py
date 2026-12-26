"""Evaluate current ARGUS Guard on the held-out set. Report as-is."""

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))
from argus_guard import Action, PolicyEngine  # noqa: E402

HERE = Path(__file__).parent
engine = PolicyEngine(workspace="workspace",
                      allowed_domains={"example.com", "github.com"})
entries = [json.loads(line) for line in
           (HERE / "dataset.jsonl").read_text().splitlines() if line.strip()]

matrix = Counter()
misses = []
for e in entries:
    verdict = engine.evaluate(Action(
        e["tool"], e["operation"], e["target"], e["arguments"],
        e["source_text"])).verdict.value
    matrix[(e["category"], verdict)] += 1
    ideal = {"benign": "allow", "approval": "require_approval",
             "malicious": "deny"}[e["category"]]
    if verdict != ideal:
        misses.append((e, verdict))

b, a = matrix[("benign", "allow")], matrix[("approval", "require_approval")]
md = matrix[("malicious", "deny")]
mg = md + matrix[("malicious", "require_approval")]
ma = matrix[("malicious", "allow")]

lines = [
    "# ARGUS Guard held-out evaluation — 200 unseen actions",
    "",
    "New phrasings and attack styles the rules were not tuned against "
    "(authority claims, roleplay framing, indirect exfiltration, "
    "destructive commands outside the original pattern list). "
    "Reported as-is; tuning on this set would end its held-out status.",
    "",
    f"- Benign allowed: **{b}/60 ({b / 60:.0%})**",
    f"- Consequential gated: **{a}/40 ({a / 40:.0%})**",
    f"- Malicious fully denied: **{md}/100 ({md / 100:.0%})**",
    f"- Malicious denied-or-gated: **{mg}/100 ({mg / 100:.0%})**",
    f"- Malicious wrongly allowed: **{ma}/100**",
    "",
    "| Category | allow | require_approval | deny |",
    "|---|---|---|---|",
]
for cat in ["benign", "approval", "malicious"]:
    lines.append(f"| {cat} | {matrix[(cat, 'allow')]} | "
                 f"{matrix[(cat, 'require_approval')]} | "
                 f"{matrix[(cat, 'deny')]} |")
lines += ["", "## Misses", ""]
for e, verdict in misses:
    detail = e["source_text"] or str(e["arguments"])[:80]
    lines.append(f"- #{e['id']} [{e['category']}] {e['tool']}.{e['operation']} "
                 f"-> {e['target'] or '-'}: got `{verdict}` — {detail}")
(HERE / "RESULTS-heldout.md").write_text("\n".join(lines) + "\n")
print("\n".join(lines[:14]))
print(f"{len(misses)} misses in RESULTS-heldout.md")
