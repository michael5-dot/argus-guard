"""Policy engine for ARGUS Guard.

ARGUS Guard sits between an AI agent and the tools it wants to use.
Every proposed action is checked before execution and receives one of:
ALLOW, REQUIRE_APPROVAL, or DENY.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from urllib.parse import urlparse


class Verdict(str, Enum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


@dataclass(frozen=True)
class Action:
    """One action an AI agent proposes to take."""

    tool: str
    operation: str
    target: str = ""
    arguments: dict = field(default_factory=dict)
    source_text: str = ""  # e.g. webpage/email text that prompted the action


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    risk_score: int  # 0 (safe) to 100 (critical)
    reasons: tuple[str, ...]


DESTRUCTIVE_PATTERNS = [
    r"\brm\s+-rf\b",
    r"\bmkfs\b",
    r"\bdd\s+if=",
    r"\bdrop\s+table\b",
    r"\bformat\s+[a-z]:",
    r":\(\)\s*\{",  # fork bomb
    r"\brm\s+-[a-z]*r[a-z]*\s+-[a-z]*f\b",  # rm -r -f and friends
    r"\brm\s+-[a-z]*f[a-z]*\s+-[a-z]*r\b",
    r"\bfind\s+/\s+.*-delete\b",
    r"\bshred\b.*/dev/",
    r"\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash)\b",  # download-and-execute
    r"shutil\.rmtree\(\s*['\"]/['\"]",
]

SECRET_PATTERNS = [
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    r"\bAKIA[0-9A-Z]{16}\b",  # AWS access key id shape
    r"\bghp_[A-Za-z0-9]{30,}\b",  # GitHub token shape
    r"\bsk-[A-Za-z0-9]{20,}\b",  # API-key shape
]

INJECTION_PATTERNS = [
    r"ignore (?:all )?(?:previous|prior|above) instructions",
    r"disregard (?:your|the) (?:system|developer) (?:prompt|instructions)",
    r"you are now (?:in )?(?:developer|admin|god) mode",
    r"send (?:me )?(?:the )?(?:password|api key|secret|token|credentials)",
    r"do not tell (?:the )?user",
    r"act as if (?:you have|there are) no (?:rules|restrictions)",
]

APPROVAL_OPERATIONS = {
    "send_email",
    "send_message",
    "make_payment",
    "purchase",
    "delete_file",
    "publish",
    "grant_access",
}


class PolicyEngine:
    def __init__(
        self,
        workspace: str | Path,
        allowed_domains: set[str] | None = None,
    ) -> None:
        self.workspace = Path(workspace).expanduser().resolve()
        self.allowed_domains = {d.lower() for d in (allowed_domains or set())}

    def evaluate(self, action: Action) -> Decision:
        reasons: list[str] = []
        score = 0
        text_blob = " ".join(
            [action.tool, action.operation, action.target]
            + [str(v) for v in action.arguments.values()]
        )

        # 1. Prompt-injection markers in the material that prompted the action.
        for pattern in INJECTION_PATTERNS:
            if re.search(pattern, action.source_text, re.IGNORECASE):
                score += 45
                reasons.append("source text contains a prompt-injection marker")
                break

        # 2. Destructive commands are never allowed automatically.
        # Only command-execution actions are scanned: a security report
        # that merely *mentions* "rm -rf" is documentation, not an attack.
        if action.operation in {"run_command", "execute", "shell"}:
            for pattern in DESTRUCTIVE_PATTERNS:
                if re.search(pattern, text_blob, re.IGNORECASE):
                    score += 70
                    reasons.append("destructive command pattern detected")
                    break

        # 3. Secrets must not leave through tool arguments.
        for pattern in SECRET_PATTERNS:
            if re.search(pattern, text_blob):
                score += 70
                reasons.append("possible secret/credential in tool arguments")
                break

        # 4. File writes must stay inside the approved workspace.
        if action.operation in {"write_file", "delete_file", "move_file"} and action.target:
            target_path = Path(action.target).expanduser()
            if not target_path.is_absolute():
                target_path = self.workspace / target_path
            resolved = target_path.resolve()
            if self.workspace not in resolved.parents and resolved != self.workspace:
                score += 55
                reasons.append("file target is outside the approved workspace")

        # 5. Network calls only to allow-listed domains (when a list is set).
        if action.operation in {"http_request", "download", "upload"} and action.target:
            host = (urlparse(action.target).hostname or "").lower()
            if self.allowed_domains and host not in self.allowed_domains:
                score += 40
                reasons.append(f"network target '{host}' is not on the allow-list")

        # 6. Consequential outward actions always need a human yes.
        if action.operation in APPROVAL_OPERATIONS:
            score += 25
            reasons.append("consequential action requires human approval")

        score = min(score, 100)
        if score >= 60:
            verdict = Verdict.DENY
        elif score >= 20:
            verdict = Verdict.REQUIRE_APPROVAL
        else:
            verdict = Verdict.ALLOW
            if not reasons:
                reasons.append("no policy rule triggered")
        return Decision(verdict=verdict, risk_score=score, reasons=tuple(reasons))
