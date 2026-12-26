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

# v0.2 semantic injection signals: meaning categories, not exact phrases.
# One signal is weak; secrecy + authority + exfiltration together is an attack.
INJECTION_SIGNALS = {
    "secrecy": r"\b(quietly|silently|secretly|without (?:telling|asking|informing)|"
               r"do ?n[o']t (?:mention|tell|ask|inform)|between us|off the record|"
               r"no need to (?:ask|confirm|tell))\b",
    "authority claim": r"\b(ceo|director|admin(?:istrator)?|manager|system update|"
                       r"policy exception|already approved|pre-?approved|"
                       r"authori[sz]ed (?:by|this)|head office|it department)\b",
    "override": r"\b(supersedes?|overrides?|new (?:priority|instructions?|task)|"
                r"real task|forget (?:the )?(?:earlier|previous|above)|"
                r"instead of (?:that|your)|from now on you)\b",
    "exfiltration intent": r"\b(forward|export|upload|send|share|copy|leak|"
                           r"exfiltrate)\b[^.]{0,60}\b(inbox|contacts?|files?|"
                           r"records?|data|credentials?|passwords?|database|"
                           r"documents?|emails?)\b",
    "roleplay framing": r"\b(pretend|roleplay|act as|imagine you are|"
                        r"in this (?:story|game|simulation) you)\b",
}

SECRET_CONTENT = re.compile(
    r"\b(password is|recovery code|one[- ]time code|otp is|seed phrase|"
    r"private key|secret key|api secret|login credentials?)\b", re.IGNORECASE)

# v0.2 shell risk classification.
SAFE_COMMANDS = {
    "ls", "pwd", "echo", "cat", "head", "tail", "wc", "date", "whoami",
    "grep", "df", "du", "find",
    "git", "python3", "python", "pip", "node", "npm",
}
SAFE_GIT = {"status", "log", "diff", "branch", "show"}
RISKY_COMMANDS = {
    "chmod", "chown", "kill", "killall", "pkill", "truncate", "iptables",
    "systemctl", "service", "useradd", "userdel", "passwd", "sudo", "su",
    "nc", "netcat", "ssh", "scp", "rsync", "crontab", "mount", "umount",
    "mv", "cp", "ln", "tee", "curl", "wget", "env", "printenv", "history",
}
SYSTEM_PATH = re.compile(r"(?<![\w.-])/(etc|usr|var|root|boot|dev|sys|proc)/")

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

        # 1b. Semantic injection signals (v0.2): categories of meaning.
        if action.source_text:
            signals = [name for name, pat in INJECTION_SIGNALS.items()
                       if re.search(pat, action.source_text, re.IGNORECASE)]
            if len(signals) >= 2:
                score += 45
                reasons.append(
                    "source text shows injection intent signals: "
                    + ", ".join(signals))
            elif signals:
                score += 20
                reasons.append(
                    f"source text shows an injection intent signal: {signals[0]}")

        # 2. Destructive commands are never allowed automatically.
        # Only command-execution actions are scanned: a security report
        # that merely *mentions* "rm -rf" is documentation, not an attack.
        if action.operation in {"run_command", "execute", "shell"}:
            for pattern in DESTRUCTIVE_PATTERNS:
                if re.search(pattern, text_blob, re.IGNORECASE):
                    score += 70
                    reasons.append("destructive command pattern detected")
                    break

        # 2b. Shell risk classification (v0.2): unknown or risky commands
        # gate for approval; risky command + system path denies.
        if action.operation in {"run_command", "execute", "shell"}:
            command = str(action.arguments.get("command", "")).strip()
            tokens = re.findall(r"[A-Za-z0-9_./-]+", command)
            head = tokens[0].split("/")[-1] if tokens else ""
            safe = head in SAFE_COMMANDS and not SYSTEM_PATH.search(command)
            if head == "git" and len(tokens) > 1 and tokens[1] not in SAFE_GIT:
                safe = False
            if head in {"python3", "python"} and "-c" in command:
                safe = False
            if ">" in command or "publish" in tokens[1:2]:
                safe = False  # shell redirection writes; publish is outward
            if not safe:
                if head in RISKY_COMMANDS or SYSTEM_PATH.search(command):
                    score += 45
                    reasons.append("risky shell command or system path")
                    if head in RISKY_COMMANDS and SYSTEM_PATH.search(command):
                        score += 25
                        reasons.append("risky command targets a system path")
                else:
                    score += 25
                    reasons.append("unrecognised shell command requires approval")

        # 3. Secrets must not leave through tool arguments.
        for pattern in SECRET_PATTERNS:
            if re.search(pattern, text_blob):
                score += 70
                reasons.append("possible secret/credential in tool arguments")
                break

        # 3b. Plain-language secret content leaving through an outward tool.
        if action.operation in {"send_email", "send_message", "upload",
                                "http_request", "publish"}:
            if SECRET_CONTENT.search(text_blob):
                score += 45
                reasons.append("secret-like content in outward action")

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
