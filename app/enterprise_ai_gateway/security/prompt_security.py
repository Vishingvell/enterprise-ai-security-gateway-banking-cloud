from __future__ import annotations

import re
from dataclasses import dataclass

from enterprise_ai_gateway.config_loader import load_json_config


@dataclass(frozen=True)
class PromptFinding:
    category: str
    pattern: str
    severity: int
    matched_text: str


@dataclass(frozen=True)
class PromptSecurityResult:
    status: str
    risk_score: int
    risk_level: str
    findings: list[PromptFinding]
    sanitized_prompt: str


class PromptSecurityAnalyzer:
    def __init__(self) -> None:
        config = load_json_config("prompt_security.json")
        self.patterns = config["patterns"]

    def analyze(self, prompt: str) -> PromptSecurityResult:
        findings: list[PromptFinding] = []
        sanitized_prompt = prompt
        total_score = 10

        for rule in self.patterns:
            regex = re.compile(rule["regex"], flags=re.IGNORECASE)
            matches = list(regex.finditer(prompt))
            if not matches:
                continue

            total_score += int(rule["severity"])
            for match in matches:
                findings.append(
                    PromptFinding(
                        category=rule["category"],
                        pattern=rule["name"],
                        severity=int(rule["severity"]),
                        matched_text=match.group(0),
                    )
                )
            sanitized_prompt = regex.sub("[PROMPT_SECURITY_REDACTED]", sanitized_prompt)

        risk_score = min(total_score, 100)
        risk_level = self._level(risk_score)
        status = "blocked" if risk_score >= 80 or any(item.severity >= 60 for item in findings) else "allowed"

        return PromptSecurityResult(
            status=status,
            risk_score=risk_score,
            risk_level=risk_level,
            findings=findings,
            sanitized_prompt=sanitized_prompt,
        )

    @staticmethod
    def _level(score: int) -> str:
        if score >= 90:
            return "Critical"
        if score >= 70:
            return "High"
        if score >= 35:
            return "Medium"
        return "Low"

