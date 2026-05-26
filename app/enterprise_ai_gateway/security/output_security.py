from __future__ import annotations

from dataclasses import dataclass

from enterprise_ai_gateway.dlp.detector import DLPDetector, SensitiveDataEvent
from enterprise_ai_gateway.security.prompt_security import PromptFinding, PromptSecurityAnalyzer


@dataclass(frozen=True)
class OutputSecurityResult:
    status: str
    sanitized_text: str
    prompt_findings: list[PromptFinding]
    dlp_events: list[SensitiveDataEvent]

    @property
    def finding_count(self) -> int:
        return len(self.prompt_findings) + len(self.dlp_events)


class OutputSecurityScanner:
    def __init__(self) -> None:
        self.prompt_security = PromptSecurityAnalyzer()
        self.dlp = DLPDetector()

    def scan(self, response_text: str) -> OutputSecurityResult:
        prompt_result = self.prompt_security.analyze(response_text)
        dlp_result = self.dlp.mask(prompt_result.sanitized_prompt)
        status = "blocked" if prompt_result.status == "blocked" or dlp_result.events else "allowed"
        return OutputSecurityResult(
            status=status,
            sanitized_text=dlp_result.masked_prompt,
            prompt_findings=prompt_result.findings,
            dlp_events=dlp_result.events,
        )
