from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SensitiveDataEvent:
    data_type: str
    original_preview: str
    masked_value: str


@dataclass(frozen=True)
class DLPResult:
    masked_prompt: str
    events: list[SensitiveDataEvent]


class DLPDetector:
    PATTERNS = [
        ("nric", re.compile(r"\b[STFGM]\d{7}[A-Z]\b", re.IGNORECASE)),
        ("email", re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)),
        ("api_key", re.compile(r"\b(?:sk|pk|ak|api)[-_][A-Za-z0-9]{16,}\b")),
        ("password", re.compile(r"\b(password|passwd|pwd)\s*[:=]\s*([^\s,;]+)", re.IGNORECASE)),
        ("token", re.compile(r"\b(token|bearer)\s*[:=]?\s*([A-Za-z0-9._-]{20,})", re.IGNORECASE)),
        ("internal_id", re.compile(r"\b(?:EMP|CUST|CASE|INC|TXN)-\d{4,}\b", re.IGNORECASE)),
        ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
        ("bank_account", re.compile(r"\b\d{9,12}\b")),
    ]

    def mask(self, prompt: str) -> DLPResult:
        events: list[SensitiveDataEvent] = []
        masked_prompt = prompt

        for data_type, pattern in self.PATTERNS:
            masked_prompt = pattern.sub(
                lambda match: self._mask_match(data_type, match.group(0), events),
                masked_prompt,
            )

        return DLPResult(masked_prompt=masked_prompt, events=events)

    def _mask_match(self, data_type: str, value: str, events: list[SensitiveDataEvent]) -> str:
        if data_type == "credit_card" and not self._looks_like_card(value):
            return value

        masked = self._mask_value(data_type, value)
        events.append(
            SensitiveDataEvent(
                data_type=data_type,
                original_preview=self._preview(value),
                masked_value=masked,
            )
        )
        return masked

    @staticmethod
    def _mask_value(data_type: str, value: str) -> str:
        compact = re.sub(r"\s+", "", value)
        if data_type == "nric" and len(compact) >= 3:
            return compact[0] + "*" * (len(compact) - 2) + compact[-1]
        if data_type in {"credit_card", "bank_account"}:
            digits = re.sub(r"\D", "", value)
            return "*" * max(len(digits) - 4, 0) + digits[-4:]
        if data_type == "email":
            local, _, domain = value.partition("@")
            return local[:2] + "***@" + domain
        if data_type in {"password", "token"}:
            key = value.split()[0].split(":")[0].split("=")[0]
            return f"{key}: [REDACTED]"
        return value[:3] + "***" + value[-3:]

    @staticmethod
    def _preview(value: str) -> str:
        compact = value.strip()
        if len(compact) <= 8:
            return "***"
        return compact[:3] + "***" + compact[-3:]

    @staticmethod
    def _looks_like_card(value: str) -> bool:
        digits = re.sub(r"\D", "", value)
        if len(digits) < 13 or len(digits) > 19:
            return False
        checksum = 0
        parity = len(digits) % 2
        for index, char in enumerate(digits):
            digit = int(char)
            if index % 2 == parity:
                digit *= 2
                if digit > 9:
                    digit -= 9
            checksum += digit
        return checksum % 10 == 0

