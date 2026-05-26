from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RiskResult:
    score: int
    level: str
    reasons: list[str]


class RiskScoringEngine:
    def score(
        self,
        *,
        prompt_risk_score: int,
        sensitive_data_count: int,
        rbac_allowed: bool,
        anomaly_score: float,
        anomaly_is_alert: bool,
        repeated_blocked_count: int,
    ) -> RiskResult:
        score = max(10, int(prompt_risk_score * 0.65))
        reasons: list[str] = []

        if prompt_risk_score >= 70:
            reasons.append("Prompt injection or policy bypass indicators detected")
            score += 20

        if sensitive_data_count:
            reasons.append(f"{sensitive_data_count} sensitive data event(s) detected by DLP")
            score += min(25, 8 * sensitive_data_count)

        if not rbac_allowed:
            reasons.append("Unauthorized role attempted to access restricted AI use case")
            score += 30

        if anomaly_is_alert:
            reasons.append(f"Anomalous usage behavior detected with {anomaly_score:.0f}/100 confidence")
            score += 18

        if repeated_blocked_count >= 3:
            reasons.append("Employee has repeated blocked gateway attempts")
            score += min(20, repeated_blocked_count * 3)

        if not reasons:
            reasons.append("Request aligns with baseline security policy")

        capped_score = min(score, 100)
        return RiskResult(score=capped_score, level=self._level(capped_score), reasons=reasons)

    @staticmethod
    def _level(score: int) -> str:
        if score >= 90:
            return "Critical"
        if score >= 70:
            return "High"
        if score >= 35:
            return "Medium"
        return "Low"

