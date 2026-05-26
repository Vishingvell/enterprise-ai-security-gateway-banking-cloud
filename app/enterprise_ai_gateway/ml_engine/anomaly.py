from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class AnomalyResult:
    score: float
    is_alert: bool
    explanation: str


class UsageAnomalyDetector:
    def __init__(self) -> None:
        self.model = None
        self._load_model()

    def evaluate(
        self,
        *,
        timestamp: datetime,
        role: str,
        prompt_length: int,
        sensitive_data_count: int,
        prompt_risk_score: int,
        recent_request_count: int,
    ) -> AnomalyResult:
        features = [
            timestamp.hour,
            prompt_length,
            sensitive_data_count,
            prompt_risk_score,
            recent_request_count,
            self._role_code(role),
        ]

        if self.model is None:
            return self._rule_based(timestamp, prompt_length, sensitive_data_count, prompt_risk_score, recent_request_count)

        decision = int(self.model.predict([features])[0])
        raw_score = float(self.model.decision_function([features])[0])
        confidence = max(0.0, min(100.0, (0.10 - raw_score) * 320))
        reasons = self._explain(timestamp, prompt_length, sensitive_data_count, prompt_risk_score, recent_request_count)
        is_alert = decision == -1 or confidence >= 65
        return AnomalyResult(
            score=round(confidence, 2),
            is_alert=is_alert,
            explanation="; ".join(reasons) if reasons else "Usage resembles trained baseline",
        )

    def _load_model(self) -> None:
        try:
            import numpy as np
            from sklearn.ensemble import IsolationForest
        except Exception:
            self.model = None
            return

        rng = np.random.default_rng(42)
        rows = []
        for _ in range(700):
            rows.append(
                [
                    int(rng.integers(8, 19)),
                    int(max(20, rng.normal(420, 210))),
                    int(rng.choice([0, 0, 0, 1])),
                    int(max(5, rng.normal(18, 12))),
                    int(max(1, rng.normal(7, 4))),
                    int(rng.integers(1, 6)),
                ]
            )

        self.model = IsolationForest(n_estimators=160, contamination=0.07, random_state=42)
        self.model.fit(rows)

    def _rule_based(
        self,
        timestamp: datetime,
        prompt_length: int,
        sensitive_data_count: int,
        prompt_risk_score: int,
        recent_request_count: int,
    ) -> AnomalyResult:
        score = 0
        reasons = self._explain(timestamp, prompt_length, sensitive_data_count, prompt_risk_score, recent_request_count)
        if timestamp.hour < 6 or timestamp.hour > 22:
            score += 35
        if prompt_length > 1800:
            score += 25
        score += min(25, sensitive_data_count * 10)
        if prompt_risk_score >= 70:
            score += 25
        if recent_request_count > 25:
            score += 20
        return AnomalyResult(float(min(score, 100)), score >= 55, "; ".join(reasons) if reasons else "Rule baseline normal")

    @staticmethod
    def _role_code(role: str) -> int:
        return {
            "fraud_analyst": 1,
            "compliance_officer": 2,
            "cybersecurity_team": 3,
            "customer_service": 4,
            "admin": 5,
        }.get(role, 0)

    @staticmethod
    def _explain(
        timestamp: datetime,
        prompt_length: int,
        sensitive_data_count: int,
        prompt_risk_score: int,
        recent_request_count: int,
    ) -> list[str]:
        reasons: list[str] = []
        if timestamp.hour < 6 or timestamp.hour > 22:
            reasons.append("Access outside normal business hours")
        if prompt_length > 1800:
            reasons.append("Prompt length exceeds normal baseline")
        if sensitive_data_count:
            reasons.append("Sensitive data was present in prompt")
        if prompt_risk_score >= 70:
            reasons.append("Prompt security score is elevated")
        if recent_request_count > 25:
            reasons.append("Request frequency exceeds normal employee baseline")
        return reasons

