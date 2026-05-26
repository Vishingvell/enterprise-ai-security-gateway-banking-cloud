from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AIResponse:
    provider: str
    text: str


class AIModelProvider:
    def generate(self, *, use_case: str, prompt: str) -> AIResponse:
        raise NotImplementedError


class MockBankingAIProvider(AIModelProvider):
    def generate(self, *, use_case: str, prompt: str) -> AIResponse:
        playbooks = {
            "fraud_analysis": "Fraud analysis summary: review transaction velocity, counterparty history, device reputation, and escalation thresholds.",
            "transaction_summary": "Transaction summary: categorized payment activity, highlighted exceptions, and prepared an operations-ready narrative.",
            "customer_support_insights": "Customer support insight: summarized customer intent, sentiment, service risk, and suggested next action.",
            "compliance_review": "Compliance review: mapped the request to regulatory review themes, retention considerations, and evidence needs.",
            "security_investigation": "Security investigation: correlated identity, access, log, and event context for SOC triage.",
            "productivity": "Productivity assistant: drafted a concise enterprise-safe response using masked input context.",
        }
        base = playbooks.get(use_case, "AI gateway response generated using enterprise-safe context.")
        return AIResponse(
            provider="mock_enterprise_ai",
            text=f"{base}\n\nSanitized input reviewed: {prompt[:420]}",
        )

