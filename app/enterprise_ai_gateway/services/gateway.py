from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from enterprise_ai_gateway.ai_model.provider import AIResponse, MockBankingAIProvider
from enterprise_ai_gateway.dlp.detector import DLPDetector, SensitiveDataEvent
from enterprise_ai_gateway.logging.audit_logger import AuditLogger
from enterprise_ai_gateway.ml_engine.anomaly import AnomalyResult, UsageAnomalyDetector
from enterprise_ai_gateway.rbac.access_control import AccessDecision, RBACPolicy
from enterprise_ai_gateway.risk.scoring import RiskResult, RiskScoringEngine
from enterprise_ai_gateway.security.prompt_security import PromptFinding, PromptSecurityAnalyzer
from enterprise_ai_gateway.security.output_security import OutputSecurityResult, OutputSecurityScanner


@dataclass(frozen=True)
class GatewayRequest:
    employee_id: str
    employee_name: str
    department: str
    role: str
    use_case: str
    prompt: str


@dataclass(frozen=True)
class GatewayResult:
    decision: str
    response: AIResponse | None
    rbac: AccessDecision
    prompt_status: str
    prompt_findings: list[PromptFinding]
    dlp_events: list[SensitiveDataEvent]
    sanitized_prompt: str
    risk: RiskResult
    anomaly: AnomalyResult
    output_security: OutputSecurityResult | None
    audit_event_id: int


class SecureAIGateway:
    def __init__(self, database_path: str) -> None:
        self.rbac = RBACPolicy()
        self.prompt_security = PromptSecurityAnalyzer()
        self.output_security = OutputSecurityScanner()
        self.dlp = DLPDetector()
        self.risk_engine = RiskScoringEngine()
        self.anomaly_detector = UsageAnomalyDetector()
        self.audit_logger = AuditLogger(database_path)
        self.ai_provider = MockBankingAIProvider()

    def process(self, request: GatewayRequest) -> GatewayResult:
        now = datetime.now(timezone.utc)
        rbac_decision = self.rbac.validate(request.role, request.use_case)
        prompt_security = self.prompt_security.analyze(request.prompt)
        dlp_result = self.dlp.mask(prompt_security.sanitized_prompt)

        recent_request_count = self.audit_logger.count_recent_employee_requests(request.employee_id)
        repeated_blocked_count = self.audit_logger.count_blocked_employee_requests(request.employee_id)
        anomaly_result = self.anomaly_detector.evaluate(
            timestamp=now,
            role=request.role,
            prompt_length=len(request.prompt),
            sensitive_data_count=len(dlp_result.events),
            prompt_risk_score=prompt_security.risk_score,
            recent_request_count=recent_request_count,
        )

        risk_result = self.risk_engine.score(
            prompt_risk_score=prompt_security.risk_score,
            sensitive_data_count=len(dlp_result.events),
            rbac_allowed=rbac_decision.allowed,
            anomaly_score=anomaly_result.score,
            anomaly_is_alert=anomaly_result.is_alert,
            repeated_blocked_count=repeated_blocked_count,
        )

        decision = self._decision(rbac_decision.allowed, prompt_security.status, risk_result.score)
        response = None
        output_security_result = None
        if decision == "allowed":
            response = self.ai_provider.generate(use_case=request.use_case, prompt=dlp_result.masked_prompt)
            output_security_result = self.output_security.scan(response.text)
            if output_security_result.status == "blocked":
                response = None
                decision = "blocked"

        audit_event_id = self.audit_logger.record(
            {
                "timestamp": now.isoformat(),
                "employee_id": request.employee_id,
                "employee_name": request.employee_name,
                "department": request.department,
                "role": request.role,
                "use_case": request.use_case,
                "prompt_original": request.prompt,
                "prompt_sanitized": dlp_result.masked_prompt,
                "prompt_status": prompt_security.status,
                "decision": decision,
                "risk_score": risk_result.score,
                "risk_level": risk_result.level,
                "risk_reasons": risk_result.reasons,
                "anomaly_score": anomaly_result.score,
                "anomaly_is_alert": anomaly_result.is_alert,
                "sensitive_data_events": dlp_result.events,
                "prompt_security_findings": prompt_security.findings,
                "rbac_allowed": rbac_decision.allowed,
                "rbac_reason": rbac_decision.reason,
                "response_preview": response.text[:300] if response else "",
                "output_status": output_security_result.status if output_security_result else "not_evaluated",
                "output_security_findings": self._output_findings(output_security_result),
            }
        )

        return GatewayResult(
            decision=decision,
            response=response,
            rbac=rbac_decision,
            prompt_status=prompt_security.status,
            prompt_findings=prompt_security.findings,
            dlp_events=dlp_result.events,
            sanitized_prompt=dlp_result.masked_prompt,
            risk=risk_result,
            anomaly=anomaly_result,
            output_security=output_security_result,
            audit_event_id=audit_event_id,
        )

    @staticmethod
    def _decision(rbac_allowed: bool, prompt_status: str, risk_score: int) -> str:
        if not rbac_allowed:
            return "blocked"
        if prompt_status == "blocked":
            return "blocked"
        if risk_score >= 90:
            return "blocked"
        return "allowed"

    @staticmethod
    def _output_findings(output_security: OutputSecurityResult | None) -> list[dict[str, str]]:
        if output_security is None:
            return []
        findings: list[dict[str, str]] = []
        findings.extend(
            {
                "type": "prompt_security",
                "category": item.category,
                "pattern": item.pattern,
                "severity": str(item.severity),
            }
            for item in output_security.prompt_findings
        )
        findings.extend(
            {
                "type": "dlp",
                "category": item.data_type,
                "pattern": item.original_preview,
                "severity": "output_sensitive_data",
            }
            for item in output_security.dlp_events
        )
        return findings
