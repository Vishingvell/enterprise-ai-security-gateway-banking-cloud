from __future__ import annotations

import json
from dataclasses import asdict

from flask import Blueprint, Response, current_app, jsonify, render_template, request

from enterprise_ai_gateway.logging.audit_logger import AuditLogger
from enterprise_ai_gateway.services.gateway import GatewayRequest, SecureAIGateway


dashboard_bp = Blueprint("dashboard", __name__)


USE_CASES = {
    "fraud_analysis": "Fraud Analysis",
    "transaction_summary": "Transaction Summary",
    "customer_support_insights": "Customer Support Insights",
    "compliance_review": "Compliance Review",
    "security_investigation": "Security Investigation",
    "productivity": "Internal Productivity",
}

ROLES = {
    "fraud_analyst": "Fraud Analyst",
    "compliance_officer": "Compliance Officer",
    "cybersecurity_team": "Cybersecurity Team",
    "customer_service": "Customer Service",
    "admin": "Admin",
}


@dashboard_bp.get("/")
def index() -> str:
    return render_template("index.html", use_cases=USE_CASES, roles=ROLES, result=None)


@dashboard_bp.post("/gateway")
def submit_gateway_request() -> str:
    gateway_request = _gateway_request_from_form()
    gateway = SecureAIGateway(current_app.config["DATABASE_PATH"])
    result = gateway.process(gateway_request)
    return render_template("index.html", use_cases=USE_CASES, roles=ROLES, result=result, request_data=gateway_request)


@dashboard_bp.post("/api/gateway/request")
def api_gateway_request() -> Response:
    payload = request.get_json(force=True)
    gateway_request = GatewayRequest(
        employee_id=payload.get("employee_id", "EMP-UNKNOWN"),
        employee_name=payload.get("employee_name", "Unknown Employee"),
        department=payload.get("department", "Unknown"),
        role=payload.get("role", "customer_service"),
        use_case=payload.get("use_case", "productivity"),
        prompt=payload.get("prompt", ""),
    )
    result = SecureAIGateway(current_app.config["DATABASE_PATH"]).process(gateway_request)
    return jsonify(
        {
            "decision": result.decision,
            "audit_event_id": result.audit_event_id,
            "risk": asdict(result.risk),
            "anomaly": asdict(result.anomaly),
            "rbac": asdict(result.rbac),
            "prompt_status": result.prompt_status,
            "prompt_findings": [asdict(item) for item in result.prompt_findings],
            "dlp_events": [asdict(item) for item in result.dlp_events],
            "sanitized_prompt": result.sanitized_prompt,
            "response": asdict(result.response) if result.response else None,
        }
    )


@dashboard_bp.get("/dashboard")
def dashboard() -> str:
    logger = AuditLogger(current_app.config["DATABASE_PATH"])
    metrics = logger.dashboard_metrics()
    metrics["audit_integrity"] = logger.verify_hash_chain()
    return render_template("dashboard.html", metrics=metrics, metrics_json=json.dumps(metrics))


@dashboard_bp.get("/audit")
def audit() -> str:
    logger = AuditLogger(current_app.config["DATABASE_PATH"])
    return render_template("audit.html", events=logger.recent_events(limit=250))


@dashboard_bp.get("/audit/export.json")
def export_json() -> Response:
    logger = AuditLogger(current_app.config["DATABASE_PATH"])
    return Response(
        logger.export_json(),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment; filename=ai_gateway_audit.json"},
    )


@dashboard_bp.get("/audit/export.csv")
def export_csv() -> Response:
    logger = AuditLogger(current_app.config["DATABASE_PATH"])
    return Response(
        logger.export_csv(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=ai_gateway_audit.csv"},
    )


def _gateway_request_from_form() -> GatewayRequest:
    return GatewayRequest(
        employee_id=request.form.get("employee_id", "EMP-1001").strip(),
        employee_name=request.form.get("employee_name", "Aisha Tan").strip(),
        department=request.form.get("department", "Fraud Operations").strip(),
        role=request.form.get("role", "fraud_analyst"),
        use_case=request.form.get("use_case", "fraud_analysis"),
        prompt=request.form.get("prompt", "").strip(),
    )
