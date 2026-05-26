from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from io import StringIO
from typing import Any

from enterprise_ai_gateway.database.models import connect


class AuditLogger:
    def __init__(self, database_path: str) -> None:
        self.database_path = database_path

    def record(self, event: dict[str, Any]) -> int:
        serialized = self._serialize_event(event)
        serialized["audit_prev_hash"] = self._latest_hash()
        serialized["audit_hash"] = self._hash_event(serialized)
        columns = ", ".join(serialized.keys())
        placeholders = ", ".join("?" for _ in serialized)

        with connect(self.database_path) as connection:
            cursor = connection.execute(
                f"INSERT INTO audit_events ({columns}) VALUES ({placeholders})",
                list(serialized.values()),
            )
            connection.commit()
            return int(cursor.lastrowid)

    def recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with connect(self.database_path) as connection:
            rows = connection.execute(
                "SELECT * FROM audit_events ORDER BY timestamp DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def dashboard_metrics(self) -> dict[str, Any]:
        events = self.recent_events(limit=1000)
        total = len(events)
        blocked = sum(1 for item in events if item["decision"] == "blocked")
        prompt_injections = sum(1 for item in events if item["prompt_security_findings"] != "[]")
        sensitive_events = sum(len(json.loads(item["sensitive_data_events"])) for item in events)
        anomaly_alerts = sum(1 for item in events if item["anomaly_is_alert"])

        high_risk_users: dict[str, dict[str, Any]] = {}
        for item in events:
            if item["risk_score"] >= 70:
                key = item["employee_id"]
                high_risk_users.setdefault(
                    key,
                    {
                        "employee_id": item["employee_id"],
                        "employee_name": item["employee_name"],
                        "role": item["role"],
                        "count": 0,
                        "max_risk": 0,
                    },
                )
                high_risk_users[key]["count"] += 1
                high_risk_users[key]["max_risk"] = max(high_risk_users[key]["max_risk"], item["risk_score"])

        return {
            "total_requests": total,
            "blocked_prompts": blocked,
            "prompt_injections": prompt_injections,
            "sensitive_data_events": sensitive_events,
            "anomaly_alerts": anomaly_alerts,
            "high_risk_users": sorted(high_risk_users.values(), key=lambda item: item["max_risk"], reverse=True)[:8],
            "risk_heatmap": self._risk_heatmap(events),
            "activity_trend": self._activity_trend(events),
            "recent_events": events[:15],
        }

    def count_recent_employee_requests(self, employee_id: str, minutes: int = 60) -> int:
        since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
        with connect(self.database_path) as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM audit_events WHERE employee_id = ? AND timestamp >= ?",
                (employee_id, since),
            ).fetchone()
        return int(row["count"])

    def count_blocked_employee_requests(self, employee_id: str) -> int:
        with connect(self.database_path) as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM audit_events WHERE employee_id = ? AND decision = 'blocked'",
                (employee_id,),
            ).fetchone()
        return int(row["count"])

    def export_json(self) -> str:
        return json.dumps(self.recent_events(limit=10000), indent=2)

    def export_csv(self) -> str:
        events = self.recent_events(limit=10000)
        if not events:
            return ""
        output = StringIO()
        writer = csv.DictWriter(output, fieldnames=list(events[0].keys()))
        writer.writeheader()
        writer.writerows(events)
        return output.getvalue()

    @staticmethod
    def _serialize_event(event: dict[str, Any]) -> dict[str, Any]:
        serialized = {
            "timestamp": event["timestamp"],
            "employee_id": event["employee_id"],
            "employee_name": event["employee_name"],
            "department": event["department"],
            "role": event["role"],
            "use_case": event["use_case"],
            "prompt_original": event["prompt_original"],
            "prompt_sanitized": event["prompt_sanitized"],
            "prompt_status": event["prompt_status"],
            "decision": event["decision"],
            "risk_score": event["risk_score"],
            "risk_level": event["risk_level"],
            "risk_reasons": json.dumps(event["risk_reasons"]),
            "anomaly_score": event["anomaly_score"],
            "anomaly_is_alert": int(event["anomaly_is_alert"]),
            "sensitive_data_events": json.dumps([asdict(item) for item in event["sensitive_data_events"]]),
            "prompt_security_findings": json.dumps([asdict(item) for item in event["prompt_security_findings"]]),
            "rbac_allowed": int(event["rbac_allowed"]),
            "rbac_reason": event["rbac_reason"],
            "response_preview": event["response_preview"],
            "output_status": event.get("output_status", "not_evaluated"),
            "output_security_findings": json.dumps(event.get("output_security_findings", [])),
        }
        return serialized

    def verify_hash_chain(self) -> dict[str, Any]:
        with connect(self.database_path) as connection:
            rows = connection.execute("SELECT * FROM audit_events ORDER BY id ASC").fetchall()

        previous_hash = ""
        for row in rows:
            event = dict(row)
            expected_previous = event.get("audit_prev_hash", "")
            stored_hash = event.get("audit_hash", "")
            if expected_previous != previous_hash:
                return {"valid": False, "checked_events": event["id"] - 1, "failed_event_id": event["id"]}

            recalculated_event = dict(event)
            recalculated_event["audit_hash"] = ""
            recalculated_hash = self._hash_event(recalculated_event)
            if stored_hash and stored_hash != recalculated_hash:
                return {"valid": False, "checked_events": event["id"] - 1, "failed_event_id": event["id"]}
            previous_hash = stored_hash or recalculated_hash

        return {"valid": True, "checked_events": len(rows), "failed_event_id": None}

    @staticmethod
    def _risk_heatmap(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        buckets: dict[tuple[str, str], list[int]] = {}
        for item in events:
            buckets.setdefault((item["role"], item["use_case"]), []).append(int(item["risk_score"]))
        return [
            {"role": role, "use_case": use_case, "average_risk": round(sum(scores) / len(scores), 1)}
            for (role, use_case), scores in sorted(buckets.items())
        ]

    @staticmethod
    def _activity_trend(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        buckets: dict[str, dict[str, int]] = {}
        for item in events:
            hour = item["timestamp"][:13] + ":00"
            buckets.setdefault(hour, {"requests": 0, "blocked": 0})
            buckets[hour]["requests"] += 1
            if item["decision"] == "blocked":
                buckets[hour]["blocked"] += 1
        return [{"hour": hour, **values} for hour, values in sorted(buckets.items())[-12:]]

    def _latest_hash(self) -> str:
        with connect(self.database_path) as connection:
            row = connection.execute(
                "SELECT audit_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
        return str(row["audit_hash"]) if row and row["audit_hash"] else ""

    @staticmethod
    def _hash_event(event: dict[str, Any]) -> str:
        hashable = dict(event)
        hashable.pop("id", None)
        hashable["audit_hash"] = ""
        payload = json.dumps(hashable, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()
