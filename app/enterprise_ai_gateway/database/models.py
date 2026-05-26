from __future__ import annotations

import sqlite3
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    employee_id TEXT NOT NULL,
    employee_name TEXT NOT NULL,
    department TEXT NOT NULL,
    role TEXT NOT NULL,
    use_case TEXT NOT NULL,
    prompt_original TEXT NOT NULL,
    prompt_sanitized TEXT NOT NULL,
    prompt_status TEXT NOT NULL,
    decision TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    risk_reasons TEXT NOT NULL,
    anomaly_score REAL NOT NULL,
    anomaly_is_alert INTEGER NOT NULL,
    sensitive_data_events TEXT NOT NULL,
    prompt_security_findings TEXT NOT NULL,
    rbac_allowed INTEGER NOT NULL,
    rbac_reason TEXT NOT NULL,
    response_preview TEXT NOT NULL,
    output_status TEXT NOT NULL DEFAULT 'not_evaluated',
    output_security_findings TEXT NOT NULL DEFAULT '[]',
    audit_prev_hash TEXT NOT NULL DEFAULT '',
    audit_hash TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_employee ON audit_events(employee_id);
CREATE INDEX IF NOT EXISTS idx_audit_risk ON audit_events(risk_score);
"""


def initialize_database(database_path: str) -> None:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as connection:
        connection.executescript(SCHEMA)
        _ensure_columns(connection)


def connect(database_path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    return connection


def _ensure_columns(connection: sqlite3.Connection) -> None:
    existing_columns = {
        row[1] for row in connection.execute("PRAGMA table_info(audit_events)").fetchall()
    }
    migrations = {
        "output_status": "ALTER TABLE audit_events ADD COLUMN output_status TEXT NOT NULL DEFAULT 'not_evaluated'",
        "output_security_findings": "ALTER TABLE audit_events ADD COLUMN output_security_findings TEXT NOT NULL DEFAULT '[]'",
        "audit_prev_hash": "ALTER TABLE audit_events ADD COLUMN audit_prev_hash TEXT NOT NULL DEFAULT ''",
        "audit_hash": "ALTER TABLE audit_events ADD COLUMN audit_hash TEXT NOT NULL DEFAULT ''",
    }
    for column, statement in migrations.items():
        if column not in existing_columns:
            connection.execute(statement)
