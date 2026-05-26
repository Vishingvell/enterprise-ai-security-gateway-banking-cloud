from __future__ import annotations

import os
from pathlib import Path

from flask import Flask

from enterprise_ai_gateway.dashboard.routes import dashboard_bp
from enterprise_ai_gateway.database.models import initialize_database


APP_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATABASE_PATH = APP_ROOT / "database" / "gateway_audit.db"


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.getenv("GATEWAY_SECRET_KEY", "dev-only-change-me"),
        DATABASE_PATH=os.getenv("GATEWAY_DATABASE_PATH", str(DEFAULT_DATABASE_PATH)),
        JSON_SORT_KEYS=False,
    )

    initialize_database(app.config["DATABASE_PATH"])
    app.register_blueprint(dashboard_bp)
    return app

