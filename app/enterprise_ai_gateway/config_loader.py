from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any


APP_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = APP_ROOT / "config"


@lru_cache(maxsize=16)
def load_json_config(filename: str) -> dict[str, Any]:
    config_path = CONFIG_DIR / filename
    with config_path.open("r", encoding="utf-8") as config_file:
        return json.load(config_file)

