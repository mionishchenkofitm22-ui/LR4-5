from __future__ import annotations
import json, time, os
from pathlib import Path
from typing import Any, Dict

LOG_PATH = Path("logs/aes.jsonl")

def log_event(event: str, level: str = "INFO", **fields: Any) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    rec: Dict[str, Any] = {
        "ts": int(time.time()),
        "level": level,
        "event": event,
        **fields,
    }
    with LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
