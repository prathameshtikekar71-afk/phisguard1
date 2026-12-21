import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import settings


def _connection() -> sqlite3.Connection:
    path = Path(settings.database_path)
    if not path.is_absolute():
        path = Path(__file__).resolve().parent.parent / path
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    with _connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id TEXT NOT NULL UNIQUE,
                input_type TEXT NOT NULL,
                classification TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                scam_type TEXT NOT NULL,
                report_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        connection.commit()


def save_analysis(report: dict[str, Any]) -> None:
    with _connection() as connection:
        connection.execute(
            "INSERT OR REPLACE INTO analyses (request_id, input_type, classification, risk_score, scam_type, report_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (report["request_id"], report["input_type"], report["classification"], report["risk_score"], report["scam_type"], json.dumps(report), datetime.now(timezone.utc).isoformat()),
        )
        connection.commit()


def list_analyses(limit: int = 20) -> list[dict[str, Any]]:
    with _connection() as connection:
        rows = connection.execute("SELECT request_id, input_type, classification, risk_score, scam_type, report_json, created_at FROM analyses ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [{"request_id": row["request_id"], "input_type": row["input_type"], "classification": row["classification"], "risk_score": row["risk_score"], "scam_type": row["scam_type"], "created_at": row["created_at"], "report": json.loads(row["report_json"])} for row in rows]


initialize_database()
