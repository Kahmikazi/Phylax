import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from app.config import DB_PATH


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                artifact_name TEXT NOT NULL,
                source_type TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending',
                model_used TEXT NOT NULL,
                verdict TEXT,
                risk_score INTEGER,
                yara_matches TEXT DEFAULT '[]',
                raw_telemetry TEXT DEFAULT '{}',
                report_json TEXT,
                created_at TEXT NOT NULL
            )
            """
        )


def create_case(
    artifact_name: str,
    source_type: str,
    model_used: str,
    raw_telemetry: Any,
    yara_matches: list[str] | None = None,
) -> int:
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    raw_str = (
        json.dumps(raw_telemetry)
        if not isinstance(raw_telemetry, str)
        else raw_telemetry
    )
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO cases (artifact_name, source_type, status, model_used, yara_matches, raw_telemetry, created_at)
            VALUES (?, ?, 'Pending', ?, ?, ?, ?)
            """,
            (
                artifact_name,
                source_type,
                model_used,
                json.dumps(yara_matches or []),
                raw_str,
                created_at,
            ),
        )
        return int(cur.lastrowid)


def update_case_result(case_id: int, report: dict[str, Any]) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE cases
            SET status = 'Completed',
                verdict = ?,
                risk_score = ?,
                report_json = ?
            WHERE id = ?
            """,
            (
                report.get("verdict"),
                report.get("risk_score"),
                json.dumps(report),
                case_id,
            ),
        )


def mark_case_failed(case_id: int, error_message: str) -> None:
    fallback = {
        "verdict": "Suspicious",
        "risk_score": 0,
        "executive_summary": f"Analysis failed: {error_message}",
        "key_indicators": [],
        "mitre_attack": [],
        "containment_steps": ["Verify Ollama is running and retry the triage."],
    }
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE cases
            SET status = 'Failed',
                verdict = 'Error',
                risk_score = 0,
                report_json = ?
            WHERE id = ?
            """,
            (json.dumps(fallback), case_id),
        )


def _format_row(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["yara_matches"] = json.loads(data.get("yara_matches") or "[]")
    data["report"] = json.loads(data["report_json"]) if data.get("report_json") else None
    try:
        parsed_raw = json.loads(data.get("raw_telemetry") or "{}")
        data["raw_telemetry_pretty"] = json.dumps(parsed_raw, indent=2)
    except json.JSONDecodeError:
        data["raw_telemetry_pretty"] = data.get("raw_telemetry") or ""
    return data


def list_cases() -> list[dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM cases ORDER BY id DESC").fetchall()
    return [_format_row(r) for r in rows]


def get_case(case_id: int) -> dict[str, Any] | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    return _format_row(row) if row else None


def get_stats(yara_rule_count: int = 0) -> dict[str, int]:
    with get_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
        malicious = conn.execute(
            "SELECT COUNT(*) FROM cases WHERE verdict = 'Malicious'"
        ).fetchone()[0]
        high_risk = conn.execute(
            "SELECT COUNT(*) FROM cases WHERE risk_score >= 70"
        ).fetchone()[0]
    return {
        "total": total,
        "malicious": malicious,
        "high_risk": high_risk,
        "yara_rules": yara_rule_count,
    }
