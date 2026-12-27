from __future__ import annotations

import base64
import json
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class Interaction:
    request_key: str
    method: str
    target: str
    request_headers: dict[str, str]
    request_body: bytes
    request_content_type: str
    status: int
    response_headers: dict[str, str]
    response_body: bytes
    response_content_type: str
    recorded_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    id: int | None = None
    hits: int = 0


def _encode_body(data: bytes) -> tuple[str, str]:
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return base64.b64encode(data).decode("ascii"), "base64"


def _decode_body(value: str, encoding: str) -> bytes:
    if encoding == "base64":
        return base64.b64decode(value.encode("ascii"), validate=True)
    if encoding == "utf-8":
        return value.encode("utf-8")
    raise ValueError(f"Unsupported body encoding: {encoding!r}")


class CassetteStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS interactions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_key TEXT NOT NULL,
                    method TEXT NOT NULL,
                    target TEXT NOT NULL,
                    request_headers TEXT NOT NULL,
                    request_body BLOB NOT NULL,
                    request_content_type TEXT NOT NULL,
                    status INTEGER NOT NULL,
                    response_headers TEXT NOT NULL,
                    response_body BLOB NOT NULL,
                    response_content_type TEXT NOT NULL,
                    recorded_at TEXT NOT NULL,
                    hits INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_interactions_key ON interactions(request_key, id)"
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> CassetteStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def _row_to_interaction(row: sqlite3.Row) -> Interaction:
        return Interaction(
            id=int(row["id"]),
            request_key=str(row["request_key"]),
            method=str(row["method"]),
            target=str(row["target"]),
            request_headers=json.loads(str(row["request_headers"])),
            request_body=bytes(row["request_body"]),
            request_content_type=str(row["request_content_type"]),
            status=int(row["status"]),
            response_headers=json.loads(str(row["response_headers"])),
            response_body=bytes(row["response_body"]),
            response_content_type=str(row["response_content_type"]),
            recorded_at=str(row["recorded_at"]),
            hits=int(row["hits"]),
        )

    def record(self, interaction: Interaction) -> int:
        req_headers_json = json.dumps(interaction.request_headers, sort_keys=True)
        resp_headers_json = json.dumps(interaction.response_headers, sort_keys=True)
        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT INTO interactions (
                    request_key, method, target, request_headers, request_body,
                    request_content_type, status, response_headers, response_body,
                    response_content_type, recorded_at, hits
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    interaction.request_key,
                    interaction.method.upper(),
                    interaction.target,
                    req_headers_json,
                    sqlite3.Binary(interaction.request_body),
                    interaction.request_content_type,
                    int(interaction.status),
                    resp_headers_json,
                    sqlite3.Binary(interaction.response_body),
                    interaction.response_content_type,
                    interaction.recorded_at,
                    int(interaction.hits),
                ),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def match(self, request_key: str) -> Interaction | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM interactions
                WHERE request_key = ?
                ORDER BY id ASC
                LIMIT 1
                """,
                (request_key,),
            ).fetchone()
            if row is None:
                return None
            row_id = int(row["id"])
            self._conn.execute(
                "UPDATE interactions SET hits = hits + 1 WHERE id = ?",
                (row_id,),
            )
            self._conn.commit()
            interaction = self._row_to_interaction(row)
            interaction.hits += 1
            return interaction

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM interactions").fetchone()
            return int(row["cnt"]) if row else 0

    def list_interactions(self) -> list[Interaction]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM interactions ORDER BY id ASC").fetchall()
            return [self._row_to_interaction(r) for r in rows]

    def export_json(self, output_path: str | Path) -> int:
        interactions = self.list_interactions()
        items: list[dict[str, Any]] = []
        for item in interactions:
            req_body, req_enc = _encode_body(item.request_body)
            resp_body, resp_enc = _encode_body(item.response_body)
            items.append({
                "request_key": item.request_key,
                "method": item.method,
                "target": item.target,
                "request_headers": item.request_headers,
                "request_body": req_body,
                "request_body_encoding": req_enc,
                "request_content_type": item.request_content_type,
                "status": item.status,
                "response_headers": item.response_headers,
                "response_body": resp_body,
                "response_body_encoding": resp_enc,
                "response_content_type": item.response_content_type,
                "recorded_at": item.recorded_at,
            })

        payload = {
            "version": 1,
            "interactions": items,
        }
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return len(items)

    def import_json(self, input_path: str | Path, replace: bool = False) -> int:
        raw = Path(input_path).read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("Invalid cassette JSON format or unsupported version")
        entries = data.get("interactions")
        if not isinstance(entries, list):
            raise ValueError("Cassette 'interactions' field must be a list")

        rows_to_insert: list[tuple[Any, ...]] = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("Each cassette interaction must be an object")
            req_body = _decode_body(
                str(entry.get("request_body", "")),
                str(entry.get("request_body_encoding", "utf-8")),
            )
            resp_body = _decode_body(
                str(entry.get("response_body", "")),
                str(entry.get("response_body_encoding", "utf-8")),
            )
            rows_to_insert.append((
                str(entry["request_key"]),
                str(entry["method"]).upper(),
                str(entry["target"]),
                json.dumps(dict(entry.get("request_headers", {})), sort_keys=True),
                sqlite3.Binary(req_body),
                str(entry.get("request_content_type", "")),
                int(entry["status"]),
                json.dumps(dict(entry.get("response_headers", {})), sort_keys=True),
                sqlite3.Binary(resp_body),
                str(entry.get("response_content_type", "")),
                str(entry.get("recorded_at") or datetime.now(timezone.utc).isoformat()),
                0,
            ))

        with self._lock:
            if replace:
                self._conn.execute("DELETE FROM interactions")
            self._conn.executemany(
                """
                INSERT INTO interactions (
                    request_key, method, target, request_headers, request_body,
                    request_content_type, status, response_headers, response_body,
                    response_content_type, recorded_at, hits
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
            self._conn.commit()
        return len(rows_to_insert)
