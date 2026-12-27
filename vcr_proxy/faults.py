from __future__ import annotations

import json
import random
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True, slots=True)
class FaultRule:
    path_pattern: str
    method: str = "*"
    delay_ms: int = 0
    status: int | None = None
    body: str | None = None
    probability: float = 1.0

    def __post_init__(self) -> None:
        if self.delay_ms < 0:
            raise ValueError("delay_ms must be non-negative")
        if not (0.0 <= self.probability <= 1.0):
            raise ValueError("probability must be within [0.0, 1.0]")
        if self.status is not None and not (100 <= self.status <= 599):
            raise ValueError("status must be a valid HTTP status code")
        re.compile(self.path_pattern)


@dataclass(frozen=True, slots=True)
class FaultDecision:
    delay_ms: int = 0
    status: int | None = None
    body: bytes | None = None
    rule_pattern: str = ""


class FaultEngine:
    def __init__(self, rules: list[FaultRule] | None = None, seed: int | None = None) -> None:
        self._lock = threading.Lock()
        self._rng = random.Random(seed)
        self._compiled: list[tuple[re.Pattern[str], FaultRule]] = []
        for rule in rules or []:
            self.add_rule(rule)

    def add_rule(self, rule: FaultRule) -> None:
        compiled = re.compile(rule.path_pattern)
        with self._lock:
            self._compiled.append((compiled, rule))

    def evaluate(self, method: str, path: str) -> FaultDecision | None:
        upper_method = method.upper()
        with self._lock:
            for pattern, rule in self._compiled:
                if rule.method != "*" and rule.method.upper() != upper_method:
                    continue
                if pattern.search(path) is None:
                    continue
                if rule.probability < 1.0 and self._rng.random() >= rule.probability:
                    continue
                if rule.delay_ms == 0 and rule.status is None:
                    continue
                raw_body: bytes | None = None
                if rule.status is not None:
                    if rule.body is not None:
                        raw_body = rule.body.encode("utf-8")
                    else:
                        payload = {
                            "error": "fault_injected",
                            "status": rule.status,
                            "path": path,
                        }
                        raw_body = json.dumps(payload).encode("utf-8")
                return FaultDecision(
                    delay_ms=rule.delay_ms,
                    status=rule.status,
                    body=raw_body,
                    rule_pattern=rule.path_pattern,
                )
        return None

    @classmethod
    def from_json(cls, path: str | Path, seed: int | None = None) -> FaultEngine:
        data: Any = json.loads(Path(path).read_text(encoding="utf-8"))
        entries = data.get("rules", data) if isinstance(data, dict) else data
        if not isinstance(entries, list):
            raise ValueError("Fault config must be a list of rules or an object with 'rules'")
        rules = [
            FaultRule(
                path_pattern=str(item["path"]),
                method=str(item.get("method", "*")),
                delay_ms=int(item.get("delay_ms", 0)),
                status=int(item["status"]) if item.get("status") is not None else None,
                body=str(item["body"]) if item.get("body") is not None else None,
                probability=float(item.get("probability", 1.0)),
            )
            for item in entries
        ]
        return cls(rules=rules, seed=seed)

    @staticmethod
    def parse_inline_rule(spec: str) -> FaultRule:
        parts: dict[str, str] = {}
        for chunk in spec.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "=" not in chunk:
                raise ValueError(f"Invalid fault rule segment: {chunk!r}")
            key, val = chunk.split("=", 1)
            parts[key.strip().lower()] = val.strip()

        if "path" not in parts or not parts["path"]:
            raise ValueError("Inline fault rule requires 'path=<regex>'")

        status = int(parts["status"]) if "status" in parts else None
        delay_ms = int(parts.get("delay", parts.get("delay_ms", "0")))
        prob = float(parts.get("prob", parts.get("probability", "1.0")))
        return FaultRule(
            path_pattern=parts["path"],
            method=parts.get("method", "*"),
            delay_ms=delay_ms,
            status=status,
            body=parts.get("body"),
            probability=prob,
        )
