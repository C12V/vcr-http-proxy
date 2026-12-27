from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

DEFAULT_SENSITIVE_HEADERS: frozenset[str] = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-vcr-token",
})

DEFAULT_SENSITIVE_KEYS: frozenset[str] = frozenset({
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "client_secret",
    "authorization",
    "cookie",
    "private_key",
    "ssn",
})

DEFAULT_SENSITIVE_QUERY_PARAMS: frozenset[str] = frozenset({
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "key",
    "signature",
    "sig",
    "auth",
})


def _merge_names(defaults: frozenset[str], extra: Iterable[str]) -> frozenset[str]:
    extras = {item.strip().lower() for item in extra if item and item.strip()}
    return defaults | extras if extras else defaults


def sanitize_headers(
    headers: Mapping[str, str],
    extra_sensitive: Iterable[str] = (),
) -> dict[str, str]:
    sensitive = _merge_names(DEFAULT_SENSITIVE_HEADERS, extra_sensitive)
    cleaned: dict[str, str] = {}
    for key, value in headers.items():
        if key.strip().lower() in sensitive:
            cleaned[key] = REDACTED
        else:
            cleaned[key] = value
    return cleaned


def sanitize_json_value(
    value: Any,
    sensitive_keys: frozenset[str] = DEFAULT_SENSITIVE_KEYS,
) -> Any:
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and k.strip().lower() in sensitive_keys:
                result[k] = REDACTED
            else:
                result[k] = sanitize_json_value(v, sensitive_keys)
        return result
    if isinstance(value, list):
        return [sanitize_json_value(item, sensitive_keys) for item in value]
    return value


def _media_type(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower() if content_type else ""


def sanitize_body(
    body: bytes,
    content_type: str = "",
    extra_sensitive_keys: Iterable[str] = (),
) -> bytes:
    if not body:
        return b""

    media = _media_type(content_type)
    sensitive = _merge_names(DEFAULT_SENSITIVE_KEYS, extra_sensitive_keys)

    if media == "application/json" or media.endswith("+json"):
        try:
            decoded = body.decode("utf-8")
            parsed = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return body
        sanitized = sanitize_json_value(parsed, sensitive)
        return json.dumps(sanitized, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    if media == "application/x-www-form-urlencoded":
        try:
            decoded = body.decode("utf-8")
        except UnicodeDecodeError:
            return body
        pairs = parse_qsl(decoded, keep_blank_values=True)
        redacted = [
            (k, REDACTED if k.strip().lower() in sensitive else v)
            for k, v in pairs
        ]
        return urlencode(redacted, doseq=True).encode("utf-8")

    return body


def normalize_target(
    target: str,
    extra_sensitive_params: Iterable[str] = (),
) -> str:
    sensitive = _merge_names(DEFAULT_SENSITIVE_QUERY_PARAMS, extra_sensitive_params)
    parts = urlsplit(target)
    path = parts.path or "/"
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    normalized_pairs = sorted(
        (k, REDACTED if k.strip().lower() in sensitive else v)
        for k, v in pairs
    )
    query = urlencode(normalized_pairs, doseq=True)
    return urlunsplit(("", "", path, query, ""))


def compute_request_key(method: str, normalized_target: str, sanitized_body: bytes = b"") -> str:
    hasher = hashlib.sha256()
    hasher.update(method.strip().upper().encode("ascii"))
    hasher.update(b"\n")
    hasher.update(normalized_target.encode("utf-8"))
    hasher.update(b"\n")
    hasher.update(sanitized_body)
    return hasher.hexdigest()
