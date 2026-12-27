from __future__ import annotations

import hmac
import http.client
import json
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from .cassette import CassetteStore, Interaction
from .faults import FaultEngine
from .sanitizer import (
    compute_request_key,
    normalize_target,
    sanitize_body,
    sanitize_headers,
)

VALID_MODES: frozenset[str] = frozenset({"record", "replay", "passthrough"})

HOP_BY_HOP_HEADERS: frozenset[str] = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})

SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
)

DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024


@dataclass(slots=True)
class ProxyConfig:
    mode: str = "replay"
    host: str = "127.0.0.1"
    port: int = 8080
    upstream: str | None = None
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    upstream_timeout: float = 15.0
    admin_token: str | None = None
    extra_sensitive_headers: tuple[str, ...] = ()
    extra_sensitive_keys: tuple[str, ...] = ()
    extra_sensitive_params: tuple[str, ...] = ()
    verbose: bool = False

    def __post_init__(self) -> None:
        if self.mode not in VALID_MODES:
            raise ValueError(f"Invalid mode {self.mode!r}; expected one of {sorted(VALID_MODES)}")
        if self.max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be positive")
        if self.mode in {"record", "passthrough"}:
            if not self.upstream:
                raise ValueError(f"upstream URL is required in {self.mode!r} mode")
            parsed = urlsplit(self.upstream)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError(f"Invalid upstream URL: {self.upstream!r}")


class ProxyStats:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.monotonic()
        self.requests_total = 0
        self.recorded = 0
        self.replay_hits = 0
        self.replay_misses = 0
        self.passthrough = 0
        self.faults_injected = 0
        self.fault_delays = 0
        self.errors = 0

    def inc(self, field_name: str, amount: int = 1) -> None:
        with self._lock:
            setattr(self, field_name, getattr(self, field_name) + amount)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "requests_total": self.requests_total,
                "recorded": self.recorded,
                "replay_hits": self.replay_hits,
                "replay_misses": self.replay_misses,
                "passthrough": self.passthrough,
                "faults_injected": self.faults_injected,
                "fault_delays": self.fault_delays,
                "errors": self.errors,
                "uptime_seconds": round(time.monotonic() - self.started_at, 3),
            }


def _strip_hop_by_hop(headers: dict[str, str]) -> dict[str, str]:
    connection_tokens = {
        tok.strip().lower()
        for k, v in headers.items()
        if k.lower() == "connection"
        for tok in v.split(",")
    }
    blocked = HOP_BY_HOP_HEADERS | connection_tokens
    return {
        k: v
        for k, v in headers.items()
        if k.lower() not in blocked and k.lower() != "content-length"
    }


def _check_admin_token(expected: str | None, headers: http.client.HTTPMessage) -> bool:
    if not expected:
        return True
    token = headers.get("X-VCR-Token")
    if token is None:
        auth = headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
    if not token:
        return False
    return hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8"))


class VCRProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        config: ProxyConfig,
        cassette: CassetteStore,
        fault_engine: FaultEngine | None = None,
    ) -> None:
        self.config = config
        self.cassette = cassette
        self.fault_engine = fault_engine or FaultEngine()
        self.stats = ProxyStats()
        self._upstream_parts = urlsplit(config.upstream) if config.upstream else None
        super().__init__((config.host, config.port), VCRProxyHandler)


class VCRProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        server: VCRProxyServer = self.server  # type: ignore[assignment]
        if server.config.verbose:
            super().log_message(format, *args)

    def _send_security_headers(self) -> None:
        for name, value in SECURITY_HEADERS:
            self.send_header(name, value)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self._send_security_headers()
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def _send_raw_response(
        self,
        status: int,
        headers: dict[str, str],
        body: bytes,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        cleaned = _strip_hop_by_hop(headers)
        self.send_response(status)
        for k, v in cleaned.items():
            self.send_header(k, v)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = True

    def _read_request_body(self) -> bytes | None:
        transfer_encoding = self.headers.get("Transfer-Encoding", "")
        if "chunked" in transfer_encoding.lower():
            self._send_json(411, {"error": "chunked_encoding_unsupported"})
            return None

        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return b""
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(400, {"error": "invalid_content_length"})
            return None
        if length < 0:
            self._send_json(400, {"error": "invalid_content_length"})
            return None

        server: VCRProxyServer = self.server  # type: ignore[assignment]
        if length > server.config.max_body_bytes:
            self._send_json(
                413,
                {
                    "error": "payload_too_large",
                    "max_body_bytes": server.config.max_body_bytes,
                },
            )
            return None

        if length == 0:
            return b""
        return self.rfile.read(length)

    def _forward_upstream(
        self,
        method: str,
        target: str,
        headers: dict[str, str],
        body: bytes,
    ) -> tuple[int, dict[str, str], bytes]:
        server: VCRProxyServer = self.server  # type: ignore[assignment]
        parts = server._upstream_parts
        if parts is None or not parts.hostname:
            raise RuntimeError("Upstream URL is not configured")

        port = parts.port or (443 if parts.scheme == "https" else 80)
        base_path = parts.path.rstrip("/")
        forward_target = f"{base_path}{target}" if base_path else target

        out_headers = _strip_hop_by_hop(headers)
        out_headers = {k: v for k, v in out_headers.items() if k.lower() != "host"}
        out_headers["Host"] = parts.netloc
        if body:
            out_headers["Content-Length"] = str(len(body))

        conn_cls = (
            http.client.HTTPSConnection
            if parts.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(parts.hostname, port, timeout=server.config.upstream_timeout)
        try:
            conn.request(method, forward_target, body=body if body else None, headers=out_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers: dict[str, str] = {}
            for k, v in resp.getheaders():
                if k in resp_headers:
                    resp_headers[k] = f"{resp_headers[k]}, {v}"
                else:
                    resp_headers[k] = v
            return resp.status, resp_headers, resp_body
        finally:
            conn.close()

    def _handle_stats(self) -> None:
        server: VCRProxyServer = self.server  # type: ignore[assignment]
        if not _check_admin_token(server.config.admin_token, self.headers):
            self._send_json(401, {"error": "unauthorized"})
            return
        payload = server.stats.snapshot()
        payload.update({
            "mode": server.config.mode,
            "upstream": server.config.upstream,
            "cassette_count": server.cassette.count(),
            "max_body_bytes": server.config.max_body_bytes,
        })
        self._send_json(200, payload)

    def _dispatch(self) -> None:
        server: VCRProxyServer = self.server  # type: ignore[assignment]
        parsed_path = urlsplit(self.path).path

        if parsed_path == "/__vcr/stats":
            self._handle_stats()
            return
        if parsed_path.startswith("/__vcr/"):
            self._send_json(404, {"error": "unknown_admin_endpoint", "path": parsed_path})
            return

        server.stats.inc("requests_total")

        req_body = self._read_request_body()
        if req_body is None:
            server.stats.inc("errors")
            return

        decision = server.fault_engine.evaluate(self.command, parsed_path)
        if decision is not None:
            if decision.delay_ms > 0:
                server.stats.inc("fault_delays")
                time.sleep(decision.delay_ms / 1000.0)
            if decision.status is not None:
                server.stats.inc("faults_injected")
                body = decision.body or b""
                self.send_response(decision.status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-VCR-Fault", "true")
                self.send_header("Connection", "close")
                self._send_security_headers()
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                self.close_connection = True
                return

        req_headers = {k: v for k, v in self.headers.items()}
        req_content_type = self.headers.get("Content-Type", "")
        norm_target = normalize_target(self.path, server.config.extra_sensitive_params)
        sanitized_req_body = sanitize_body(
            req_body, req_content_type, server.config.extra_sensitive_keys
        )
        req_key = compute_request_key(self.command, norm_target, sanitized_req_body)

        mode = server.config.mode

        if mode == "passthrough":
            try:
                status, resp_headers, resp_body = self._forward_upstream(
                    self.command, self.path, req_headers, req_body
                )
            except (OSError, http.client.HTTPException, RuntimeError) as exc:
                server.stats.inc("errors")
                self._send_json(502, {"error": "upstream_error", "detail": str(exc)})
                return
            server.stats.inc("passthrough")
            self._send_raw_response(status, resp_headers, resp_body)
            return

        if mode == "replay":
            hit = server.cassette.match(req_key)
            if hit is None:
                server.stats.inc("replay_misses")
                self._send_json(
                    501,
                    {
                        "error": "cassette_miss",
                        "message": "No recorded interaction matched this request.",
                        "method": self.command,
                        "target": norm_target,
                        "request_key": req_key,
                        "mode": mode,
                        "cassette": server.cassette.db_path,
                    },
                )
                return
            server.stats.inc("replay_hits")
            self._send_raw_response(
                hit.status,
                hit.response_headers,
                hit.response_body,
                extra_headers={"X-VCR-Replay": "hit"},
            )
            return

        # Record mode forwards live traffic unchanged while persisting redacted copies.
        try:
            status, resp_headers, resp_body = self._forward_upstream(
                self.command, self.path, req_headers, req_body
            )
        except (OSError, http.client.HTTPException, RuntimeError) as exc:
            server.stats.inc("errors")
            self._send_json(502, {"error": "upstream_error", "detail": str(exc)})
            return

        resp_content_type = ""
        for k, v in resp_headers.items():
            if k.lower() == "content-type":
                resp_content_type = v
                break

        sanitized_req_headers = sanitize_headers(
            req_headers, server.config.extra_sensitive_headers
        )
        sanitized_resp_headers = sanitize_headers(
            _strip_hop_by_hop(resp_headers), server.config.extra_sensitive_headers
        )
        sanitized_resp_body = sanitize_body(
            resp_body, resp_content_type, server.config.extra_sensitive_keys
        )

        interaction = Interaction(
            request_key=req_key,
            method=self.command,
            target=norm_target,
            request_headers=sanitized_req_headers,
            request_body=sanitized_req_body,
            request_content_type=req_content_type,
            status=status,
            response_headers=sanitized_resp_headers,
            response_body=sanitized_resp_body,
            response_content_type=resp_content_type,
        )
        server.cassette.record(interaction)
        server.stats.inc("recorded")
        self._send_raw_response(
            status,
            resp_headers,
            resp_body,
            extra_headers={"X-VCR-Recorded": "true"},
        )

    def do_GET(self) -> None: self._dispatch()
    def do_POST(self) -> None: self._dispatch()
    def do_PUT(self) -> None: self._dispatch()
    def do_PATCH(self) -> None: self._dispatch()
    def do_DELETE(self) -> None: self._dispatch()
    def do_HEAD(self) -> None: self._dispatch()
    def do_OPTIONS(self) -> None: self._dispatch()


def create_server(
    config: ProxyConfig,
    cassette_path: str,
    fault_engine: FaultEngine | None = None,
) -> VCRProxyServer:
    store = CassetteStore(cassette_path)
    return VCRProxyServer(config=config, cassette=store, fault_engine=fault_engine)
