from __future__ import annotations

import concurrent.futures
import http.client
import json
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from vcr_proxy import (
    CassetteStore,
    FaultEngine,
    FaultRule,
    ProxyConfig,
    REDACTED,
    VCRProxyServer,
    compute_request_key,
    normalize_target,
    sanitize_body,
    sanitize_headers,
    sanitize_json_value,
)


class _UpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, status: int, content_type: str, body: bytes, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self) -> None:
        self.server.hits += 1  # type: ignore[attr-defined]
        if self.path.startswith("/api/items"):
            payload = {"items": ["alpha", "beta"], "path": self.path, "secret": "upstream-secret-value"}
            self._send(
                200,
                "application/json",
                json.dumps(payload).encode("utf-8"),
                extra={"Set-Cookie": "session=supersecret"},
            )
            return
        if self.path == "/api/binary":
            data = bytes(range(256))
            self._send(200, "application/octet-stream", data)
            return
        if self.path == "/api/utf8":
            text = "acao-cafeteria-sao-paulo: \u00e1\u00e9\u00ed\u00f3\u00fa \u00e7 \u00e3\u00f5 \u2603".encode("utf-8")
            self._send(200, "text/plain; charset=utf-8", text)
            return
        if self.path.startswith("/api/concurrent/"):
            item_id = self.path.rsplit("/", 1)[-1]
            body = json.dumps({"id": item_id}).encode("utf-8")
            self._send(200, "application/json", body)
            return
        self._send(404, "application/json", b'{"error":"not_found"}')

    def do_POST(self) -> None:
        self.server.hits += 1  # type: ignore[attr-defined]
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        if self.path == "/api/login":
            data = json.loads(body.decode("utf-8"))
            resp = {"user": data.get("user"), "token": "live-jwt-token-xyz", "ok": True}
            self._send(200, "application/json", json.dumps(resp).encode("utf-8"))
            return
        self._send(201, "application/json", body)


class _UpstreamServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        self.hits = 0
        super().__init__(("127.0.0.1", 0), _UpstreamHandler)


def _start_server(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def _request(
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


class VCRProxyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "cassette.db"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_sanitize_sensitive_headers(self) -> None:
        cleaned = sanitize_headers({
            "Authorization": "Bearer secret",
            "Cookie": "sid=123",
            "X-API-Key": "abc",
            "Content-Type": "application/json",
            "X-Custom": "keep",
        }, extra_sensitive=("X-Custom",))
        self.assertEqual(cleaned["Authorization"], REDACTED)
        self.assertEqual(cleaned["Cookie"], REDACTED)
        self.assertEqual(cleaned["X-API-Key"], REDACTED)
        self.assertEqual(cleaned["X-Custom"], REDACTED)
        self.assertEqual(cleaned["Content-Type"], "application/json")

    def test_sanitize_nested_json_secrets(self) -> None:
        raw = {
            "user": "carlos",
            "password": "pw",
            "nested": {
                "api_key": "k1",
                "items": [{"token": "t1", "name": "ok"}],
            },
        }
        cleaned = sanitize_json_value(raw)
        self.assertEqual(cleaned["user"], "carlos")
        self.assertEqual(cleaned["password"], REDACTED)
        self.assertEqual(cleaned["nested"]["api_key"], REDACTED)
        self.assertEqual(cleaned["nested"]["items"][0]["token"], REDACTED)
        self.assertEqual(cleaned["nested"]["items"][0]["name"], "ok")

    def test_sanitize_preserves_binary_body(self) -> None:
        binary = b"\x00\xff\xfe\x80\x01\x02"
        self.assertEqual(sanitize_body(binary, "application/octet-stream"), binary)

    def test_sanitize_form_urlencoded_body(self) -> None:
        raw = b"user=carlos&password=secret123&api_key=xyz&role=dev"
        cleaned = sanitize_body(raw, "application/x-www-form-urlencoded").decode("utf-8")
        self.assertNotIn("secret123", cleaned)
        self.assertNotIn("xyz", cleaned)
        self.assertIn("role=dev", cleaned)
        self.assertIn("user=carlos", cleaned)

    def test_normalize_query_string_order_and_secrets(self) -> None:
        a = normalize_target("/search?z=2&api_key=real1&a=1")
        b = normalize_target("/search?a=1&api_key=real2&z=2")
        self.assertEqual(a, b)
        self.assertNotIn("real1", a)
        self.assertNotIn("real2", b)

    def test_request_key_differs_by_method_and_body(self) -> None:
        k_get = compute_request_key("GET", "/api/x", b"")
        k_post_a = compute_request_key("POST", "/api/x", b'{"n":1}')
        k_post_b = compute_request_key("POST", "/api/x", b'{"n":2}')
        self.assertNotEqual(k_get, k_post_a)
        self.assertNotEqual(k_post_a, k_post_b)

    def test_record_and_replay_after_upstream_shutdown(self) -> None:
        upstream = _UpstreamServer()
        _start_server(upstream)
        store = CassetteStore(self.db_path)

        rec_proxy = VCRProxyServer(
            ProxyConfig(mode="record", port=0, upstream=f"http://127.0.0.1:{upstream.server_port}"),
            cassette=store,
        )
        _start_server(rec_proxy)
        try:
            status, headers, body = _request(rec_proxy.server_port, "GET", "/api/items?b=2&a=1")
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("x-vcr-recorded"), "true")
            live = json.loads(body.decode("utf-8"))
            self.assertEqual(live["items"], ["alpha", "beta"])
            self.assertEqual(live["secret"], "upstream-secret-value")
        finally:
            rec_proxy.shutdown()
            rec_proxy.server_close()
            upstream.shutdown()
            upstream.server_close()

        replay_proxy = VCRProxyServer(ProxyConfig(mode="replay", port=0), cassette=store)
        _start_server(replay_proxy)
        try:
            status, headers, body = _request(replay_proxy.server_port, "GET", "/api/items?a=1&b=2")
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("x-vcr-replay"), "hit")
            replayed = json.loads(body.decode("utf-8"))
            self.assertEqual(replayed["items"], ["alpha", "beta"])
            self.assertEqual(replayed["secret"], REDACTED)
        finally:
            replay_proxy.shutdown()
            replay_proxy.server_close()
            store.close()

    def test_replay_miss_returns_501_with_details(self) -> None:
        store = CassetteStore(self.db_path)
        proxy = VCRProxyServer(ProxyConfig(mode="replay", port=0), cassette=store)
        _start_server(proxy)
        try:
            status, headers, body = _request(proxy.server_port, "GET", "/api/missing?foo=bar")
            self.assertEqual(status, 501)
            self.assertEqual(headers.get("x-content-type-options"), "nosniff")
            self.assertEqual(headers.get("x-frame-options"), "DENY")
            payload = json.loads(body.decode("utf-8"))
            self.assertEqual(payload["error"], "cassette_miss")
            self.assertEqual(payload["method"], "GET")
            self.assertEqual(payload["target"], "/api/missing?foo=bar")
        finally:
            proxy.shutdown()
            proxy.server_close()
            store.close()

    def test_record_sanitizes_persisted_secrets_but_returns_live_response(self) -> None:
        upstream = _UpstreamServer()
        _start_server(upstream)
        store = CassetteStore(self.db_path)
        proxy = VCRProxyServer(
            ProxyConfig(mode="record", port=0, upstream=f"http://127.0.0.1:{upstream.server_port}"),
            cassette=store,
        )
        _start_server(proxy)
        try:
            req_payload = json.dumps({"user": "ana", "password": "my-real-password"}).encode("utf-8")
            status, _, body = _request(
                proxy.server_port,
                "POST",
                "/api/login",
                headers={"Content-Type": "application/json", "Authorization": "Bearer topsecret"},
                body=req_payload,
            )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["token"], "live-jwt-token-xyz")

            rows = store.list_interactions()
            self.assertEqual(len(rows), 1)
            stored = rows[0]
            self.assertEqual(stored.request_headers["Authorization"], REDACTED)
            self.assertNotIn(b"my-real-password", stored.request_body)
            self.assertNotIn(b"live-jwt-token-xyz", stored.response_body)
        finally:
            proxy.shutdown()
            proxy.server_close()
            upstream.shutdown()
            upstream.server_close()
            store.close()

    def test_binary_payload_roundtrip_record_and_replay(self) -> None:
        upstream = _UpstreamServer()
        _start_server(upstream)
        store = CassetteStore(self.db_path)
        rec = VCRProxyServer(
            ProxyConfig(mode="record", port=0, upstream=f"http://127.0.0.1:{upstream.server_port}"),
            cassette=store,
        )
        _start_server(rec)
        try:
            status, _, live_bytes = _request(rec.server_port, "GET", "/api/binary")
            self.assertEqual(status, 200)
            self.assertEqual(live_bytes, bytes(range(256)))
        finally:
            rec.shutdown()
            rec.server_close()
            upstream.shutdown()
            upstream.server_close()

        rep = VCRProxyServer(ProxyConfig(mode="replay", port=0), cassette=store)
        _start_server(rep)
        try:
            status, _, replay_bytes = _request(rep.server_port, "GET", "/api/binary")
            self.assertEqual(status, 200)
            self.assertEqual(replay_bytes, bytes(range(256)))
        finally:
            rep.shutdown()
            rep.server_close()
            store.close()

    def test_utf8_payload_roundtrip(self) -> None:
        upstream = _UpstreamServer()
        _start_server(upstream)
        store = CassetteStore(self.db_path)
        rec = VCRProxyServer(
            ProxyConfig(mode="record", port=0, upstream=f"http://127.0.0.1:{upstream.server_port}"),
            cassette=store,
        )
        _start_server(rec)
        try:
            status, _, body = _request(rec.server_port, "GET", "/api/utf8")
            self.assertEqual(status, 200)
            self.assertIn("sao-paulo", body.decode("utf-8"))
            self.assertIn("\u2603", body.decode("utf-8"))
        finally:
            rec.shutdown()
            rec.server_close()
            upstream.shutdown()
            upstream.server_close()
            store.close()

    def test_passthrough_forwards_without_recording(self) -> None:
        upstream = _UpstreamServer()
        _start_server(upstream)
        store = CassetteStore(self.db_path)
        proxy = VCRProxyServer(
            ProxyConfig(mode="passthrough", port=0, upstream=f"http://127.0.0.1:{upstream.server_port}"),
            cassette=store,
        )
        _start_server(proxy)
        try:
            status, _, body = _request(proxy.server_port, "GET", "/api/items")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["items"], ["alpha", "beta"])
            self.assertEqual(store.count(), 0)
            self.assertEqual(upstream.hits, 1)
        finally:
            proxy.shutdown()
            proxy.server_close()
            upstream.shutdown()
            upstream.server_close()
            store.close()

    def test_fault_injection_status_429_and_503(self) -> None:
        store = CassetteStore(self.db_path)
        engine = FaultEngine([
            FaultRule(path_pattern=r"^/api/rate", status=429),
            FaultRule(path_pattern=r"^/api/down", status=503, body='{"down":true}'),
        ])
        proxy = VCRProxyServer(ProxyConfig(mode="replay", port=0), cassette=store, fault_engine=engine)
        _start_server(proxy)
        try:
            s1, h1, _ = _request(proxy.server_port, "GET", "/api/rate")
            s2, h2, b2 = _request(proxy.server_port, "GET", "/api/down")
            self.assertEqual(s1, 429)
            self.assertEqual(h1.get("x-vcr-fault"), "true")
            self.assertEqual(h1.get("x-frame-options"), "DENY")
            self.assertEqual(s2, 503)
            self.assertEqual(h2.get("x-vcr-fault"), "true")
            self.assertEqual(json.loads(b2), {"down": True})
        finally:
            proxy.shutdown()
            proxy.server_close()
            store.close()

    def test_fault_injection_latency_delay(self) -> None:
        store = CassetteStore(self.db_path)
        engine = FaultEngine([FaultRule(path_pattern=r"^/api/slow", delay_ms=150, status=503)])
        proxy = VCRProxyServer(ProxyConfig(mode="replay", port=0), cassette=store, fault_engine=engine)
        _start_server(proxy)
        try:
            start = time.monotonic()
            status, _, _ = _request(proxy.server_port, "GET", "/api/slow")
            elapsed_ms = (time.monotonic() - start) * 1000.0
            self.assertEqual(status, 503)
            self.assertGreaterEqual(elapsed_ms, 120.0)
        finally:
            proxy.shutdown()
            proxy.server_close()
            store.close()

    def test_json_export_and_import_roundtrip(self) -> None:
        upstream = _UpstreamServer()
        _start_server(upstream)
        store = CassetteStore(self.db_path)
        rec = VCRProxyServer(
            ProxyConfig(mode="record", port=0, upstream=f"http://127.0.0.1:{upstream.server_port}"),
            cassette=store,
        )
        _start_server(rec)
        try:
            _request(rec.server_port, "GET", "/api/items")
            _request(rec.server_port, "GET", "/api/binary")
        finally:
            rec.shutdown()
            rec.server_close()
            upstream.shutdown()
            upstream.server_close()

        json_path = Path(self.tmpdir.name) / "exported.json"
        exported = store.export_json(json_path)
        self.assertEqual(exported, 2)
        store.close()

        restored_db = Path(self.tmpdir.name) / "restored.db"
        restored = CassetteStore(restored_db)
        imported = restored.import_json(json_path)
        self.assertEqual(imported, 2)
        items = restored.list_interactions()
        self.assertEqual(items[1].response_body, bytes(range(256)))
        restored.close()

    def test_oversized_body_rejected_with_413(self) -> None:
        store = CassetteStore(self.db_path)
        proxy = VCRProxyServer(ProxyConfig(mode="replay", port=0, max_body_bytes=64), cassette=store)
        _start_server(proxy)
        try:
            status, headers, _ = _request(
                proxy.server_port,
                "POST",
                "/api/upload",
                headers={"Content-Type": "application/octet-stream"},
                body=b"x" * 128,
            )
            self.assertEqual(status, 413)
            self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        finally:
            proxy.shutdown()
            proxy.server_close()
            store.close()

    def test_admin_stats_security_headers_and_token(self) -> None:
        store = CassetteStore(self.db_path)
        proxy = VCRProxyServer(
            ProxyConfig(mode="replay", port=0, admin_token="secret-admin-token"),
            cassette=store,
        )
        _start_server(proxy)
        try:
            unauth, headers_u, _ = _request(proxy.server_port, "GET", "/__vcr/stats")
            self.assertEqual(unauth, 401)
            self.assertEqual(headers_u.get("x-content-type-options"), "nosniff")
            self.assertEqual(headers_u.get("x-frame-options"), "DENY")
            self.assertIn("default-src 'none'", headers_u.get("content-security-policy", ""))

            ok, headers_ok, body = _request(
                proxy.server_port,
                "GET",
                "/__vcr/stats",
                headers={"X-VCR-Token": "secret-admin-token"},
            )
            self.assertEqual(ok, 200)
            self.assertEqual(headers_ok.get("x-frame-options"), "DENY")
            stats = json.loads(body.decode("utf-8"))
            self.assertEqual(stats["mode"], "replay")
            self.assertEqual(stats["cassette_count"], 0)
        finally:
            proxy.shutdown()
            proxy.server_close()
            store.close()

    def test_concurrent_record_and_replay(self) -> None:
        upstream = _UpstreamServer()
        _start_server(upstream)
        store = CassetteStore(self.db_path)
        rec = VCRProxyServer(
            ProxyConfig(mode="record", port=0, upstream=f"http://127.0.0.1:{upstream.server_port}"),
            cassette=store,
        )
        _start_server(rec)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                futures = [
                    pool.submit(_request, rec.server_port, "GET", f"/api/concurrent/{i}")
                    for i in range(20)
                ]
                results = [f.result() for f in futures]
            self.assertTrue(all(status == 200 for status, _, _ in results))
            self.assertEqual(store.count(), 20)
        finally:
            rec.shutdown()
            rec.server_close()
            upstream.shutdown()
            upstream.server_close()

        rep = VCRProxyServer(ProxyConfig(mode="replay", port=0), cassette=store)
        _start_server(rep)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                futures = [
                    pool.submit(_request, rep.server_port, "GET", f"/api/concurrent/{i}")
                    for i in range(20)
                ]
                results = [f.result() for f in futures]
            self.assertTrue(all(status == 200 for status, _, _ in results))
            for i, (_, _, body) in enumerate(results):
                self.assertEqual(json.loads(body)["id"], str(i))
        finally:
            rep.shutdown()
            rep.server_close()
            store.close()

    def test_sql_injection_inputs_handled_safely(self) -> None:
        store = CassetteStore(self.db_path)
        try:
            malicious = "'; DROP TABLE interactions; --"
            self.assertIsNone(store.match(malicious))
            self.assertEqual(store.count(), 0)
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
