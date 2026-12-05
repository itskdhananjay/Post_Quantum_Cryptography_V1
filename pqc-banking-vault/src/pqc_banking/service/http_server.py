"""Zero-dependency HTTP dispatcher and stdlib server adapter for testing & pentesting.

Wraps the exact same `BankingPQCServiceController` used by `service/app.py` (FastAPI),
applying identical auth, rate limiting, size caps, and security headers.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .controller import BankingPQCServiceController, SECURITY_HEADERS, ServiceResponse


def dispatch_http_request(
    controller: BankingPQCServiceController,
    *,
    method: str,
    path: str,
    raw_body: bytes = b"",
    headers: dict[str, str] | None = None,
    client_id: str = "127.0.0.1",
) -> ServiceResponse:
    """Route a raw HTTP request through auth, size caps, JSON parsing, and controller."""
    norm_headers = {k.lower(): v for k, v in (headers or {}).items()}
    method_u = method.upper()

    if method_u == "GET" and path == "/health":
        return controller.handle_health()

    denied = controller.authenticate_and_limit(
        authorization_header=norm_headers.get("authorization"),
        client_id=client_id,
    )
    if denied is not None:
        return denied

    if method_u == "GET":
        if path == "/v1/audit":
            return controller.handle_audit()
        return ServiceResponse(
            404,
            {"error": {"code": "NOT_FOUND", "message": "Endpoint not found"}},
            dict(SECURITY_HEADERS),
        )

    if method_u == "POST":
        if len(raw_body) > controller.config.max_request_bytes:
            return ServiceResponse(
                413,
                {"error": {"code": "PAYLOAD_TOO_LARGE", "message": "Request body exceeds size limit"}},
                dict(SECURITY_HEADERS),
            )
        try:
            parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except Exception:
            return ServiceResponse(
                400,
                {"error": {"code": "MALFORMED_JSON", "message": "Request body must be valid JSON"}},
                dict(SECURITY_HEADERS),
            )
        if not isinstance(parsed, dict):
            return ServiceResponse(
                400,
                {"error": {"code": "MALFORMED_JSON", "message": "JSON root must be an object"}},
                dict(SECURITY_HEADERS),
            )

        if path == "/v1/identities":
            return controller.handle_create_identity(parsed)
        if path == "/v1/identities/revoke":
            return controller.handle_revoke_identity(parsed)
        if path == "/v1/seal":
            return controller.handle_seal(parsed)
        if path == "/v1/open":
            return controller.handle_open(parsed)
        return ServiceResponse(
            404,
            {"error": {"code": "NOT_FOUND", "message": "Endpoint not found"}},
            dict(SECURITY_HEADERS),
        )

    return ServiceResponse(
        405,
        {"error": {"code": "METHOD_NOT_ALLOWED", "message": "HTTP method not allowed"}},
        dict(SECURITY_HEADERS),
    )


def start_stdlib_http_server(
    controller: BankingPQCServiceController,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
) -> tuple[ThreadingHTTPServer, threading.Thread]:
    """Start a background HTTP server bound to localhost for integration & pentesting."""

    class PQCHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, resp: ServiceResponse) -> None:
            raw = json.dumps(resp.body, separators=(",", ":")).encode("utf-8")
            self.send_response(resp.status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in resp.headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _handle(self, method: str) -> None:
            try:
                content_len = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send(
                    ServiceResponse(
                        400,
                        {"error": {"code": "INVALID_HEADER", "message": "Invalid Content-Length"}},
                        dict(SECURITY_HEADERS),
                    )
                )
                return
            if content_len > controller.config.max_request_bytes:
                self._send(
                    ServiceResponse(
                        413,
                        {"error": {"code": "PAYLOAD_TOO_LARGE", "message": "Request body exceeds size limit"}},
                        dict(SECURITY_HEADERS),
                    )
                )
                return
            raw = self.rfile.read(content_len) if content_len > 0 else b""
            resp = dispatch_http_request(
                controller,
                method=method,
                path=self.path,
                raw_body=raw,
                headers=dict(self.headers.items()),
                client_id=self.client_address[0],
            )
            self._send(resp)

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

    server = ThreadingHTTPServer((host, port), PQCHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread
