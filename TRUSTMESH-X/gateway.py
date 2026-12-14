"""Local HTTP gateway for TRUSTMESH-X ESP32 telemetry.

The gateway intentionally accepts only JSON POST packets on /api/telemetry,
passes them through the same SecurityEngine used by the Streamlit dashboard,
and keeps the HTTP response small enough for an ESP32 client.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class _GatewayHandler(BaseHTTPRequestHandler):
    engine = None
    server_version = "TRUSTMESH-X-Gateway/1.0"

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/health", "/api/health"):
            self._send_json(200, {"ok": True, "service": "TRUSTMESH-X telemetry gateway"})
            return
        if self.path == "/api/telemetry/latest":
            history = self.engine.telemetry_history
            if history:
                latest = dict(history[-1])
                latest["timestamp"] = str(latest.get("timestamp", ""))
                self._send_json(200, {"ok": True, "reading": latest})
            else:
                self._send_json(200, {"ok": True, "reading": None})
            return
        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/telemetry":
            self._send_json(404, {"ok": False, "error": "Use /api/telemetry"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4096:
                raise ValueError("invalid content length")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("JSON body must be an object")
            signature = str(payload.pop("hmac", ""))
            result = self.engine.verify_message(payload, signature, source="REAL_ESP32")
            self._send_json(200, {
                "ok": result.status == "AUTHENTICATED",
                "status": result.status,
                "gateway_decision": result.gateway_decision,
                "event_id": result.event.get("event_id"),
                "trust_score": result.trust_after,
            })
        except Exception as exc:  # Keep malformed packets from killing the gateway.
            self._send_json(400, {"ok": False, "error": str(exc)})

    def log_message(self, fmt: str, *args: Any) -> None:
        print("[TRUSTMESH-X gateway] " + (fmt % args))


def start_gateway(engine, host: str = "0.0.0.0", port: int = 8505):
    """Start one gateway per Python process and return (server, message)."""
    existing = getattr(start_gateway, "server", None)
    if existing is not None:
        return existing, f"already listening on {host}:{port}"
    _GatewayHandler.engine = engine
    try:
        server = ThreadingHTTPServer((host, port), _GatewayHandler)
    except OSError as exc:
        return None, f"unavailable on {host}:{port}: {exc}"
    thread = threading.Thread(target=server.serve_forever, name="trustmesh-gateway", daemon=True)
    thread.start()
    start_gateway.server = server
    return server, f"listening on {host}:{port}"
