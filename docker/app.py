"""Lightweight zero-dependency HTTP health and telemetry microservice for AegisOps."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import time

START_TIME = time.monotonic()
PORT = int(os.environ.get("PORT", "8080"))


class HealthHandler(BaseHTTPRequestHandler):
    """Serve JSON health and container telemetry on / and /health."""

    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/health"):
            uptime_seconds = round(time.monotonic() - START_TIME, 2)
            self._send_json(
                200,
                {
                    "service": "aegisops-container-api",
                    "status": "healthy",
                    "runtime": "Docker",
                    "managed_by": "Ansible",
                    "hostname": socket.gethostname(),
                    "uptime_seconds": uptime_seconds,
                },
            )
            return

        self._send_json(404, {"error": "Not Found", "path": path})

    def log_message(self, format: str, *args) -> None:
        # Keep stdout logs clean and structured for Docker logs
        print(f"[{self.log_date_time_string()}] {self.address_string()} - {format % args}")


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), HealthHandler)
    print(f"Starting aegisops-container-api on 0.0.0.0:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
