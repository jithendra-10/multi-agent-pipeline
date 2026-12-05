import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def target() -> Path:
    return FIXTURES / "target"


Route = Callable[[str, str, dict, Any], tuple[int, Any]]


class HttpStandIn:
    """A local HTTP server for a third-party API (OSV, GitHub): ``route(method, path, headers,
    body)`` returns ``(status, reply)``; a dict or list reply is sent as JSON, a str as text.
    Every request is kept in ``requests``."""

    def __init__(self, route: Route):
        self.requests: list[tuple[str, str, dict, Any]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self, method: str) -> None:
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = json.loads(raw) if raw else None
                headers = {k.lower(): v for k, v in self.headers.items()}
                outer.requests.append((method, self.path, headers, body))
                status, reply = route(method, self.path, headers, body)
                text = reply if isinstance(reply, str) else json.dumps(reply)
                kind = "text/plain" if isinstance(reply, str) else "application/json"
                data = text.encode()
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):  # noqa: N802
                self._handle("GET")

            def do_POST(self):  # noqa: N802
                self._handle("POST")

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def http_stand_in():
    servers: list[HttpStandIn] = []

    def make(route: Route) -> HttpStandIn:
        servers.append(HttpStandIn(route))
        return servers[-1]

    yield make
    for server in servers:
        server.close()
