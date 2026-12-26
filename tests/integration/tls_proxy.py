from __future__ import annotations

import http.client
import os
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802 - stdlib handler contract
        self._forward()

    def do_POST(self):  # noqa: N802 - stdlib handler contract
        self._forward()

    def do_HEAD(self):  # noqa: N802 - stdlib handler contract
        self._forward()

    def _forward(self):
        body_length = int(self.headers.get("Content-Length", "0"))
        if body_length < 0 or body_length > 1_048_576:
            self.send_error(413)
            return
        body = self.rfile.read(body_length) if body_length else None
        headers = {
            key: value for key, value in self.headers.items()
            if key.lower() not in {"host", "connection", "content-length", "transfer-encoding", "x-forwarded-proto"}
        }
        # The TLS terminator overwrites this header; client-supplied values never pass through.
        headers["X-Forwarded-Proto"] = "https"
        if body is not None:
            headers["Content-Length"] = str(len(body))
        upstream = http.client.HTTPConnection(
            os.getenv("NODO_UPSTREAM_HOST", "nodo-api"),
            int(os.getenv("NODO_UPSTREAM_PORT", "8765")), timeout=8,
        )
        try:
            upstream.request(self.command, self.path, body=body, headers=headers)
            response = upstream.getresponse()
            payload = response.read(2 * 1024 * 1024 + 1)
            if len(payload) > 2 * 1024 * 1024:
                self.send_error(502)
                return
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in {"connection", "transfer-encoding", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "upgrade"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
        except (OSError, http.client.HTTPException):
            self.send_error(502)
        finally:
            upstream.close()

    def log_message(self, _format, *_args):
        return


def main():
    server = ThreadingHTTPServer(("0.0.0.0", 8443), ProxyHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain("/certs/server.crt", "/certs/server.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
