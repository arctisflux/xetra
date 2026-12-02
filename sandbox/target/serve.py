"""Trivial lab-target listener.

Serves its own intentional-weakness profile and a banner on the no-egress
labnet, so the sandbox has an observable "exposed service". Contains no exploit
code and makes no outbound connections.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        # Deliberately verbose banner (an intentional weakness).
        self.send_header("Server", "LabTarget/0.1 (python2.7; openssl/1.0.2)")
        self.end_headers()
        self.wfile.write(b"xetra deliberately-vulnerable lab target\n")

    def log_message(self, *args):  # keep lab output quiet
        pass


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
