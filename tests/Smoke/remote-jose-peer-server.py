"""Independent HTTPS listener; only used in an isolated network namespace."""
import http.server
import socket
import ssl
import sys
import time

address, certificate, key = sys.argv[1:4]


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        print(f"request {self.server.server_address[0]} {self.headers.get('Host')} {self.path}", flush=True)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://127.0.0.2:19443/jwks")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b" " * 2048 if self.path == "/oversized" else b'{"keys":[]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/jwk-set+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.path == "/slow":
            self.wfile.write(body[:1])
            self.wfile.flush()
            time.sleep(7)
            try:
                self.wfile.write(body[1:])
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                pass
        else:
            self.wfile.write(body)

    def log_message(self, format, *args):
        pass


class Server(http.server.HTTPServer):
    address_family = socket.AF_INET6 if ":" in address else socket.AF_INET


with Server((address, 19443), Handler) as server:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print("ready", flush=True)
    server.serve_forever()
