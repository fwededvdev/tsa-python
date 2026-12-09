"""HTTP frontend for the RFC 3161 TSA (freetsa.org compatible endpoints)."""

import argparse
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__
from .tsa import DEFAULT_POLICY_OID, TSAError, TSAService

log = logging.getLogger("tsa-server")

CONTENT_TYPE_QUERY = "application/timestamp-query"
CONTENT_TYPE_REPLY = "application/timestamp-reply"


def make_handler(service):
    class TSARequestHandler(BaseHTTPRequestHandler):
        server_version = f"python-tsa/{__version__}"

        def do_GET(self):
            body = (
                f"python-tsa {__version__} - RFC 3161 Time-Stamp Authority\n"
                f"policy: {service.policy_oid}\n"
                f"POST a {CONTENT_TYPE_QUERY} to this endpoint.\n"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            request_der = self.rfile.read(length) if length > 0 else b""
            try:
                reply_der = service.handle_request(request_der)
            except TSAError as exc:
                body = str(exc).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                log.warning("rejected request from %s: %s", self.client_address[0], exc)
                return
            except Exception:
                log.exception("internal error while handling request")
                self.send_response(500)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", CONTENT_TYPE_REPLY)
            self.send_header("Content-Length", str(len(reply_der)))
            self.end_headers()
            self.wfile.write(reply_der)
            log.info("issued time-stamp token to %s (%d bytes)",
                     self.client_address[0], len(reply_der))

        def log_message(self, fmt, *args):
            log.debug(fmt, *args)

    return TSARequestHandler


def build_parser():
    parser = argparse.ArgumentParser(
        prog="tsa-server",
        description="RFC 3161 / freetsa.org compatible time-stamp authority",
    )
    parser.add_argument("--cert", required=True,
                        help="PEM certificate of the TSA (issued by your CA)")
    parser.add_argument("--key", required=True,
                        help="PEM private key matching --cert")
    parser.add_argument("--chain", default=None,
                        help="PEM file with intermediate/CA certificates to embed")
    parser.add_argument("--serial-file", default="tsa-serial.txt",
                        help="file holding the persistent token serial counter")
    parser.add_argument("--policy", default=DEFAULT_POLICY_OID,
                        help="TSA policy OID announced in tokens")
    parser.add_argument("--host", default="0.0.0.0", help="bind address")
    parser.add_argument("--port", type=int, default=8080, help="bind port")
    return parser


def main(argv=None):
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    args = build_parser().parse_args(argv)
    service = TSAService(
        cert_path=args.cert,
        key_path=args.key,
        chain_path=args.chain,
        serial_file=args.serial_file,
        policy_oid=args.policy,
    )
    server = ThreadingHTTPServer((args.host, args.port), make_handler(service))
    log.info("python-tsa %s listening on %s:%d (policy %s)",
             __version__, args.host, args.port, args.policy)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
