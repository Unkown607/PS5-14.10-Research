#!/usr/bin/env python3
"""PS5 14.20 WebKit chain host: DNS redirect + HTTPS server for User's Guide.

Usage:
    sudo python3 host.py
    sudo python3 host.py --ip 192.0.2.10
    python3 host.py --port 8443 --no-dns     # local testing

The script starts:
  * a DNS responder on UDP 53 that answers ``manuals.playstation.net`` with the
    host IP (all other queries are forwarded to --upstream-dns, default 1.1.1.1)
  * an HTTPS server on TCP 443 that serves this directory and rewrites the
    User's Guide path ``/document/<lang>/ps5/...`` to the repository root
  * a beacon sink for ``GET/POST /beacon/*`` (any POST is accepted as a beacon)

The chain posts progress beacons to ``/beacon/*``. They are printed to the
terminal and appended to ``beacons.log`` next to this script.

A self-signed certificate is generated with ``openssl`` on first run and stored
in ``certs/localhost.pem``.
"""

import argparse
import functools
import http.server
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
CERT_FILE = os.path.join(ROOT, "certs", "localhost.pem")
BEACON_LOG = os.path.join(ROOT, "beacons.log")
TARGET_HOST = "manuals.playstation.net"
DNS_TTL = 300

_beacon_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Terminal helpers
# ---------------------------------------------------------------------------

COLOR = sys.stdout.isatty()


def _style(text, *codes):
    if not COLOR:
        return text
    return "\033[" + ";".join(str(c) for c in codes) + "m" + text + "\033[0m"


def say(text):
    print(text, flush=True)


def info(text):
    say(_style("[+]", 32) + " " + text)


def warn(text):
    say(_style("[!]", 33) + " " + text)


def error(text):
    say(_style("[-]", 31) + " " + text)


# ---------------------------------------------------------------------------
# Certificate and network helpers
# ---------------------------------------------------------------------------

def local_ip():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def ensure_cert():
    """Create a self-signed certificate for manuals.playstation.net if absent."""
    if os.path.isfile(CERT_FILE):
        return True

    os.makedirs(os.path.dirname(CERT_FILE), exist_ok=True)
    key_path = os.path.join(ROOT, "certs", "key.pem")
    crt_path = os.path.join(ROOT, "certs", "cert.pem")

    result = subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_path,
            "-out",
            crt_path,
            "-days",
            "3650",
            "-subj",
            "/CN=manuals.playstation.net",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        error("failed to generate a certificate with openssl (is openssl installed?)")
        return False

    try:
        with open(crt_path, "rb") as crt, open(key_path, "rb") as key:
            combined = crt.read() + key.read()
        with open(CERT_FILE, "wb") as out:
            out.write(combined)
    finally:
        for path in (key_path, crt_path):
            try:
                os.remove(path)
            except OSError:
                pass

    info("generated self-signed certificate: certs/localhost.pem")
    return True


# ---------------------------------------------------------------------------
# Minimal DNS responder
# ---------------------------------------------------------------------------

def _parse_name(data, offset):
    labels = []
    seen = set()
    end = offset
    jumped = False
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                return None, end
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            if pointer in seen or pointer >= len(data):
                return None, end
            seen.add(pointer)
            offset = pointer
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
        if not jumped:
            end = offset
    return ".".join(labels).lower(), end


def _dns_response(query, host_ip):
    """Return a DNS response for manuals.playstation.net, or None to forward."""
    if len(query) < 12:
        return None
    qname, offset = _parse_name(query, 12)
    if qname is None or offset + 4 > len(query):
        return None
    if not (qname == TARGET_HOST or qname.endswith("." + TARGET_HOST)):
        return None

    qtype, _qclass = struct.unpack("!HH", query[offset:offset + 4])
    question = query[12:offset + 4]
    txid = query[:2]

    if qtype == 1:  # A
        header = txid + b"\x81\x80" + struct.pack("!HHHH", 1, 1, 0, 0)
        answer = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, DNS_TTL, 4)
            + socket.inet_aton(host_ip)
        )
        return header + question + answer

    # AAAA / other record types: NOERROR with no answers so the console uses IPv4.
    header = txid + b"\x81\x80" + struct.pack("!HHHH", 1, 0, 0, 0)
    return header + question


def _dns_nxdomain(query):
    if len(query) < 12:
        return None
    _qname, offset = _parse_name(query, 12)
    if _qname is None or offset + 4 > len(query):
        return None
    header = query[:2] + b"\x81\x83" + struct.pack("!HHHH", 1, 0, 0, 0)
    return header + query[12:offset + 4]


def _forward_dns(query, upstream):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.sendto(query, (upstream, 53))
        data, _addr = sock.recvfrom(4096)
        return data
    except OSError:
        return None
    finally:
        sock.close()


def _handle_dns_query(sock, data, addr, host_ip, upstream):
    response = _dns_response(data, host_ip)
    if response is None:
        response = _forward_dns(data, upstream)
        if response is None:
            response = _dns_nxdomain(data)
    if response:
        try:
            sock.sendto(response, addr)
        except OSError:
            pass


def start_dns(host_ip, port, upstream, stop_event):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", port))
    sock.settimeout(0.5)

    def loop():
        while not stop_event.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=_handle_dns_query,
                args=(sock, data, addr, host_ip, upstream),
                daemon=True,
            ).start()
        try:
            sock.close()
        except OSError:
            pass

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    return sock


# ---------------------------------------------------------------------------
# HTTPS server with User's Guide path rewriting and beacon sink
# ---------------------------------------------------------------------------

class GuideHandler(http.server.SimpleHTTPRequestHandler):
    server_version = "PS5-14.20-Chain-Host/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def log_message(self, fmt, *args):
        pass

    def log_request(self, code="-", size="-"):
        if not str(self.path).startswith("/beacon/"):
            say(_style(f"[http] {self.command} {self.path} -> {code}", 36))

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        super().end_headers()

    def _rewrite(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if not path.startswith("/beacon/"):
            match = re.match(r"^/document/[^/]+/ps5(?:/(.*))?$", path)
            if match:
                rest = match.group(1) or ""
                if rest == "" or rest.endswith("/"):
                    rest += "index.html"
                path = "/" + rest
            elif path in ("", "/"):
                path = "/index.html"

        self.path = urllib.parse.urlunsplit(("", "", path, parsed.query, ""))
        return path

    def _forbidden(self, path):
        parts = [part for part in path.split("/") if part]
        if any(part.startswith(".") for part in parts):
            return True
        if parts and parts[0] in ("certs", "beacons.log"):
            return True
        return False

    def _beacon(self, method):
        parsed = urllib.parse.urlsplit(self.path)
        tag = parsed.path[len("/beacon/"):] if parsed.path.startswith("/beacon/") else parsed.path.lstrip("/")
        body = ""
        if method == "POST":
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
                length = max(0, min(length, 1 << 20))
                if length:
                    body = self.rfile.read(length).decode("utf-8", "replace")
            except (ValueError, OSError):
                pass

        entry = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "method": method,
            "tag": tag,
            "query": parsed.query,
            "body": body,
        }
        with _beacon_lock:
            try:
                with open(BEACON_LOG, "a", encoding="utf-8") as log:
                    log.write(json.dumps(entry) + "\n")
            except OSError:
                pass

        preview = body.replace("\n", " ")[:300]
        say(_style(f"[beacon] {tag}", 35) + (f" | {preview}" if preview else ""))

        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def _serve(self, method):
        path = self._rewrite()
        if path.startswith("/beacon/"):
            return self._beacon(method)
        if self._forbidden(path):
            self.send_error(403, "Forbidden")
            return
        if method == "GET":
            super().do_GET()
        elif method == "HEAD":
            super().do_HEAD()

    def do_GET(self):
        self._serve("GET")

    def do_HEAD(self):
        self._serve("HEAD")

    def do_POST(self):
        # Every POST is treated as a beacon so probe output is never lost.
        self._beacon("POST")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()


def main():
    parser = argparse.ArgumentParser(
        description="DNS redirect + HTTPS host for the PS5 14.20 WebKit chain"
    )
    parser.add_argument("--ip", default=os.environ.get("PS5_HOST_IP", ""),
                        help="host IP address to advertise (default: auto-detect)")
    parser.add_argument("--port", type=int, default=443,
                        help="HTTPS port (default: 443)")
    parser.add_argument("--dns-port", type=int, default=53,
                        help="DNS UDP port (default: 53)")
    parser.add_argument("--no-dns", action="store_true",
                        help="do not start the built-in DNS responder")
    parser.add_argument("--upstream-dns", default="1.1.1.1",
                        help="DNS server used to forward unrelated queries (default: 1.1.1.1)")
    args = parser.parse_args()

    host_ip = args.ip or local_ip()
    if not host_ip:
        error("could not detect host IP; pass --ip <your-lan-ip>")
        return 1

    if not ensure_cert():
        return 1

    stop_event = threading.Event()

    if not args.no_dns:
        try:
            start_dns(host_ip, args.dns_port, args.upstream_dns, stop_event)
        except PermissionError:
            error(f"permission denied binding DNS port {args.dns_port}; run with sudo/root")
            return 1
        except OSError as exc:
            error(f"cannot bind DNS port {args.dns_port}: {exc}")
            return 1

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        context.load_cert_chain(certfile=CERT_FILE)
    except OSError as exc:
        error(f"cannot load certificate: {exc}")
        return 1

    handler = GuideHandler
    try:
        httpd = http.server.ThreadingHTTPServer(("0.0.0.0", args.port), handler)
    except PermissionError:
        error(f"permission denied binding HTTPS port {args.port}; run with sudo/root")
        stop_event.set()
        return 1
    except OSError as exc:
        error(f"cannot bind HTTPS port {args.port}: {exc}")
        stop_event.set()
        return 1

    httpd.daemon_threads = True
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

    info(f"host IP: {host_ip}")
    if not args.no_dns:
        info(f"DNS: {TARGET_HOST} -> {host_ip} (UDP {args.dns_port})")
    else:
        warn("DNS responder disabled (--no-dns); point the console DNS at this host yourself")
    info(f"HTTPS: https://{host_ip}/ (TCP {args.port})")
    say("")
    say("PS5 setup:")
    say("  1. Settings > Network > Set Up Internet Connection > Advanced Settings > DNS Settings")
    say(f"     Primary DNS: {host_ip}    Secondary DNS: 0.0.0.0")
    say("  2. Open Settings > User's Guide and accept the self-signed certificate prompt.")
    say("  3. Wait for the chain to finish; keep the page open until you are done.")
    say("")

    def _stop(_signum, _frame):
        stop_event.set()
        try:
            threading.Thread(target=httpd.shutdown, daemon=True).start()
        except Exception:
            pass

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        try:
            httpd.server_close()
        except OSError:
            pass
        say("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
