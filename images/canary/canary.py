"""Decoy SMTP credentials for hetzner2's bait .env, and the SMTP listener that catches their use.

HTTP (HTTP_PORT): NGINX's default server passes .env requests to /bait with the client in X-Real-IP.
Each fetch gets a Laravel-style .env with its own decoy SMTP login, generated here and kept in SQLite,
so a later use of the login names the IP that fetched it. /healthz answers "ok".

SMTP (SMTP_PORT): reached through NGINX's stream proxy on the public port 587, which sends the client's
address in a PROXY protocol v1 header (Docker Desktop's port forwarding would hide it). Offers STARTTLS
and AUTH PLAIN/LOGIN. A decoy login is accepted, and mail sent with it is swallowed, never relayed;
anything else gets 535.

Every event goes to the Wazuh manager as syslog (program "smtp-canary", a JSON message) and to stdout:
  bait_served   a decoy was handed out          srcip = the fetcher
  decoy_used    someone logged in with a decoy  srcip = the user     (Wazuh bans for good)
  decoy_fetcher the fetcher of a used decoy     srcip = the fetcher  (Wazuh bans for good)
  auth_failed   a login that is no decoy        srcip = the client
  mail_attempt  mail sent with a decoy login    srcip = the user
"""
import base64
import ipaddress
import json
import os
import secrets
import socket
import socketserver
import sqlite3
import ssl
import string
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))
SMTP_PORT = int(os.environ.get("SMTP_PORT", "2587"))
PUBLIC_SMTP_HOST = os.environ.get("PUBLIC_SMTP_HOST", "88.99.215.101")
PUBLIC_SMTP_PORT = os.environ.get("PUBLIC_SMTP_PORT", "587")
SYSLOG_HOST = os.environ.get("SYSLOG_HOST", "wazuh.manager")
SYSLOG_PORT = int(os.environ.get("SYSLOG_PORT", "514"))
DATA_DIR = os.environ.get("DATA_DIR", "/data")
# Only these peers may name the client (X-Real-IP, PROXY header): NGINX on the host, through Docker
TRUSTED = [ipaddress.ip_network(n.strip()) for n in
           os.environ.get("TRUSTED_PROXIES", "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16").split(",")]
DECOYS_PER_IP_PER_HOUR = 20
MAX_SMTP_SESSIONS = 50
SMTP_TIMEOUT = 30
MAX_MESSAGE = 1024 * 1024

DB_PATH = os.path.join(DATA_DIR, "canary.db")
CERT = os.path.join(DATA_DIR, "smtp.crt")
KEY = os.path.join(DATA_DIR, "smtp.key")
_db_lock = threading.Lock()
_sessions = threading.BoundedSemaphore(MAX_SMTP_SESSIONS)


def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("""CREATE TABLE IF NOT EXISTS decoys (
        username TEXT PRIMARY KEY, password TEXT NOT NULL, fetched_ip TEXT, fetched_at REAL,
        path TEXT, useragent TEXT, used INTEGER NOT NULL DEFAULT 0)""")
    conn.execute("CREATE INDEX IF NOT EXISTS decoys_ip ON decoys (fetched_ip, fetched_at)")
    return conn


def emit(event, srcip, **fields):
    """One event to stdout and to Wazuh's syslog listener; delivery problems never stop the service."""
    message = json.dumps({"canary": {"event": event, **fields}, "srcip": srcip}, separators=(",", ":"))
    print(message, flush=True)
    now = time.gmtime()
    # RFC 3164: local0.info, "Mmm dd hh:mm:ss" with the day padded by a space
    line = f"<134>{time.strftime('%b', now)} {now.tm_mday:2d} {time.strftime('%H:%M:%S', now)} canarytokens smtp-canary: {message}"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(line.encode()[:8000], (SYSLOG_HOST, SYSLOG_PORT))
    except OSError as error:
        print(json.dumps({"syslog_error": str(error)}), file=sys.stderr, flush=True)


def trusted(peer):
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(address in network for network in TRUSTED)


def clean_ip(value):
    try:
        return str(ipaddress.ip_address(value.strip()))
    except (ValueError, AttributeError):
        return None


def random_word(length, alphabet=string.ascii_lowercase + string.digits):
    return "".join(secrets.choice(alphabet) for _ in range(length))


def issue_decoy(ip, path, useragent):
    """A new decoy login for this fetch; past the hourly limit per IP, the newest one again."""
    now = time.time()
    with _db_lock, db() as conn:
        recent = conn.execute(
            "SELECT username, password FROM decoys WHERE fetched_ip = ? AND fetched_at > ? ORDER BY fetched_at DESC",
            (ip, now - 3600)).fetchall()
        if len(recent) >= DECOYS_PER_IP_PER_HOUR:
            return recent[0][0], recent[0][1], False
        username = f"noreply-{random_word(10)}"
        password = secrets.token_urlsafe(18)
        conn.execute("INSERT INTO decoys (username, password, fetched_ip, fetched_at, path, useragent) VALUES (?, ?, ?, ?, ?, ?)",
                     (username, password, ip, now, path[:300], (useragent or "")[:300]))
        return username, password, True


def bait_env(username, password):
    app_key = base64.b64encode(secrets.token_bytes(32)).decode()
    return f"""APP_NAME=Laravel
APP_ENV=production
APP_KEY=base64:{app_key}
APP_DEBUG=false
APP_URL=https://app.internal

LOG_CHANNEL=stack
LOG_LEVEL=error

DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=app
DB_USERNAME=app
DB_PASSWORD={secrets.token_urlsafe(16)}

CACHE_DRIVER=redis
QUEUE_CONNECTION=database
SESSION_DRIVER=redis

MAIL_MAILER=smtp
MAIL_HOST={PUBLIC_SMTP_HOST}
MAIL_PORT={PUBLIC_SMTP_PORT}
MAIL_USERNAME={username}
MAIL_PASSWORD={password}
MAIL_ENCRYPTION=tls
MAIL_FROM_ADDRESS="noreply@app.internal"
MAIL_FROM_NAME="${{APP_NAME}}"
"""


class HttpHandler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, status, body, content_type="text/plain"):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            return self._send(200, "ok\n")
        if path != "/bait":
            return self._send(404, "Not Found\n")
        peer = self.client_address[0]
        ip = clean_ip(self.headers.get("X-Real-IP", "")) if trusted(peer) else None
        ip = ip or peer
        original = self.headers.get("X-Original-URI", path)
        useragent = self.headers.get("User-Agent", "")
        username, password, new = issue_decoy(ip, original, useragent)
        emit("bait_served", ip, username=username, path=original[:300], useragent=useragent[:300], new=new)
        self._send(200, bait_env(username, password))


class SmtpSession:
    def __init__(self, conn, peer):
        self.conn = conn
        self.client = peer
        self.buffer = b""
        self.tls = False
        self.decoy = None   # the decoy username once a decoy login succeeded

    def readline(self):
        while b"\n" not in self.buffer:
            chunk = self.conn.recv(4096)
            if not chunk:
                raise ConnectionError
            self.buffer += chunk
            if len(self.buffer) > 8192:
                raise ConnectionError
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.rstrip(b"\r").decode("utf-8", "replace")

    def send(self, text):
        self.conn.sendall((text + "\r\n").encode())

    def proxy_header(self):
        """NGINX's PROXY v1 line names the real client; only trusted peers may send one."""
        if not trusted(self.client):
            return
        # NGINX sends the header at once; a client talking to us directly waits for our greeting instead
        self.conn.settimeout(2)
        try:
            line = self.readline()
        except TimeoutError:
            return
        finally:
            self.conn.settimeout(SMTP_TIMEOUT)
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "PROXY":
            self.client = clean_ip(parts[2]) or self.client
        else:
            self.buffer = (line + "\r\n").encode() + self.buffer

    def check_login(self, username, password):
        with _db_lock, db() as conn:
            row = conn.execute("SELECT password, fetched_ip, fetched_at, path, useragent FROM decoys WHERE username = ?",
                               (username,)).fetchone()
            if row:
                conn.execute("UPDATE decoys SET used = used + 1 WHERE username = ?", (username,))
        if not row:
            emit("auth_failed", self.client, username=username[:100], tls=self.tls)
            return False
        stored, fetched_ip, fetched_at, path, useragent = row
        fetched = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(fetched_at or 0))
        emit("decoy_used", self.client, username=username, password_ok=secrets.compare_digest(stored, password),
             fetched_ip=fetched_ip, fetched_at=fetched, path=path, tls=self.tls)
        if fetched_ip and fetched_ip != self.client:
            emit("decoy_fetcher", fetched_ip, username=username, used_by=self.client, fetched_at=fetched,
                 path=path, useragent=useragent)
        self.decoy = username
        return True

    def auth(self, args):
        mechanism = args[0].upper() if args else ""
        try:
            if mechanism == "PLAIN":
                blob = args[1] if len(args) > 1 else (self.send("334 ") or self.readline())
                _, username, password = base64.b64decode(blob).decode("utf-8", "replace").split("\0", 2)
            elif mechanism == "LOGIN":
                if len(args) > 1:
                    username = base64.b64decode(args[1]).decode("utf-8", "replace")
                else:
                    self.send("334 VXNlcm5hbWU6")
                    username = base64.b64decode(self.readline()).decode("utf-8", "replace")
                self.send("334 UGFzc3dvcmQ6")
                password = base64.b64decode(self.readline()).decode("utf-8", "replace")
            else:
                return self.send("504 5.5.4 Unrecognized authentication type")
        except (ValueError, IndexError):
            return self.send("501 5.5.2 Cannot decode response")
        if self.check_login(username, password):
            self.send("235 2.7.0 Authentication successful")
        else:
            time.sleep(1)
            self.send("535 5.7.8 Error: authentication failed")

    def run(self):
        self.proxy_header()
        self.send("220 mail.app.internal ESMTP Postfix")
        recipients = []
        commands = 0
        while commands < 200:
            commands += 1
            line = self.readline()
            verb, _, rest = line.partition(" ")
            verb = verb.upper()
            args = rest.split()
            if verb in ("EHLO", "HELO"):
                if verb == "HELO":
                    self.send("250 mail.app.internal")
                    continue
                features = ["mail.app.internal", "PIPELINING", f"SIZE {MAX_MESSAGE}", "8BITMIME"]
                features += ["AUTH PLAIN LOGIN"] if self.tls else ["STARTTLS", "AUTH PLAIN LOGIN"]
                for feature in features[:-1]:
                    self.send(f"250-{feature}")
                self.send(f"250 {features[-1]}")
            elif verb == "STARTTLS" and not self.tls:
                self.send("220 2.0.0 Ready to start TLS")
                context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
                context.load_cert_chain(CERT, KEY)
                self.conn = context.wrap_socket(self.conn, server_side=True)
                self.buffer = b""
                self.tls = True
            elif verb == "AUTH":
                self.auth(args)
            elif verb == "MAIL":
                self.send("250 2.1.0 Ok" if self.decoy else "530 5.7.0 Authentication required")
            elif verb == "RCPT":
                if not self.decoy:
                    self.send("530 5.7.0 Authentication required")
                    continue
                recipients.append(rest[3:].strip()[:200])
                self.send("250 2.1.5 Ok")
            elif verb == "DATA":
                if not self.decoy:
                    self.send("530 5.7.0 Authentication required")
                    continue
                self.send("354 End data with <CR><LF>.<CR><LF>")
                size = 0
                while True:
                    data_line = self.readline()
                    size += len(data_line) + 2
                    if data_line == "." or size > MAX_MESSAGE:
                        break
                # Swallowed: nothing is ever relayed
                emit("mail_attempt", self.client, username=self.decoy, recipients=recipients[:20], size=size)
                recipients = []
                self.send(f"250 2.0.0 Ok: queued as {random_word(10, string.ascii_uppercase + string.digits)}")
            elif verb == "RSET":
                recipients = []
                self.send("250 2.0.0 Ok")
            elif verb == "NOOP":
                self.send("250 2.0.0 Ok")
            elif verb == "QUIT":
                self.send("221 2.0.0 Bye")
                return
            else:
                self.send("502 5.5.2 Error: command not recognized")


class SmtpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        if not _sessions.acquire(blocking=False):
            return
        try:
            self.request.settimeout(SMTP_TIMEOUT)
            SmtpSession(self.request, self.client_address[0]).run()
        except (ConnectionError, TimeoutError, ssl.SSLError):
            pass   # clients hanging up, stalling or failing TLS are normal
        except Exception as error:
            print(json.dumps({"smtp_error": f"{type(error).__name__}: {error}"[:300]}), file=sys.stderr, flush=True)
        finally:
            _sessions.release()


class ThreadingSmtpServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    db().close()
    smtp = ThreadingSmtpServer(("0.0.0.0", SMTP_PORT), SmtpHandler)
    threading.Thread(target=smtp.serve_forever, daemon=True).start()
    http = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), HttpHandler)
    print(json.dumps({"started": {"http": HTTP_PORT, "smtp": SMTP_PORT, "syslog": f"{SYSLOG_HOST}:{SYSLOG_PORT}"}}), flush=True)
    http.serve_forever()


if __name__ == "__main__":
    main()
