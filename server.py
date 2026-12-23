#!/usr/bin/env python3
"""Minimal hardened server for the romantic date-invite page (zero dependencies).

Run in Termux on Nothing Phone 2a:
  export TELEGRAM_BOT_TOKEN="YOUR_NEW_TOKEN"
  export TELEGRAM_CHAT_ID="YOUR_CHAT_ID"
  python3 server.py

Then point cloudflared to http://127.0.0.1:8080
"""

from collections import defaultdict, deque
import json
import os
import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

BASE_DIR = Path(__file__).resolve().parent
INDEX_PATH = BASE_DIR / "index.html"

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8080"))
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

MAX_BODY_BYTES = 1024
RATE_LIMIT_MAX = 5          # max requests per IP per window
RATE_LIMIT_WINDOW = 600     # 10 minutes
ALLOWED_MINUTES = {"00", "15", "30", "45"}
DATE_RE = re.compile(r"^[А-Яа-яЁё]{2},\s\d{1,2}\s[а-яё]{3,4}$")

_rate_lock = threading.Lock()
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self';"
    ),
}


def is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    with _rate_lock:
        bucket = _rate_buckets[client_ip]
        while bucket and now - bucket[0] > RATE_LIMIT_WINDOW:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_MAX:
            return True
        bucket.append(now)
        return False


def send_telegram_message(date_label: str, hour: str, minute: str) -> tuple[bool, int, str]:
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        return False, 500, "Server Telegram credentials are not configured"

    text = "\n".join([
        "💌 Она сказала «Да»!",
        "",
        f"📅 Дата: {date_label}",
        f"⏰ Время: {hour}:{minute}",
    ])
    payload = urlencode({
        "chat_id": TELEGRAM_CHAT_ID,
        "text": text,
    }).encode("utf-8")

    req = Request(
        f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
        data=payload,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urlopen(req, timeout=10) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
            if resp.status == 200 and body.get("ok"):
                return True, 200, "sent"
            return False, 502, "telegram_error"
    except HTTPError as err:
        print(f"[telegram] HTTPError {err.code}", file=sys.stderr, flush=True)
        return False, 502, f"telegram_http_{err.code}"
    except (URLError, TimeoutError, ValueError) as err:
        print(f"[telegram] error: {type(err).__name__}", file=sys.stderr, flush=True)
        return False, 502, "telegram_unreachable"


class DateInviteHandler(BaseHTTPRequestHandler):
    server_version = "DateInvite"
    sys_version = ""

    def _client_ip(self) -> str:
        # Cloudflare Tunnel sets CF-Connecting-IP; fall back to local socket IP
        cf_ip = self.headers.get("CF-Connecting-IP", "").strip()
        return cf_ip or self.client_address[0]

    def _send_security_headers(self) -> None:
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)

    def _send_json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            try:
                content = INDEX_PATH.read_bytes()
            except OSError:
                self._send_json(404, {"ok": False, "error": "not_found"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(content)
            return

        if path == "/healthz":
            self._send_json(200, {"ok": True})
            return

        # Never expose directory listings or other files in the folder
        self._send_json(404, {"ok": False, "error": "not_found"})

    def do_HEAD(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            try:
                size = INDEX_PATH.stat().st_size
            except OSError:
                self.send_response(404)
                self._send_security_headers()
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(size))
            self.send_header("Cache-Control", "no-cache")
            self._send_security_headers()
            self.end_headers()
            return

        self.send_response(404)
        self._send_security_headers()
        self.end_headers()

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/api/confirm":
            self._send_json(404, {"ok": False, "error": "not_found"})
            return

        ip = self._client_ip()
        if is_rate_limited(ip):
            self._send_json(429, {"ok": False, "error": "too_many_requests"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"ok": False, "error": "invalid_length"})
            return

        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(413, {"ok": False, "error": "payload_too_large"})
            return

        try:
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"ok": False, "error": "invalid_json"})
            return

        if not isinstance(payload, dict):
            self._send_json(400, {"ok": False, "error": "invalid_json"})
            return

        date_label = str(payload.get("date", "")).strip()
        hour = str(payload.get("hour", "")).strip()
        minute = str(payload.get("minute", "")).strip()

        if (
            not DATE_RE.match(date_label)
            or not re.fullmatch(r"\d{2}", hour)
            or int(hour) > 23
            or minute not in ALLOWED_MINUTES
        ):
            self._send_json(400, {"ok": False, "error": "invalid_datetime"})
            return

        ok, status, err = send_telegram_message(date_label, hour, minute)
        if ok:
            self._send_json(200, {"ok": True})
        else:
            self._send_json(status, {"ok": False, "error": err})

    def log_message(self, fmt: str, *args) -> None:
        # Clean concise access log without leaking secrets
        print(f"[{self.log_date_time_string()}] {self._client_ip()} {fmt % args}", flush=True)


def main() -> None:
    if not INDEX_PATH.is_file():
        print(f"ERROR: {INDEX_PATH} not found", file=sys.stderr)
        sys.exit(1)
    if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
        print(
            "WARNING: TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is not set — "
            "/api/confirm will return 500 until configured.",
            file=sys.stderr,
        )
    server = ThreadingHTTPServer((HOST, PORT), DateInviteHandler)
    print(f"Serving date-invite on http://{HOST}:{PORT} (Ctrl+C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.", flush=True)
        server.server_close()


if __name__ == "__main__":
    main()
