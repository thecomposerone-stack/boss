#!/usr/bin/env python3
"""BOSS web UI: stdlib only, listens on 127.0.0.1, never runs generated code."""
import argparse
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import boss
import boss_simple

HERE = Path(__file__).resolve().parent
OUT = Path(os.getenv("BOSS_PROJECTS", "~/projects/web")).expanduser()
TEMPLATES = {"site": ("web", "site.html"), "football": ("python", "football.py"), "agent": ("python", "agent.py")}
BUSY = threading.Lock()
TOKEN = ""
PORT = 8765


def load_token():
    path = boss.STATE_DIR / "web_token"
    if path.is_file():
        value = path.read_text().strip()
        if len(value) >= 16:
            return value
    boss._ensure_private_dir(boss.STATE_DIR)
    value = secrets.token_urlsafe(18)
    boss.atomic_write(path, value, private=True)
    return value


def save(code, kind, name=""):
    if kind not in boss_simple.FILENAMES:
        raise ValueError("نوع غير معروف")
    if not re.fullmatch(r"\d{8}-\d{6}-[0-9a-f]{4}", name or ""):
        name = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(2)
    folder = OUT / name
    folder.mkdir(parents=True, exist_ok=True)
    path = boss.safe(folder, boss_simple.FILENAMES[kind])
    boss.atomic_write(path, code)
    return name, str(path)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, data, ctype="application/json"):
        body = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def local_host(self):
        # blocks DNS rebinding
        return self.headers.get("Host", "") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def authed(self, token):
        return hmac.compare_digest((token or "").encode(), TOKEN.encode())

    def do_GET(self):
        url = urlsplit(self.path)
        if not self.local_host():
            return self.reply(403, {"error": "forbidden"})
        if url.path == "/" and self.authed(parse_qs(url.query).get("t", [""])[0]):
            return self.reply(200, (HERE / "ui.html").read_bytes(), "text/html")
        if url.path == "/api/health" and self.authed(self.headers.get("X-Token")):
            return self.reply(200, {"model": boss_simple.server_ready(), "busy": BUSY.locked()})
        self.reply(403, {"error": "افتح الرابط الكامل المطبوع في Termux"})

    def do_POST(self):
        if not self.local_host() or not self.authed(self.headers.get("X-Token")):
            return self.reply(403, {"error": "forbidden"})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 300_000:
                return self.reply(413, {"error": "الطلب كبير جداً"})
            d = json.loads(self.rfile.read(size))
            if self.path == "/api/template":
                kind, fname = TEMPLATES[d["name"]]
                code = (HERE / "templates" / fname).read_text(encoding="utf-8")
                pid, path = save(code, kind)
                return self.reply(200, {"ok": True, "code": code, "kind": kind, "id": pid, "path": path})
            if self.path == "/api/save":
                pid, path = save(str(d["code"]), d["kind"], d.get("id", ""))
                err = boss_simple.check(str(d["code"]), d["kind"])
                return self.reply(200, {"ok": not err, "error": err, "id": pid, "path": path})
            if self.path == "/api/generate":
                if not BUSY.acquire(blocking=False):
                    return self.reply(429, {"error": "في طلب شغال، انتظر"})
                try:
                    res = boss_simple.generate(str(d["request"]), d["kind"], str(d.get("previous", "")), print)
                finally:
                    BUSY.release()
                res["id"], res["path"] = save(res["code"], d["kind"])
                res["kind"] = d["kind"]
                return self.reply(200, res)
            self.reply(404, {"error": "not found"})
        except (KeyError, TypeError, ValueError, RuntimeError, OSError) as e:
            self.reply(400, {"error": boss.redact_secrets(str(e))})


def main():
    global TOKEN, PORT
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--open", action="store_true")
    args = ap.parse_args()
    PORT = args.port
    TOKEN = load_token()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    link = f"http://127.0.0.1:{PORT}/?t={TOKEN}"
    print(f"\nالواجهة شغالة. افتح في المتصفح:\n{link}\n\nللإيقاف: Ctrl+C")
    if args.open and shutil.which("termux-open-url"):
        subprocess.run(["termux-open-url", link], check=False)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nتوقفت.")


if __name__ == "__main__":
    main()
