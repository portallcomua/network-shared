"""Password-protected, read-only phone browser limited to the selected share root."""
import base64
import hashlib
import hmac
import html
import mimetypes
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit
from app_language import tr


class PhonePortal:
    def __init__(self, root, password, port_start=8100, port_end=8110):
        self.root = Path(root).resolve()
        self.password = str(password)
        self.port_start = int(port_start)
        self.port_end = int(port_end)
        self.server = None
        self.thread = None
        self.port = None

    def start(self):
        if not self.root.is_dir():
            raise ValueError("Спільна папка не існує.")
        portal = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "NetworkSharedPhone/1.0"

            def log_message(self, *_args):
                return

            def _authorized(self):
                header = self.headers.get("Authorization", "")
                if not header.startswith("Basic "):
                    return False
                try:
                    raw = base64.b64decode(header[6:], validate=True).decode("utf-8")
                    _user, supplied = raw.split(":", 1)
                except Exception:
                    return False
                return hmac.compare_digest(supplied, portal.password)

            def _deny(self):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="Network Shared phone access", charset="UTF-8"')
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                if not self._authorized():
                    self._deny()
                    return
                raw_path = unquote(urlsplit(self.path).path)
                relative = raw_path.lstrip("/")
                target = (portal.root / relative).resolve()
                try:
                    target.relative_to(portal.root)
                except ValueError:
                    self.send_error(403)
                    return
                if not target.exists():
                    self.send_error(404)
                    return
                if target.is_dir():
                    self._directory(target, relative)
                elif target.is_file():
                    self._file(target)

            def _directory(self, folder, relative):
                rows = []
                if relative:
                    parent = "/".join(relative.rstrip("/").split("/")[:-1])
                    rows.append('<li><a href="/' + html.escape(parent, quote=True) + '/">⬅ ..</a></li>')
                try:
                    entries = sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.casefold()))
                except OSError:
                    self.send_error(403)
                    return
                for item in entries:
                    if item.is_symlink():
                        continue
                    name = html.escape(item.name)
                    href = "/" + (relative.rstrip("/") + "/" if relative else "") + __import__("urllib.parse", fromlist=["quote"]).quote(item.name)
                    if item.is_dir():
                        href += "/"
                        label = "📁 " + name + "/"
                    else:
                        try:
                            size = item.stat().st_size
                        except OSError:
                            size = 0
                        label = "📄 " + name + " (" + str(size) + " bytes)"
                    rows.append('<li><a href="' + html.escape(href, quote=True) + '">' + label + '</a></li>')
                language = "uk" if tr("uk", "en") == "uk" else "en"
                body = ("<!doctype html><html lang='" + language + "'><meta name='viewport' content='width=device-width,initial-scale=1'>"
                        "<meta charset='utf-8'><title>Network Shared</title>"
                        "<style>body{font:16px system-ui;margin:20px;background:#f5f7fa;color:#172033}"
                        "main{max-width:760px;margin:auto;background:white;padding:18px;border-radius:14px}"
                        "a{color:#1557a6;text-decoration:none;display:block;padding:9px;border-bottom:1px solid #eee}"
                        "h2{font-size:20px;overflow-wrap:anywhere}</style><main><h2>Network Shared</h2>"
                        "<p>" + tr("Захищений доступ лише до вибраної спільної папки.", "Secure access to the selected shared folder only.") + "</p><ul>" +
                        "".join(rows) + "</ul></main></html>")
                data = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _file(self, path):
                try:
                    size = path.stat().st_size
                    content_type = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
                    self.send_response(200)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(size))
                    self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + __import__("urllib.parse", fromlist=["quote"]).quote(path.name))
                    self.end_headers()
                    with path.open("rb") as stream:
                        while True:
                            chunk = stream.read(256 * 1024)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                except (OSError, BrokenPipeError):
                    return

        last_error = None
        for port in range(self.port_start, self.port_end + 1):
            try:
                self.server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
                self.server.daemon_threads = True
                self.port = port
                break
            except OSError as exc:
                last_error = exc
        if not self.server:
            raise OSError("Немає вільного порту для доступу з телефона: " + str(last_error))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.port

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
            self.port = None
