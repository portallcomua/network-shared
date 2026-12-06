"""One-time-token mobile file portal scoped to the selected shared folder."""
import cgi
import html
import mimetypes
import os
import secrets
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit, parse_qs, parse_qsl, urlencode
from app_language import tr


def parse_byte_range(header, size):
    size = max(0, int(size))
    if not header:
        return (0, size - 1)
    if not str(header).startswith("bytes=") or "," in str(header):
        return None
    spec = str(header)[6:].strip()
    if "-" not in spec:
        return None
    first, last = spec.split("-", 1)
    try:
        if first == "":
            suffix = int(last)
            if suffix <= 0 or size == 0:
                return None
            return (max(0, size - suffix), size - 1)
        start = int(first)
        end = int(last) if last else size - 1
    except ValueError:
        return None
    if start < 0 or start >= size or end < start:
        return None
    return (start, min(end, size - 1))


class PhonePortal:
    def __init__(self, root, password=None, port_start=8100, port_end=8110, read_only=False):
        self.root = Path(root).resolve()
        self.read_only = bool(read_only)
        self.token = secrets.token_urlsafe(24)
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
            server_version = "NetworkSharedPhone/2.7"

            def log_message(self, *_args):
                return

            def _authorized(self):
                cookies = {}
                for part in (self.headers.get("Cookie") or "").split(";"):
                    if "=" in part:
                        key, value = part.strip().split("=", 1)
                        cookies[key] = value
                return secrets.compare_digest(cookies.get("ns_phone", ""), portal.token)

            def _bootstrap(self):
                supplied = (parse_qs(urlsplit(self.path).query).get("t") or [""])[0]
                if supplied and secrets.compare_digest(supplied, portal.token):
                    self.send_response(303)
                    self.send_header("Set-Cookie", "ns_phone={}; Path=/; HttpOnly; SameSite=Strict".format(portal.token))
                    self.send_header("Location", "/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return True
                if not self._authorized():
                    self.send_error(403, "QR-посилання недійсне. Відскануйте QR-код ще раз.")
                    return True
                return False

            def _target(self, relative):
                target = (portal.root / unquote(relative or "").lstrip("/")).resolve()
                try:
                    target.relative_to(portal.root)
                except ValueError:
                    return None
                return target

            def do_GET(self):
                if self._bootstrap():
                    return
                relative = unquote(urlsplit(self.path).path).lstrip("/")
                target = self._target(relative)
                if target is None:
                    self.send_error(403)
                elif not target.exists():
                    self.send_error(404)
                elif target.is_dir():
                    self._directory(target, relative)
                elif target.is_file():
                    self._file(target)

            def do_HEAD(self):
                if self._bootstrap():
                    return
                target = self._target(urlsplit(self.path).path)
                if target and target.is_file():
                    self._file(target, head_only=True)
                else:
                    self.send_error(404)

            def _directory(self, folder, relative):
                rows = []
                current = relative.rstrip("/")
                if current:
                    parent = "/".join(current.split("/")[:-1])
                    rows.append("<li><a href='/" + quote(parent, safe="/") + "/'>⬅ ..</a></li>")
                try:
                    entries = sorted(folder.iterdir(), key=lambda p: (not p.is_dir(), p.name.casefold()))
                except OSError:
                    self.send_error(403)
                    return
                for item in entries:
                    if item.is_symlink():
                        continue
                    rel = (current + "/" if current else "") + item.name
                    href = "/" + quote(rel, safe="/")
                    if item.is_dir():
                        href += "/"
                        label = "📁 " + html.escape(item.name) + "/"
                        action = ""
                    else:
                        label = "📄 " + html.escape(item.name) + " (" + str(item.stat().st_size) + " bytes)"
                        action = "" if portal.read_only else (" <form class='inline' method='post' action='/action'>"
                                  "<input type='hidden' name='op' value='delete'>"
                                  "<input type='hidden' name='path' value='" + html.escape(rel, quote=True) + "'>"
                                  "<button>Видалити</button></form>")
                    rows.append("<li><a href='" + html.escape(href, quote=True) + "'>" + label + "</a>" + action + "</li>")
                escaped_current = html.escape(current, quote=True)
                body = (
                    "<!doctype html><html lang='uk'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
                    "<title>Network Shared</title><style>body{font:16px system-ui;margin:16px;background:#f3f5f8;color:#172033}"
                    "main{max-width:760px;margin:auto;background:white;padding:18px;border-radius:14px}a{color:#1557a6;text-decoration:none}"
                    "li{padding:8px;border-bottom:1px solid #eee;overflow-wrap:anywhere}.inline{display:inline}button{padding:8px;margin:3px}"
                    "input{max-width:100%;padding:8px;margin:4px 0}section{border-top:1px solid #ddd;margin-top:16px;padding-top:10px}</style><main>"
                    "<h2>Network Shared</h2><p>Спільна папка: /" + escaped_current + "</p><ul>" + "".join(rows) + "</ul>"
                    + ("" if portal.read_only else (
                    "<section><h3>Завантажити файли з телефона</h3><form method='post' action='/upload' enctype='multipart/form-data'>"
                    "<input type='hidden' name='folder' value='" + escaped_current + "'><input type='file' name='files' multiple required>"
                    "<button>Завантажити</button></form></section>"
                    "<section><h3>Створити папку</h3><form method='post' action='/action'><input type='hidden' name='op' value='mkdir'>"
                    "<input type='hidden' name='path' value='" + escaped_current + "'><input name='name' placeholder='Назва папки' required><button>Створити</button></form></section>"
                    "<section><h3>Перейменувати елемент</h3><form method='post' action='/action'><input type='hidden' name='op' value='rename'>"
                    "<input type='hidden' name='path' value='" + escaped_current + "'><input name='old' placeholder='Поточна назва' required>"
                    "<input name='name' placeholder='Нова назва' required><button>Перейменувати</button></form></section>")) +
                    "</main></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _file(self, path, head_only=False):
                try:
                    size = path.stat().st_size
                    content_type = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
                    requested_range = self.headers.get("Range")
                    byte_range = parse_byte_range(requested_range, size)
                    if byte_range is None:
                        self.send_response(416)
                        self.send_header("Content-Range", "bytes */{}".format(size))
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    start, end = byte_range
                    length = max(0, end - start + 1)
                    partial = bool(requested_range)
                    self.send_response(206 if partial else 200)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(length))
                    if partial:
                        self.send_header("Content-Range", "bytes {}-{}/{}".format(start, end, size))
                    disposition = "inline" if content_type.startswith(("video/", "audio/", "image/")) or content_type == "application/pdf" else "attachment"
                    self.send_header("Content-Disposition", disposition + "; filename*=UTF-8''" + quote(path.name))
                    self.end_headers()
                    if head_only or length <= 0:
                        return
                    with path.open("rb") as stream:
                        stream.seek(start)
                        remaining = length
                        while remaining:
                            chunk = stream.read(min(256 * 1024, remaining))
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            remaining -= len(chunk)
                except (OSError, BrokenPipeError):
                    return

            def do_POST(self):
                if portal.read_only:
                    self.send_error(403, "Read-only mode is enabled")
                    return
                if not self._authorized():
                    self.send_error(403)
                    return
                if urlsplit(self.path).path == "/upload":
                    self._upload()
                elif urlsplit(self.path).path == "/action":
                    self._action()
                else:
                    self.send_error(404)

            def _upload(self):
                try:
                    form = cgi.FieldStorage(fp=self.rfile, headers=self.headers,
                        environ={"REQUEST_METHOD": "POST", "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                                 "CONTENT_LENGTH": self.headers.get("Content-Length", "0")})
                    folder_name = form.getfirst("folder", "")
                    folder = self._target(folder_name)
                    if folder is None or not folder.is_dir():
                        raise ValueError("Invalid upload folder")
                    fields = form["files"] if "files" in form else []
                    if not isinstance(fields, list):
                        fields = [fields]
                    for field in fields:
                        filename = os.path.basename(field.filename or "")
                        if not filename:
                            continue
                        destination = (folder / filename).resolve()
                        destination.relative_to(portal.root)
                        with open(destination, "wb") as output:
                            shutil.copyfileobj(field.file, output, length=1024 * 1024)
                    self._redirect("/" + quote(folder_name, safe="/") + ("/" if folder_name else ""))
                except Exception as exc:
                    self.send_error(400, str(exc))

            def _action(self):
                length = min(int(self.headers.get("Content-Length", "0") or 0), 1024 * 1024)
                data = {key: values[0] for key, values in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
                op = data.get("op", "")
                if op == "delete":
                    rel = data.get("path", "").strip("/")
                    target = self._target(rel)
                    if target is None or target == portal.root:
                        self.send_error(400, "Invalid path")
                        return
                    try:
                        if target.is_dir():
                            shutil.rmtree(target)
                        else:
                            target.unlink()
                        parent = target.parent.relative_to(portal.root).as_posix()
                        self._redirect("/" + quote(parent, safe="/") + ("/" if parent else ""))
                    except Exception as exc:
                        self.send_error(400, str(exc))
                    return

                folder_name = data.get("path", "").strip("/")
                folder = self._target(folder_name)
                if folder is None or not folder.is_dir():
                    self.send_error(400, "Invalid folder")
                    return
                try:
                    if op == "mkdir":
                        name = os.path.basename(data.get("name", "").strip())
                        if not name or name in (".", ".."):
                            raise ValueError("Invalid folder name")
                        (folder / name).mkdir()
                    elif op == "rename":
                        old = os.path.basename(data.get("old", "").strip())
                        new = os.path.basename(data.get("name", "").strip())
                        if not old or not new or old in (".", "..") or new in (".", ".."):
                            raise ValueError("Invalid name")
                        source, destination = folder / old, folder / new
                        source.resolve().relative_to(portal.root)
                        destination.resolve().relative_to(portal.root)
                        source.rename(destination)
                    else:
                        raise ValueError("Unsupported operation")
                    self._redirect("/" + quote(folder_name, safe="/") + ("/" if folder_name else ""))
                except Exception as exc:
                    self.send_error(400, str(exc))

            def _redirect(self, location):
                self.send_response(303)
                self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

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
