"""Approval gate for first-time LAN clients (AirDrop-style pairing)."""
import json
import os
import threading
import time
from pathlib import Path


def _settings_file():
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    folder = Path(base) / "NetworkShared"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "trusted_devices.json"


class PairingGate:
    """Blocks first HTTP access from a LAN address until the desktop user approves it."""

    def __init__(self, approval_timeout=90):
        self.approval_timeout = int(approval_timeout)
        self._lock = threading.RLock()
        self._pending = {}
        self._queue = []
        self._trusted = self._load()
        self._app = None

    def _load(self):
        try:
            data = json.loads(_settings_file().read_text(encoding="utf-8"))
            return {str(x) for x in data if isinstance(x, str)}
        except Exception:
            return set()

    def _save(self):
        path = _settings_file()
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(sorted(self._trusted), ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temp, path)

    def trust(self, address):
        with self._lock:
            self._trusted.add(str(address))
            self._save()

    def revoke(self, address):
        with self._lock:
            self._trusted.discard(str(address))
            self._save()

    def trusted_addresses(self):
        with self._lock:
            return sorted(self._trusted)

    def next_request(self):
        with self._lock:
            while self._queue:
                item = self._queue.pop(0)
                if not item["event"].is_set():
                    return {"address": item["address"], "created": item["created"]}
        return None

    def approve(self, address, approved):
        address = str(address)
        with self._lock:
            item = self._pending.get(address)
            if not item:
                return False
            if approved:
                self._trusted.add(address)
                self._save()
            item["approved"] = bool(approved)
            item["event"].set()
            self._pending.pop(address, None)
            return True

    def middleware(self, app):
        gate = self

        class ApprovalMiddleware:
            def __call__(self, environ, start_response):
                address = str(environ.get("REMOTE_ADDR") or "")
                if environ.get("HTTP_X_NETWORKSHARED_DISCOVERY") == "1" and environ.get("REQUEST_METHOD") == "PROPFIND" and environ.get("HTTP_DEPTH") == "0":
                    return app(environ, start_response)
                if address in ("", "127.0.0.1", "::1"):
                    return app(environ, start_response)
                with gate._lock:
                    if address in gate._trusted:
                        return app(environ, start_response)
                    item = gate._pending.get(address)
                    if item is None:
                        item = {"address": address, "created": time.time(),
                                "event": threading.Event(), "approved": False}
                        gate._pending[address] = item
                        gate._queue.append(item)
                if not item["event"].wait(gate.approval_timeout):
                    with gate._lock:
                        gate._pending.pop(address, None)
                        item["event"].set()
                    status = "403 Forbidden"
                    body = b"Network Shared: this device has not been paired."
                    start_response(status, [("Content-Type", "text/plain; charset=utf-8"),
                                            ("Content-Length", str(len(body)))])
                    return [body]
                if not item.get("approved"):
                    body = b"Network Shared: pairing request was declined."
                    start_response("403 Forbidden", [("Content-Type", "text/plain; charset=utf-8"),
                                                      ("Content-Length", str(len(body)))])
                    return [body]
                return app(environ, start_response)

        return ApprovalMiddleware()
