"""Persistent background folder synchronization profiles."""
import os
import hashlib
import threading
from pathlib import Path

import ctypes
from ctypes import wintypes

from requests.auth import HTTPDigestAuth

from app_language import load_settings, save_setting
from network_features import sync_webdav_folder


def _valid_remote_folder_name(value):
    name = str(value or "").strip()
    if not name or name in (".", "..") or len(name) > 80:
        return False
    if any(ord(char) < 32 or char in '<>:"/\\|?*' for char in name):
        return False
    if name.endswith((".", " ")):
        return False
    reserved = {"CON", "PRN", "AUX", "NUL"}
    reserved.update("COM" + str(i) for i in range(1, 10))
    reserved.update("LPT" + str(i) for i in range(1, 10))
    return name.split(".", 1)[0].upper() not in reserved


class BackgroundSyncManager:
    """Runs saved two-way sync profiles independently of remote file windows."""

    def __init__(self, get_peers, get_password, on_status=None,
                 sync_function=None, interval=60):
        self.get_peers = get_peers
        self.password_provider = get_password
        self._credentials = {}
        self.on_status = on_status or (lambda _message: None)
        self.sync_function = sync_function or sync_webdav_folder
        self.interval = max(15, int(interval))
        self._lock = threading.RLock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        saved = load_settings().get("sync_profiles", [])
        self._profiles = self._clean_profiles(saved)

    @staticmethod
    def _clean_profiles(profiles):
        if not isinstance(profiles, list):
            return []
        cleaned = []
        seen = set()
        for item in profiles:
            if not isinstance(item, dict):
                continue
            peer_id = str(item.get("peer_id") or "").strip()
            folder = str(item.get("local_folder") or "").strip()
            if not peer_id or not folder:
                continue
            folder = os.path.abspath(os.path.expanduser(folder))
            key = (peer_id, os.path.normcase(folder))
            if key in seen:
                continue
            seen.add(key)
            remote_subfolder = str(item.get("remote_subfolder") or "").strip()
            if not _valid_remote_folder_name(remote_subfolder):
                remote_subfolder = ""
            cleaned.append({
                "peer_id": peer_id,
                "local_folder": folder,
                "remote_subfolder": remote_subfolder,
                "mode": "two-way",
            })
        return cleaned

    @staticmethod
    def _folder_key(folder):
        value = os.path.expanduser(str(folder))
        return os.path.normcase(os.path.normpath(os.path.realpath(os.path.abspath(value))))

    @classmethod
    def _same_folder(cls, first, second):
        try:
            return os.path.samefile(str(first), str(second))
        except (OSError, ValueError):
            return cls._folder_key(first) == cls._folder_key(second)

    def profiles(self, peer_id=None):
        with self._lock:
            items = [dict(item) for item in self._profiles]
        if peer_id is not None:
            items = [item for item in items if item["peer_id"] == str(peer_id)]
        return items

    def has_profile(self, peer_id, local_folder):
        return any(
            item["peer_id"] == str(peer_id)
            and self._same_folder(item["local_folder"], local_folder)
            for item in self.profiles()
        )

    def _credential_file(self, peer_id):
        base = Path(os.environ.get("APPDATA") or Path.home())
        folder = base / "NetworkShared" / "credentials"
        folder.mkdir(parents=True, exist_ok=True)
        key = hashlib.sha256(str(peer_id).encode("utf-8")).hexdigest()
        return folder / (key + ".dpapi")

    @staticmethod
    def _dpapi(data, decrypt=False):
        if os.name != "nt":
            return None
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_byte)),
            ]
        source_buffer = ctypes.create_string_buffer(data)
        source = DATA_BLOB(
            len(data),
            ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_byte)),
        )
        target = DATA_BLOB()
        crypt = ctypes.WinDLL("Crypt32.dll", use_last_error=True)
        kernel = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
        if decrypt:
            crypt.CryptUnprotectData.argtypes = [
                ctypes.POINTER(DATA_BLOB),
                ctypes.POINTER(wintypes.LPWSTR),
                ctypes.POINTER(DATA_BLOB),
                wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD,
                ctypes.POINTER(DATA_BLOB),
            ]
            crypt.CryptUnprotectData.restype = wintypes.BOOL
            ok = crypt.CryptUnprotectData(
                ctypes.byref(source), None, None, None, None, 0,
                ctypes.byref(target),
            )
        else:
            crypt.CryptProtectData.argtypes = [
                ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR,
                ctypes.POINTER(DATA_BLOB), wintypes.LPVOID,
                wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
            ]
            crypt.CryptProtectData.restype = wintypes.BOOL
            ok = crypt.CryptProtectData(
                ctypes.byref(source), "Network Shared peer password",
                None, None, None, 0, ctypes.byref(target),
            )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        kernel.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel.LocalFree.restype = wintypes.HLOCAL
        try:
            return ctypes.string_at(target.pbData, target.cbData)
        finally:
            kernel.LocalFree(target.pbData)

    def set_password(self, peer_id, password):
        peer_id = str(peer_id)
        password = str(password or "")
        if not password:
            return False
        self._credentials[peer_id] = password
        if os.name == "nt":
            encrypted = self._dpapi(password.encode("utf-8"))
            path = self._credential_file(peer_id)
            temp = path.with_suffix(".tmp")
            temp.write_bytes(encrypted)
            os.replace(temp, path)
        return True

    def get_peer_password(self, peer_id):
        peer_id = str(peer_id)
        if peer_id in self._credentials:
            return self._credentials[peer_id]
        if os.name != "nt":
            return None
        path = self._credential_file(peer_id)
        if not path.is_file():
            return None
        try:
            password = self._dpapi(path.read_bytes(), decrypt=True).decode("utf-8")
            self._credentials[peer_id] = password
            return password
        except Exception:
            return None

    def add_profile(self, peer_id, local_folder, remote_subfolder=None):
        folder = Path(local_folder).expanduser().resolve()
        if not folder.is_dir():
            raise ValueError("Оберіть наявну папку для синхронізації.")
        peer_id = str(peer_id or "").strip()
        if not peer_id:
            raise ValueError("Не визначено комп’ютер для синхронізації.")
        remote_subfolder = str(remote_subfolder or folder.name or "Shared").strip()
        if not _valid_remote_folder_name(remote_subfolder):
            raise ValueError("Вкажіть коректну назву папки: без \\ / : * ? \" < > | та зарезервованих імен Windows.")
        profile = {
            "peer_id": peer_id,
            "local_folder": str(folder),
            "remote_subfolder": remote_subfolder,
            "mode": "two-way",
        }
        with self._lock:
            existing = next((
                item for item in self._profiles
                if item["peer_id"] == peer_id
                and self._same_folder(item["local_folder"], folder)
            ), None)
            if existing:
                return existing
            if any(
                item["peer_id"] == peer_id
                and item.get("remote_subfolder") == remote_subfolder
                for item in self._profiles
            ):
                raise ValueError("Така назва віддаленої папки вже використовується для цього комп’ютера.")
            self._profiles.append(profile)
            save_setting("sync_profiles", self._profiles)
        self._wake.set()
        return profile

    def remove_profiles(self, peer_id, local_folder=None):
        peer_id = str(peer_id)
        target = None
        if local_folder is not None:
            target = self._folder_key(local_folder)
        with self._lock:
            kept = [
                item for item in self._profiles
                if not (
                    item["peer_id"] == peer_id
                    and (target is None or self._same_folder(item["local_folder"], local_folder))
                )
            ]
            removed = len(self._profiles) - len(kept)
            if removed:
                self._profiles = kept
                save_setting("sync_profiles", self._profiles)
        self._wake.set()
        return removed

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="NetworkSharedBackgroundSync", daemon=True
        )
        self._thread.start()

    def wake(self):
        self._wake.set()

    def stop(self):
        self._stop.set()
        self._wake.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def run_once(self):
        profiles = self.profiles()
        if not profiles:
            return
        peers = {item.get("id"): item for item in self.get_peers()}
        for profile in profiles:
            if self._stop.is_set():
                break
            peer = peers.get(profile["peer_id"])
            if not peer or not peer.get("sharing"):
                self.on_status("Автосинхронізація: очікуємо доступність комп’ютера та його спільної папки.")
                continue
            folder = profile["local_folder"]
            if not os.path.isdir(folder):
                self.on_status("Автосинхронізація: локальну папку не знайдено — " + folder)
                continue
            auth = None
            if peer.get("auth_required"):
                password = self.password_provider(peer["id"])
                if not password:
                    self.on_status("Автосинхронізація: потрібен пароль спільної папки.")
                    continue
                auth = HTTPDigestAuth("network", password)
            try:
                sync_peer = dict(peer)
                sync_peer["remote_subfolder"] = profile.get("remote_subfolder", "")
                count = self.sync_function(sync_peer, auth, folder, profile["mode"])
                self.on_status(
                    "Автосинхронізація: " + os.path.basename(folder)
                    + " — оновлено об’єктів: " + str(count)
                )
            except Exception as exc:
                self.on_status("Автосинхронізація: " + str(exc))

    def _run(self):
        while not self._stop.is_set():
            self.run_once()
            self._wake.wait(self.interval)
            self._wake.clear()
