"""Persistent background folder synchronization profiles."""
import os
import threading
from pathlib import Path

from requests.auth import HTTPDigestAuth

from app_language import load_settings, save_setting
from network_features import sync_webdav_folder


class BackgroundSyncManager:
    """Runs saved two-way sync profiles independently of remote file windows."""

    def __init__(self, get_peers, get_password, on_status=None,
                 sync_function=None, interval=60):
        self.get_peers = get_peers
        self.get_password = get_password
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
            cleaned.append({
                "peer_id": peer_id,
                "local_folder": folder,
                "mode": "two-way",
            })
        return cleaned

    def profiles(self, peer_id=None):
        with self._lock:
            items = [dict(item) for item in self._profiles]
        if peer_id is not None:
            items = [item for item in items if item["peer_id"] == str(peer_id)]
        return items

    def has_profile(self, peer_id, local_folder):
        target = os.path.normcase(os.path.abspath(os.path.expanduser(local_folder)))
        return any(
            item["peer_id"] == str(peer_id)
            and os.path.normcase(item["local_folder"]) == target
            for item in self.profiles()
        )

    def add_profile(self, peer_id, local_folder):
        folder = Path(local_folder).expanduser().resolve()
        if not folder.is_dir():
            raise ValueError("Оберіть наявну папку для синхронізації.")
        peer_id = str(peer_id or "").strip()
        if not peer_id:
            raise ValueError("Не визначено комп’ютер для синхронізації.")
        profile = {
            "peer_id": peer_id,
            "local_folder": str(folder),
            "mode": "two-way",
        }
        with self._lock:
            key = (peer_id, os.path.normcase(str(folder)))
            if not any(
                (item["peer_id"], os.path.normcase(item["local_folder"])) == key
                for item in self._profiles
            ):
                self._profiles.append(profile)
                save_setting("sync_profiles", self._profiles)
        self._wake.set()
        return profile

    def remove_profiles(self, peer_id, local_folder=None):
        peer_id = str(peer_id)
        target = None
        if local_folder is not None:
            target = os.path.normcase(os.path.abspath(os.path.expanduser(local_folder)))
        with self._lock:
            kept = [
                item for item in self._profiles
                if not (
                    item["peer_id"] == peer_id
                    and (target is None or os.path.normcase(item["local_folder"]) == target)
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
                password = self.get_password()
                if not password:
                    self.on_status("Автосинхронізація: потрібен пароль спільної папки.")
                    continue
                auth = HTTPDigestAuth("network", password)
            try:
                count = self.sync_function(peer, auth, folder, profile["mode"])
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
