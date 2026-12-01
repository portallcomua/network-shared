"""Ukrainian/English UI language selection with Windows language auto-detection."""
import json
import locale
import os
import threading
from pathlib import Path

_SETTINGS_LOCK = threading.RLock()


def _settings_path():
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    folder = Path(base) / "NetworkShared"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "settings.json"


def load_settings():
    try:
        data = json.loads(_settings_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_setting(key, value):
    with _SETTINGS_LOCK:
        data = load_settings()
        data[str(key)] = value
        path = _settings_path()
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(temp, path)


def detect_language():
    if os.name == "nt":
        try:
            import ctypes
            lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            if (lang_id & 0x3ff) == 0x22:
                return "uk"
        except Exception:
            pass
    try:
        name = (locale.getlocale()[0] or "").lower()
        if name.startswith("uk"):
            return "uk"
    except Exception:
        pass
    return "en"


def get_language():
    selected = str(load_settings().get("language", "auto")).lower()
    return selected if selected in ("uk", "en") else detect_language()


def set_language(value):
    value = value if value in ("uk", "en", "auto") else "auto"
    save_setting("language", value)
    return get_language()


def tr(ukrainian, english):
    return ukrainian if get_language() == "uk" else english
