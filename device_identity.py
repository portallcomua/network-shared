"""Persistent per-installation identity used for discovery and sync pairing."""
from uuid import UUID, uuid4


def get_stable_group_id(load_settings, save_setting):
    settings = load_settings()
    value = str(settings.get("group_id") or "").strip() if isinstance(settings, dict) else ""
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        value = str(uuid4())
        save_setting("group_id", value)
        return value


def get_stable_device_id(load_settings, save_setting):
    settings = load_settings()
    value = str(settings.get("device_id") or "").strip() if isinstance(settings, dict) else ""
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        value = str(uuid4())
        save_setting("device_id", value)
        return value
