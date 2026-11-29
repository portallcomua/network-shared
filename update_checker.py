"""GitHub Releases updater for the standalone Windows executable."""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import requests

REPO = "portallcomua/network-shared"
API = "https://api.github.com/repos/" + REPO + "/releases/latest"


def _version(value):
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", str(value or ""))
    return tuple(int(part) for part in match.groups()) if match else (0, 0, 0)


def check_latest_release(current_version, timeout=8):
    try:
        response = requests.get(API, timeout=timeout, headers={"Accept": "application/vnd.github+json", "User-Agent": "Network-Shared-Updater"})
        if response.status_code == 404:
            return None
        response.raise_for_status()
        release = response.json()
        tag = str(release.get("tag_name") or "")
        assets = release.get("assets") or []
        exe = next((a for a in assets if str(a.get("name", "")).lower().endswith(".exe")), None)
        return {
            "version": tag.lstrip("v"),
            "available": _version(tag) > _version(current_version),
            "download_url": (exe or {}).get("browser_download_url", ""),
            "release_url": release.get("html_url", ""),
        }
    except Exception:
        return None


def launch_update(download_url):
    if os.name != "nt" or not getattr(sys, "frozen", False):
        raise RuntimeError("Автоматичне оновлення доступне лише для встановленого EXE у Windows.")
    if not str(download_url).startswith("https://github.com/"):
        raise ValueError("Неприпустиме посилання на оновлення.")
    response = requests.get(download_url, timeout=90, stream=True, headers={"User-Agent": "Network-Shared-Updater"})
    response.raise_for_status()
    temp_exe = Path(tempfile.gettempdir()) / "Network-Shared-update.exe"
    with temp_exe.open("wb") as output:
        for chunk in response.iter_content(1024 * 1024):
            if chunk:
                output.write(chunk)
    current = Path(sys.executable).resolve()
    batch = Path(tempfile.gettempdir()) / "network-shared-update.cmd"
    script = (
        "@echo off\r\n"
        "set \"NEW=" + str(temp_exe) + "\"\r\n"
        "set \"OLD=" + str(current) + "\"\r\n"
        "timeout /t 2 /nobreak >nul\r\n"
        "copy /y \"%NEW%\" \"%OLD%\" >nul 2>&1\r\n"
        "if errorlevel 1 (start \"\" \"%NEW%\") else (start \"\" \"%OLD%\")\r\n"
        "del \"%NEW%\" >nul 2>&1\r\n"
        "del \"%~f0\" >nul 2>&1\r\n"
    )
    batch.write_text(script, encoding="utf-8")
    subprocess.Popen(["cmd.exe", "/c", str(batch)], creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), close_fds=True)
    os._exit(0)
