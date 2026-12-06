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
        installed_dir = str(Path(sys.executable).resolve().parent).lower()
        is_installed = ("\\program files\\" in installed_dir or "\\program files (x86)\\" in installed_dir)
        preferred = "network-shared-setup.exe" if is_installed else "network-shared.exe"
        exe = next((a for a in assets if str(a.get("name", "")).lower() == preferred), None)
        if exe is None:
            exe = next((a for a in assets if str(a.get("name", "")).lower() == "network-shared.exe"), None)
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
    is_setup = "network-shared-setup.exe" in download_url.lower()
    temp_exe = Path(tempfile.gettempdir()) / ("Network-Shared-Setup-update.exe" if is_setup else "Network-Shared-update.exe")
    with temp_exe.open("wb") as output:
        for chunk in response.iter_content(1024 * 1024):
            if chunk:
                output.write(chunk)
    if is_setup:
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
             "Start-Process -FilePath '" + str(temp_exe).replace("'", "''") +
             "' -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Verb RunAs"],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), close_fds=True
        )
        os._exit(0)
    current = Path(sys.executable).resolve()
    script_path = Path(tempfile.gettempdir()) / "network-shared-update.ps1"
    def ps_quote(value):
        return "'" + str(value).replace("'", "''") + "'"
    script = (
        "$ErrorActionPreference = 'SilentlyContinue'\r\n"
        "Start-Sleep -Seconds 2\r\n"
        "$new = " + ps_quote(temp_exe) + "\r\n"
        "$old = " + ps_quote(current) + "\r\n"
        "try { Copy-Item -LiteralPath $new -Destination $old -Force -ErrorAction Stop; Start-Process -FilePath $old } "
        "catch { Start-Process -FilePath $new }\r\n"
        "Start-Sleep -Seconds 2\r\n"
        "Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue\r\n"
        "Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue\r\n"
    )
    script_path.write_text(script, encoding="utf-8-sig")
    subprocess.Popen(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path)],
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), close_fds=True
    )
    os._exit(0)
