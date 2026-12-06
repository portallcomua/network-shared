"""Windows WebDAV redirector integration."""
import os
import re
import subprocess


def mount_in_explorer(host, port, timeout=20):
    if os.name != "nt":
        raise OSError("Підключення через Провідник доступне лише у Windows.")
    address = str(host).strip()
    if not re.fullmatch(r"[0-9a-fA-F:.]+", address):
        raise ValueError("Некоректна IP-адреса віддаленого комп'ютера.")
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError("Некоректний порт WebDAV.")
    subprocess.run(["sc.exe", "start", "WebClient"], capture_output=True, text=True, timeout=timeout)
    unc = "\\\\{}@{}\\DavWWWRoot\\".format(address, port)
    result = subprocess.run(["net.exe", "use", "*", unc, "/persistent:no"],
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode != 0:
        details = (result.stderr or result.stdout or "Windows WebClient не зміг підключити WebDAV-диск.").strip()
        raise RuntimeError(details)
    return (result.stdout or "Мережеву папку підключено у Провіднику Windows.").strip()
