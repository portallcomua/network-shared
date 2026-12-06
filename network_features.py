"""Windows LAN helpers for Network Shared.

The scanner discovers visible hosts on the current private IPv4 subnet. It does not
attempt to bypass client isolation or access devices without a supported service.
"""
import concurrent.futures
import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
import webbrowser
from html.parser import HTMLParser
from urllib.parse import urljoin

try:
    import winreg
except ImportError:
    winreg = None

try:
    import pystray
    from PIL import Image, ImageDraw
except ImportError:
    pystray = None
    Image = ImageDraw = None

APP_NAME = "Network Shared"


def _private_ipv4_interfaces():
    """Return active private IPv4 interfaces, preferring physical LAN adapters."""
    pairs = []
    try:
        import psutil
        stats = psutil.net_if_stats()
        addresses = psutil.net_if_addrs()
        virtual = ("virtual", "vmware", "virtualbox", "hyper-v", "vethernet",
                   "docker", "wsl", "loopback", "tunnel", "vpn", "tap", "tun")
        for name, entries in addresses.items():
            if any(word in name.casefold() for word in virtual):
                continue
            state = stats.get(name)
            if state is not None and not state.isup:
                continue
            for entry in entries:
                if entry.family != socket.AF_INET or not entry.address or not entry.netmask:
                    continue
                try:
                    address = ipaddress.IPv4Address(entry.address)
                    network = ipaddress.IPv4Network((entry.address, entry.netmask), strict=False)
                    if address.is_private and not address.is_loopback and not address.is_link_local and network.prefixlen >= 16:
                        pairs.append((str(address), str(network)))
                except ValueError:
                    continue
        if pairs:
            return sorted(set(pairs))
    except Exception:
        pass

    # Fallback for Windows without psutil: use the OEM code page and support Ukrainian labels.
    if os.name != "nt":
        return []
    try:
        import ctypes
        encoding = "cp{}".format(ctypes.windll.kernel32.GetOEMCP() or 866)
        output = subprocess.check_output(
            ["ipconfig"], text=True, encoding=encoding, errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=8
        )
    except Exception:
        return []
    pairs, current_ip = [], None
    for line in output.splitlines():
        ip_match = re.search(r"(?:IPv4 Address|IPv4-адрес|IPv4-адреса)[^:]*:\s*([\d.]+)", line, re.I)
        mask_match = re.search(r"(?:Subnet Mask|Маска подсети|Маска підмережі)[^:]*:\s*([\d.]+)", line, re.I)
        if ip_match:
            current_ip = ip_match.group(1)
        elif mask_match and current_ip:
            try:
                address = ipaddress.IPv4Address(current_ip)
                network = ipaddress.IPv4Network((current_ip, mask_match.group(1)), strict=False)
                if address.is_private and not address.is_loopback and network.prefixlen >= 16:
                    pairs.append((current_ip, str(network)))
            except ValueError:
                pass
            current_ip = None
    return sorted(set(pairs))

def _ping_host(ip):
    try:
        result = subprocess.run(
            ["ping", "-n", "1", "-w", "350", ip],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=1.2
        )
        return result.returncode == 0
    except Exception:
        return False


def discover_lan_devices(timeout=3.5):
    """Return online LAN devices from ARP plus a bounded private-subnet ping sweep."""
    found = {}
    try:
        arp = subprocess.check_output(
            ["arp", "-a"], text=True, encoding="utf-8", errors="ignore",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=4
        )
        for ip, mac in re.findall(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-f-]{11,})", arp, re.I
        ):
            try:
                address = ipaddress.IPv4Address(ip)
                if address.is_private and not address.is_multicast:
                    found[ip] = {"ip": ip, "mac": mac, "name": ip, "kind": "Мережевий пристрій"}
            except ValueError:
                continue
    except Exception:
        pass

    networks = _private_ipv4_interfaces()
    targets = []
    for _local, network_text in networks:
        try:
            network = ipaddress.ip_network(network_text, strict=False)
            if network.num_addresses <= 1024:
                targets.extend(str(ip) for ip in network.hosts() if str(ip) not in found)
        except ValueError:
            pass
    deadline = time.monotonic() + max(1.0, timeout)
    if targets:
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
            futures = {pool.submit(_ping_host, ip): ip for ip in targets}
            try:
                for future in concurrent.futures.as_completed(futures, timeout=max(1.0, timeout)):
                    ip = futures[future]
                    try:
                        if future.result():
                            found.setdefault(ip, {"ip": ip, "mac": "", "name": ip, "kind": "Мережевий пристрій"})
                    except Exception:
                        continue
                    if time.monotonic() > deadline:
                        break
            except concurrent.futures.TimeoutError:
                pass

    def resolve_name(ip):
        try:
            return ip, socket.gethostbyaddr(ip)[0]
        except Exception:
            return ip, ""

    if found:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(4, len(found)))) as pool:
            futures = {pool.submit(resolve_name, ip): ip for ip in found}
            try:
                for future in concurrent.futures.as_completed(futures, timeout=2.5):
                    try:
                        ip, name = future.result()
                        if name:
                            found[ip]["name"] = name
                    except Exception:
                        continue
            except concurrent.futures.TimeoutError:
                pass

    oui = {
        "F0:18:98": "Apple", "A8:66:7F": "Apple", "AC:BC:32": "Apple",
        "3C:BD:D8": "Xiaomi", "64:CC:2E": "Xiaomi", "F8:A4:5F": "Xiaomi",
        "00:1E:58": "Huawei", "00:9A:CD": "Huawei",
        "3C:2C:99": "ASUS", "2C:56:DC": "ASUS",
        "50:7B:9D": "Lenovo", "98:FA:9B": "Lenovo",
        "14:EB:B6": "TP-Link", "50:C7:BF": "TP-Link",
    }
    for ip, item in found.items():
        mac = str(item.get("mac") or "").upper().replace("-", ":")
        vendor = oui.get(mac[:8], "")
        if item["name"].upper() == item["ip"]:
            item["kind"] = vendor or "Мережевий пристрій"
            item["display_name"] = vendor + " (" + ip + ")" if vendor else ip
        else:
            item["kind"] = item["name"]
            item["display_name"] = item["name"]
    return sorted(found.values(), key=lambda x: tuple(int(p) for p in x["ip"].split(".")))



def probe_network_shared_devices(devices, ports=range(8080, 8100), timeout=0.18):
    """Find Network Shared WebDAV servers when UDP multicast/broadcast is unavailable."""
    import requests

    def probe(device):
        ip = str(device.get("ip") or "")
        for port in ports:
            try:
                with socket.create_connection((ip, int(port)), timeout=timeout):
                    response = requests.request(
                        "PROPFIND", "http://{}:{}/".format(ip, port),
                        headers={"Depth": "0", "X-NetworkShared-Discovery": "1"},
                        data='<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>',
                        timeout=(timeout, 0.8), allow_redirects=False
                    )
                if response.status_code in (207, 401):
                    digest = "digest" in response.headers.get("WWW-Authenticate", "").lower()
                    return {
                        "id": "tcp-probe-{}-{}".format(ip, port),
                        "group_id": "",
                        "name": device.get("name") or device.get("display_name") or ip,
                        "ip": ip,
                        "port": int(port),
                        "share": "Спільна папка",
                        "sharing": True,
                        "auth_required": digest or response.status_code == 401,
                        "version": "",
                        "last_seen": time.time(),
                    }
            except Exception:
                continue
        return None

    found = []
    if not devices:
        return found
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(48, len(devices))) as pool:
        futures = [pool.submit(probe, device) for device in devices]
        try:
            for future in concurrent.futures.as_completed(futures, timeout=4.0):
                try:
                    peer = future.result()
                    if peer:
                        found.append(peer)
                except Exception:
                    continue
        except concurrent.futures.TimeoutError:
            pass
    return found


def enable_autostart(executable=None):
    """Register current app for the signed-in Windows user."""
    if os.name != "nt" or winreg is None:
        return False
    executable = executable or os.path.abspath(os.sys.executable)
    command = '"{}" --background'.format(executable)
    key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run")
    winreg.SetValueEx(key, "NetworkShared", 0, winreg.REG_SZ, command)
    winreg.CloseKey(key)
    return True


def disable_autostart():
    if os.name != "nt" or winreg is None:
        return False
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
        winreg.DeleteValue(key, "NetworkShared")
        winreg.CloseKey(key)
    except FileNotFoundError:
        pass
    return True


def is_autostart_enabled():
    if os.name != "nt" or winreg is None:
        return False
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_READ,
        )
        command, _kind = winreg.QueryValueEx(key, "NetworkShared")
        winreg.CloseKey(key)
        executable = os.path.abspath(os.sys.executable).lower()
        return executable in str(command).lower() and "--background" in str(command).lower()
    except (FileNotFoundError, OSError):
        return False


class _BannerParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.images, self.text = [], [], []
        self._inside_anchor = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
            self._inside_anchor = True
        elif tag == "img" and attrs.get("src"):
            self.images.append(attrs["src"])

    def handle_endtag(self, tag):
        if tag == "a":
            self._inside_anchor = False

    def handle_data(self, data):
        clean = data.strip()
        if clean:
            self.text.append(clean)


def fetch_project_ad(base_url, project="network-shared", timeout=6):
    """Fetch the existing public UAPM ad endpoint and extract a tracked click URL."""
    url = base_url.rstrip("/") + "/wp-json/uapm/v1/ad/" + project
    try:
        import requests
        response = requests.get(url, timeout=timeout, headers={"User-Agent": "Network-Shared/3"})
        response.raise_for_status()
        payload = response.json()
        if not payload.get("active") or not payload.get("html"):
            return None
        parser = _BannerParser()
        parser.feed(payload["html"])
        click = urljoin(base_url, parser.links[0]) if parser.links else base_url
        image = urljoin(base_url, parser.images[0]) if parser.images else ""
        title = " ".join(parser.text)[:180] or "Реклама партнера"
        return {"title": title, "click_url": click, "image_url": image, "block_id": payload.get("block_id")}
    except Exception:
        return None


def fetch_project_offer(base_url, project="network-shared", locale="uk-UA", email="", timeout=8):
    """Fetch public plan details and hosted Freemius checkout URL from UA Project Manager."""
    from urllib.parse import urlencode
    params = {"service": project, "locale": locale}
    if email:
        params["email"] = email
    url = base_url.rstrip("/") + "/wp-json/upb/v1/service?" + urlencode(params)
    try:
        import requests
        response = requests.get(
            url, timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "Network-Shared/2.4"}
        )
        response.raise_for_status()
        payload = response.json()
        checkout = str(payload.get("checkout_url") or payload.get("url") or "")
        if checkout and not checkout.startswith(("https://", "http://")):
            checkout = ""
        return {
            "name": str(payload.get("name") or "Network Shared PRO"),
            "price": str(payload.get("price") or ""),
            "price_usd": float(payload.get("price_usd") or 0),
            "price_uah": int(payload.get("price_uah") or 0),
            "currency": str(payload.get("currency") or ""),
            "exchange_rate": float(payload.get("exchange_rate") or 0),
            "price_updated": int(payload.get("price_updated") or 0),
            "checkout_url": checkout,
            "privat_enabled": bool(payload.get("privat_enabled")),
            "privat_url": str(payload.get("privat_url") or ""),
            "privat_payee": str(payload.get("privat_payee") or ""),
            "privat_details": str(payload.get("privat_details") or ""),
            "privat_identity": str(payload.get("privat_identity") or "email"),
            "privat_block_russian": bool(payload.get("privat_block_russian")),
            "configured": bool(checkout or payload.get("privat_enabled")),
        }
    except Exception:
        return None


def create_privat_payment_request(base_url, project="network-shared", email="", identity="", crimea="", timeout=12):
    """Create a Privat Konvert payment request through UA Project Manager Pay Box."""
    import requests
    url = base_url.rstrip("/") + "/wp-json/upb/v1/privat/request"
    payload = {"service": project, "email": email, "identity": identity}
    if crimea:
        payload["crimea"] = crimea
    try:
        response = requests.post(
            url,
            json=payload,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "Network-Shared/2.6.0"},
        )
        try:
            data = response.json()
        except Exception:
            data = {}
        if not response.ok:
            data["ok"] = False
            data.setdefault("message", str(data.get("error") or data.get("detail") or response.text or "Не вдалося створити запит на оплату."))
        return data
    except Exception as exc:
        return {"ok": False, "message": str(exc)}


def register_network_device(base_url, project, device_id, group_id, device_name="", app_version="", email="", domain="", timeout=8):
    """Register this installation with the server-side Pay Box device limit."""
    import requests
    url = base_url.rstrip("/") + "/wp-json/upb/v1/device/register"
    payload = {
        "service": project,
        "device_id": device_id,
        "group_id": group_id,
        "device_name": device_name,
        "app_version": app_version,
        "email": email,
        "domain": domain,
    }
    try:
        response = requests.post(
            url,
            json=payload,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "Network-Shared/2.6.0"},
        )
        try:
            data = response.json()
        except Exception:
            data = {}
        if not response.ok:
            data["success"] = False
            data["unavailable"] = True
            data.setdefault("message", response.text or "Device registration is unavailable.")
        return data
    except Exception as exc:
        return {"success": False, "unavailable": True, "message": str(exc)}


def open_ad(url):
    if url and url.startswith(("http://", "https://")):
        webbrowser.open(url, new=2)


class TrayController:
    """Small pystray controller. UI callbacks must be marshalled to Tk's thread."""
    def __init__(self, on_open, on_pause, on_exit, on_pay=None):
        self.on_open, self.on_pause, self.on_exit = on_open, on_pause, on_exit
        self.on_pay = on_pay or (lambda: None)
        self.icon = None
        self.thread = None

    @staticmethod
    def _image():
        image = Image.new("RGB", (64, 64), (21, 87, 166))
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle((8, 8, 56, 56), radius=10, fill=(255, 255, 255))
        draw.rectangle((17, 19, 47, 27), fill=(21, 87, 166))
        draw.rectangle((17, 33, 47, 41), fill=(21, 87, 166))
        return image

    def start(self):
        if not pystray or self.icon:
            return False
        menu = pystray.Menu(
            pystray.MenuItem("Відкрити Network Shared", lambda: self.on_open()),
            pystray.MenuItem("Пауза / продовжити", lambda: self.on_pause()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Оплатити Network Shared PRO", lambda: self.on_pay()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Вийти", lambda: self.on_exit())
        )
        self.icon = pystray.Icon("network_shared", self._image(), APP_NAME, menu)
        self.thread = threading.Thread(target=self.icon.run, daemon=True)
        self.thread.start()
        return True

    def stop(self):
        if self.icon:
            try:
                self.icon.stop()
            except Exception:
                pass
            self.icon = None


def _safe_relative(path):
    path = path.replace("\\", "/").strip("/")
    parts = [part for part in path.split("/") if part not in ("", ".", "..")]
    return "/".join(parts)


def _remote_tree(base_url, auth):
    """Read the complete WebDAV tree without following links outside the share."""
    import requests
    from datetime import timezone
    from email.utils import parsedate_to_datetime
    from urllib.parse import unquote, urlparse
    base_path = _safe_relative(unquote(urlparse(base_url).path))
    tree, queue, visited = {}, [""], set()
    while queue:
        folder = queue.pop(0)
        if folder in visited:
            continue
        visited.add(folder)
        url = base_url.rstrip("/") + "/" + ("/".join(__import__("urllib.parse", fromlist=["quote"]).quote(p) for p in folder.split("/") if p) + "/" if folder else "")
        response = requests.request(
            "PROPFIND", url, auth=auth, headers={"Depth": "1"},
            data='<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>',
            timeout=20
        )
        response.raise_for_status()
        from xml.etree import ElementTree as ET
        root = ET.fromstring(response.content)
        for item in root.findall(".//{DAV:}response"):
            href = item.findtext("{DAV:}href", "")
            full_rel = _safe_relative(unquote(urlparse(href).path))
            if base_path:
                if full_rel == base_path or not full_rel.startswith(base_path + "/"):
                    continue
                rel = full_rel[len(base_path) + 1:]
            else:
                rel = full_rel
            if not rel or rel == folder:
                continue
            prefix = folder + "/" if folder else ""
            if prefix and not rel.startswith(prefix):
                continue
            name = rel[len(prefix):] if prefix else rel
            if "/" in name:
                continue
            is_dir = item.find(".//{DAV:}resourcetype/{DAV:}collection") is not None
            ignored_dirs = {
                "$recycle.bin", "system volume information", "windows",
                "program files", "program files (x86)", ".networkshared-versions",
            }
            parts = rel.split("/")
            if any(part.lower() in ignored_dirs or part.startswith(".") for part in parts[:-1]):
                continue
            if is_dir and (parts[-1].lower() in ignored_dirs or parts[-1].startswith(".")):
                continue
            try:
                size = int(item.findtext(".//{DAV:}getcontentlength", "0") or 0)
            except ValueError:
                size = 0
            modified = item.findtext(".//{DAV:}getlastmodified", "")
            try:
                stamp = parsedate_to_datetime(modified).replace(tzinfo=timezone.utc).timestamp()
            except Exception:
                stamp = 0
            tree[rel] = {"is_dir": is_dir, "size": size, "mtime": stamp}
            if is_dir:
                queue.append(rel)
    return tree


def sync_webdav_folder(peer, auth, local_folder, mode="two-way", progress=None):
    """Conservative folder sync. Never propagates deletions; preserves overwritten local versions."""
    import os
    import shutil
    import time
    from pathlib import Path
    from urllib.parse import quote
    import requests

    root = Path(local_folder).resolve()
    if not root.is_dir():
        raise ValueError("Оберіть наявну локальну папку.")
    base = "http://{}:{}/".format(peer["ip"], int(peer["port"]))
    remote_subfolder = str(peer.get("remote_subfolder") or "").strip()
    if remote_subfolder:
        if remote_subfolder in (".", "..") or "/" in remote_subfolder or "\\" in remote_subfolder:
            raise ValueError("Неприпустима назва віддаленої папки синхронізації.")
        encoded_folder = quote(remote_subfolder, safe="")
        response = requests.request(
            "MKCOL", base + encoded_folder + "/", auth=auth, timeout=20
        )
        if response.status_code not in (201, 405, 301, 200):
            response.raise_for_status()
        base = base + encoded_folder + "/"
    remote = _remote_tree(base, auth)
    ignored = {"$recycle.bin", "system volume information", "windows", "program files", "program files (x86)", ".networkshared-versions"}
    local = {}
    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d.lower() not in ignored and not d.startswith(".")]
        for dirname in dirs:
            path = Path(current) / dirname
            rel = path.relative_to(root).as_posix()
            local[rel] = {"is_dir": True, "size": 0, "mtime": path.stat().st_mtime}
        for filename in files:
            if filename.lower() in {"desktop.ini", "thumbs.db"}:
                continue
            path = Path(current) / filename
            try:
                stat = path.stat()
                local[path.relative_to(root).as_posix()] = {"is_dir": False, "size": stat.st_size, "mtime": stat.st_mtime}
            except OSError:
                continue

    def url_for(rel):
        return base + "/".join(quote(part) for part in rel.split("/")) if rel else base

    def remote_mkdir(rel):
        parts = rel.split("/")
        for i in range(1, len(parts) + 1):
            sub = "/".join(parts[:i])
            if sub in remote:
                continue
            response = requests.request("MKCOL", url_for(sub) + "/", auth=auth, timeout=15)
            if response.status_code not in (201, 405, 301, 200):
                response.raise_for_status()
            remote[sub] = {"is_dir": True, "size": 0, "mtime": time.time()}

    versions = root / ".NetworkShared-Versions"

    def backup_path(source_path, label):
        relative = source_path.relative_to(root)
        destination = versions / relative.parent / (
            relative.name + "." + label + "-" + str(time.time_ns())
        )
        destination.parent.mkdir(parents=True, exist_ok=True)
        return destination

    actions = 0
    all_paths = sorted(set(local) | set(remote), key=lambda p: (p.count("/"), p.lower()))
    for rel in all_paths:
        if progress:
            progress(rel)
        litem, ritem = local.get(rel), remote.get(rel)
        if (litem and litem["is_dir"]) or (ritem and ritem["is_dir"]):
            if mode in ("send", "two-way") and litem and litem["is_dir"] and not ritem:
                remote_mkdir(rel)
                actions += 1
            elif mode in ("receive", "two-way") and ritem and ritem["is_dir"] and not litem:
                (root / rel).mkdir(parents=True, exist_ok=True)
                actions += 1
            continue

        if litem and not ritem:
            if mode in ("send", "two-way"):
                remote_mkdir(rel.rsplit("/", 1)[0]) if "/" in rel else None
                with open(root / rel, "rb") as source:
                    response = requests.put(url_for(rel), data=source, auth=auth, timeout=180)
                response.raise_for_status()
                actions += 1
            continue

        if ritem and not litem:
            if mode in ("receive", "two-way"):
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                response = requests.get(url_for(rel), auth=auth, stream=True, timeout=180)
                response.raise_for_status()
                with open(target, "wb") as output:
                    for chunk in response.iter_content(256 * 1024):
                        if chunk:
                            output.write(chunk)
                if ritem["mtime"]:
                    os.utime(target, (ritem["mtime"], ritem["mtime"]))
                actions += 1
            continue

        if not litem or not ritem:
            continue
        local_path = root / rel
        local_newer = litem["mtime"] > ritem["mtime"] + 2
        remote_newer = ritem["mtime"] > litem["mtime"] + 2
        same_time_different_size = abs(litem["mtime"] - ritem["mtime"]) <= 2 and litem["size"] != ritem["size"]

        if mode == "send":
            local_newer = True
            remote_newer = False
        elif mode == "receive":
            remote_newer = True
            local_newer = False
        elif same_time_different_size:
            local_newer, remote_newer = True, False
            backup = backup_path(local_path, "conflict-local")
            shutil.copy2(local_path, backup)

        if local_newer:
            if remote_newer is False and ritem and mode in ("two-way", "send"):
                # Preserve the remote revision before replacing it.
                backup = backup_path(local_path, "remote")
                response = requests.get(url_for(rel), auth=auth, stream=True, timeout=180)
                response.raise_for_status()
                with open(backup, "wb") as output:
                    for chunk in response.iter_content(256 * 1024):
                        if chunk:
                            output.write(chunk)
            with open(local_path, "rb") as source:
                response = requests.put(url_for(rel), data=source, auth=auth, timeout=180)
            response.raise_for_status()
            actions += 1
        elif remote_newer:
            backup = backup_path(local_path, "local")
            shutil.copy2(local_path, backup)
            response = requests.get(url_for(rel), auth=auth, stream=True, timeout=180)
            response.raise_for_status()
            with open(local_path, "wb") as output:
                for chunk in response.iter_content(256 * 1024):
                    if chunk:
                        output.write(chunk)
            if ritem["mtime"]:
                os.utime(local_path, (ritem["mtime"], ritem["mtime"]))
            actions += 1
    return actions


def _secret_file():
    import os
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    folder = os.path.join(base, "NetworkShared")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, "share-password.dpapi")


def save_share_password(password):
    """Persist the share password encrypted for the current Windows user via DPAPI."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]
    raw = password.encode("utf-8")
    source_buffer = ctypes.create_string_buffer(raw)
    source = DATA_BLOB(len(raw), ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_byte)))
    target = DATA_BLOB()
    crypt = ctypes.WinDLL("Crypt32.dll", use_last_error=True)
    kernel = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    crypt.CryptProtectData.argtypes = [ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
    crypt.CryptProtectData.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel.LocalFree.restype = wintypes.HLOCAL
    if not crypt.CryptProtectData(ctypes.byref(source), "Network Shared", None, None, None, 0, ctypes.byref(target)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        encrypted = ctypes.string_at(target.pbData, target.cbData)
        temp = _secret_file() + ".tmp"
        with open(temp, "wb") as output:
            output.write(encrypted)
        os.replace(temp, _secret_file())
    finally:
        kernel.LocalFree(target.pbData)
    return True


def load_share_password():
    """Load the current-user DPAPI protected share password, if one exists."""
    if os.name != "nt":
        return None
    path = _secret_file()
    if not os.path.isfile(path):
        return None
    import ctypes
    from ctypes import wintypes
    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]
    encrypted = open(path, "rb").read()
    source_buffer = ctypes.create_string_buffer(encrypted)
    source = DATA_BLOB(len(encrypted), ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_byte)))
    target = DATA_BLOB()
    crypt = ctypes.WinDLL("Crypt32.dll", use_last_error=True)
    kernel = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    crypt.CryptUnprotectData.argtypes = [ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(DATA_BLOB)]
    crypt.CryptUnprotectData.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel.LocalFree.restype = wintypes.HLOCAL
    if not crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 0, ctypes.byref(target)):
        return None
    try:
        return ctypes.string_at(target.pbData, target.cbData).decode("utf-8")
    finally:
        kernel.LocalFree(target.pbData)



def fetch_project_license_status(base_url, project="network-shared", email="", domain="", timeout=8):
    """Check the public UA Pay Box entitlement by purchaser email or licensed domain."""
    from urllib.parse import urlencode
    import requests
    params = {"service": project}
    if email and "@" in email:
        params["email"] = email
    if domain:
        params["domain"] = domain
    if "email" not in params and "domain" not in params:
        return {"premium": False, "state": "identity_required"}
    url = base_url.rstrip("/") + "/wp-json/upb/v1/status?" + urlencode(params)
    try:
        response = requests.get(url, timeout=timeout, headers={
            "Accept": "application/json", "User-Agent": "Network-Shared/2.5"
        })
        response.raise_for_status()
        data = response.json()
        return {
            "premium": bool(data.get("premium")),
            "state": str(data.get("state") or "free"),
            "expires": int(data.get("expires") or 0),
            "lifetime": bool(data.get("lifetime")),
            "checkout_url": str(data.get("checkout_url") or ""),
        }
    except Exception:
        return {"premium": False, "state": "unavailable"}
