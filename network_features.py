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
    """Return (ip, netmask) pairs from Windows ipconfig output."""
    if os.name != "nt":
        return []
    try:
        output = subprocess.check_output(
            ["ipconfig"], text=True, encoding="utf-8", errors="ignore",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=8
        )
    except Exception:
        return []
    pairs, current_ip, mask = [], None, None
    for line in output.splitlines():
        ip_match = re.search(r"(?:IPv4 Address|IPv4-адрес)[^:]*:\s*([\d.]+)", line, re.I)
        mask_match = re.search(r"(?:Subnet Mask|Маска подсети)[^:]*:\s*([\d.]+)", line, re.I)
        if ip_match:
            current_ip = ip_match.group(1)
            mask = None
        elif mask_match and current_ip:
            mask = mask_match.group(1)
            try:
                address = ipaddress.IPv4Address(current_ip)
                network = ipaddress.IPv4Network((current_ip, mask), strict=False)
                if address.is_private and not address.is_loopback and network.prefixlen >= 16:
                    pairs.append((current_ip, str(network)))
            except ValueError:
                pass
            current_ip = None
    return pairs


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
            for future in concurrent.futures.as_completed(futures, timeout=max(1.0, timeout)):
                ip = futures[future]
                try:
                    if future.result():
                        found.setdefault(ip, {"ip": ip, "mac": "", "name": ip, "kind": "Мережевий пристрій"})
                except Exception:
                    continue
                if time.monotonic() > deadline:
                    break

    for ip, item in found.items():
        try:
            item["name"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
        if item["name"].upper() == item["ip"]:
            item["kind"] = "Телефон / TV / ПК або інший пристрій"
    return sorted(found.values(), key=lambda x: tuple(int(p) for p in x["ip"].split(".")))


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


def open_ad(url):
    if url and url.startswith(("http://", "https://")):
        webbrowser.open(url, new=2)


class TrayController:
    """Small pystray controller. UI callbacks must be marshalled to Tk's thread."""
    def __init__(self, on_open, on_pause, on_exit):
        self.on_open, self.on_pause, self.on_exit = on_open, on_pause, on_exit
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
