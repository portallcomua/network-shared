import os
import sys
import json
import time
import uuid
import socket
import ipaddress
import threading
import subprocess
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
except Exception:
    DND_FILES = None
    TkinterDnD = None
from pairing_gate import PairingGate
from transfer_tools import upload_tree
from windows_explorer import mount_in_explorer
from urllib.parse import quote, unquote, urlparse
from xml.etree import ElementTree as ET

import requests
from requests.auth import HTTPDigestAuth
from network_features import TrayController, discover_lan_devices, probe_network_shared_devices, enable_autostart, is_autostart_enabled, fetch_project_ad, fetch_project_offer, fetch_project_license_status, create_privat_payment_request, register_network_device, open_ad, sync_webdav_folder, load_share_password, save_share_password, _private_ipv4_interfaces
from app_language import get_language, set_language, load_settings, save_setting, tr
from device_identity import get_stable_device_id, get_stable_group_id
from phone_portal import PhonePortal
from update_checker import check_latest_release, launch_update
from discovery_protocol import normalize_discovery_peer
from background_sync import BackgroundSyncManager
from wsgidav.wsgidav_app import WsgiDAVApp
from cheroot import wsgi


APP_VERSION = "2.8.1"
HTTP_PORT_DEFAULT = 8080
HTTP_PORT_MAX = 8099
DISCOVERY_PORT = 37020
DISCOVERY_INTERVAL = 3
PEER_TIMEOUT = 12


def application_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def resource_path(relative_path):
    return os.path.join(getattr(sys, "_MEIPASS", application_dir()), relative_path)


def create_desktop_shortcut():
    if not getattr(sys, "frozen", False):
        return
    exe_path = os.path.abspath(sys.executable)
    desktop = os.path.join(os.path.expanduser("~"), "Desktop")
    if not os.path.isdir(desktop):
        desktop = os.path.join(os.path.expanduser("~"), "Робочий стіл")
    if not os.path.isdir(desktop):
        return
    shortcut_path = os.path.join(desktop, "Network Shared.lnk")
    if os.path.exists(shortcut_path):
        return
    ps_script = (
        f'$ws = New-Object -ComObject WScript.Shell; '
        f'$s = $ws.CreateShortcut("{shortcut_path}"); '
        f'$s.TargetPath = "{exe_path}"; '
        f'$s.WorkingDirectory = "{os.path.dirname(exe_path)}"; '
        f'$s.IconLocation = "{exe_path},0"; '
        f'$s.Description = "Network Shared — Мережевий диск"; '
        f'$s.Save()'
    )
    try:
        subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        pass


def get_local_ip():
    """Choose an active private LAN address, avoiding virtual/VPN routes."""
    try:
        interfaces = _private_ipv4_interfaces()
        if interfaces:
            for ip, _network in interfaces:
                if ip.startswith(("192.168.", "10.", "172.")):
                    return ip
            return interfaces[0][0]
    except Exception:
        pass
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = item[4][0]
            address = ipaddress.ip_address(ip)
            if address.is_private and not address.is_loopback and not address.is_link_local:
                return ip
    except Exception:
        pass
    return "127.0.0.1"


def ensure_firewall_rules():
    """Create/update LAN firewall rules only when they are missing or outdated."""
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return
    check = (
        "$tcp=Get-NetFirewallRule -DisplayName 'Network Shared TCP' -ErrorAction SilentlyContinue;"
        "$udp=Get-NetFirewallRule -DisplayName 'Network Shared UDP' -ErrorAction SilentlyContinue;"
        "if($tcp -and $udp){$p=$tcp | Get-NetFirewallPortFilter;"
        "if(($p.LocalPort -join ',') -eq '8080-8110'){exit 0}};exit 1"
    )
    try:
        probe = subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", check],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=6,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
        if probe.returncode == 0:
            return
    except Exception:
        pass
    ps = (
        "$old=Get-NetFirewallRule -DisplayName 'Network Shared TCP' -ErrorAction SilentlyContinue;"
        "if($old){$old | Remove-NetFirewallRule};"
        "$udp=Get-NetFirewallRule -DisplayName 'Network Shared UDP' -ErrorAction SilentlyContinue;"
        "if(-not $udp){New-NetFirewallRule -DisplayName 'Network Shared UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 37020 -Profile Private,Domain | Out-Null};"
        "New-NetFirewallRule -DisplayName 'Network Shared TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort '8080-8110' -Profile Private,Domain | Out-Null;"
        "New-NetFirewallRule -DisplayName 'Network Shared Phone' -Direction Inbound -Action Allow -Protocol TCP -LocalPort '8100-8110' -Profile Private,Domain -ErrorAction SilentlyContinue | Out-Null"
    )
    try:
        import base64
        encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
        outer = "Start-Process powershell -WindowStyle Hidden -Verb RunAs -ArgumentList '-NoProfile -WindowStyle Hidden -EncodedCommand " + encoded + "'"
        subprocess.Popen(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", outer],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    except Exception:
        pass


class NetworkDiscovery:
    """UDP broadcast discovery: every running app listens; servers announce themselves."""

    def __init__(self, on_change=None):
        self.device_id = get_stable_device_id(load_settings, save_setting)
        self.group_id = get_stable_group_id(load_settings, save_setting)
        self.hostname = socket.gethostname()
        self.on_change = on_change
        self.peers = {}
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.sharing = False
        self.share_name = ""
        self.auth_required = True
        self.http_port = HTTP_PORT_DEFAULT
        self.listener_thread = None
        self.beacon_thread = None
        self.listener_error = ""
        self.mdns = None
        self.mdns_browser = None
        self.mdns_info = None
        self.mdns_thread = None
        self.mdns_lock = threading.RLock()
        self.mdns_names = {}

    def start(self):
        self.listener_thread = threading.Thread(target=self._listen, daemon=True)
        self.listener_thread.start()
        self.beacon_thread = threading.Thread(target=self._beacon, daemon=True)
        self.beacon_thread.start()
        self.mdns_thread = threading.Thread(target=self._start_mdns, daemon=True)
        self.mdns_thread.start()

    def set_sharing(self, enabled, share_name="", http_port=None, auth_required=True):
        self.sharing = bool(enabled)
        self.share_name = share_name if enabled else ""
        self.auth_required = bool(auth_required)
        if http_port is not None:
            self.http_port = int(http_port)
        self._broadcast()
        threading.Thread(target=self._publish_mdns, daemon=True).start()

    def set_group_id(self, group_id):
        self.group_id = str(group_id)
        self._broadcast()

    def stop(self):
        self.stop_event.set()
        self.sharing = False
        try:
            if self.mdns and self.mdns_info:
                self.mdns.unregister_service(self.mdns_info)
            if self.mdns:
                self.mdns.close()
        except Exception:
            pass

    def _start_mdns(self):
        try:
            from zeroconf import Zeroconf, ServiceBrowser
            self.mdns = Zeroconf()
            self._publish_mdns()
            discovery = self

            class Listener:
                def add_service(self, zeroconf, service_type, name):
                    try:
                        info = zeroconf.get_service_info(service_type, name, timeout=1200)
                        if not info:
                            return
                        props = {
                            (key.decode("utf-8") if isinstance(key, bytes) else str(key)):
                            (value.decode("utf-8") if isinstance(value, bytes) else str(value))
                            for key, value in (info.properties or {}).items()
                        }
                        data = {
                            "app": "network-shared",
                            "id": props.get("id", ""),
                            "group_id": props.get("group_id", ""),
                            "name": props.get("name", name),
                            "port": info.port,
                            "sharing": props.get("sharing") == "1",
                            "auth_required": props.get("auth_required") == "1",
                            "share": props.get("share", ""),
                            "version": props.get("version", ""),
                        }
                        for address in info.parsed_addresses():
                            if ":" in address:
                                continue
                            peer = normalize_discovery_peer(data, (address, 0), discovery.device_id)
                            if peer:
                                with discovery.lock:
                                    discovery.peers[peer["id"]] = peer
                                discovery.mdns_names[name] = peer["id"]
                                if discovery.on_change:
                                    discovery.on_change()
                                break
                    except Exception:
                        return

                def update_service(self, zeroconf, service_type, name):
                    self.add_service(zeroconf, service_type, name)

                def remove_service(self, zeroconf, service_type, name):
                    peer_id = discovery.mdns_names.pop(name, None)
                    if peer_id:
                        with discovery.lock:
                            discovery.peers.pop(peer_id, None)
                        if discovery.on_change:
                            discovery.on_change()

            self.mdns_browser = ServiceBrowser(self.mdns, "_networkshared._tcp.local.", Listener())
        except Exception:
            # UDP discovery remains available if mDNS is unsupported or blocked.
            self.mdns = None

    def _publish_mdns(self):
        if not self.mdns:
            return
        try:
            from zeroconf import ServiceInfo
            with self.mdns_lock:
                ip = get_local_ip()
                if ip == "127.0.0.1":
                    return
                properties = {
                    "id": self.device_id,
                    "group_id": self.group_id,
                    "name": self.hostname,
                    "sharing": "1" if self.sharing else "0",
                    "auth_required": "1" if self.auth_required else "0",
                    "share": self.share_name or "",
                    "version": APP_VERSION,
                }
                properties = {key.encode("utf-8"): str(value).encode("utf-8") for key, value in properties.items()}
                info = ServiceInfo(
                    "_networkshared._tcp.local.",
                    "NetworkShared-{}._networkshared._tcp.local.".format(self.device_id[:8]),
                    addresses=[socket.inet_aton(ip)],
                    port=int(self.http_port),
                    properties=properties,
                    server=(self.hostname.replace(" ", "-") + ".local."),
                )
                if self.mdns_info:
                    try:
                        self.mdns.unregister_service(self.mdns_info)
                    except Exception:
                        pass
                self.mdns.register_service(info, allow_name_change=True)
                self.mdns_info = info
        except Exception:
            pass

    def _payload(self):
        return {
            "app": "network-shared",
            "version": APP_VERSION,
            "id": self.device_id,
            "group_id": self.group_id,
            "name": self.hostname,
            "ip": get_local_ip(),
            "port": self.http_port,
            "sharing": self.sharing,
            "auth_required": self.auth_required,
            "share": self.share_name,
            "time": int(time.time()),
        }

    def _broadcast(self):
        # Announce the running app even when folder sharing is disabled.
        # This lets both computers discover each other before either opens a share.
        data = json.dumps(self._payload(), ensure_ascii=False).encode("utf-8")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            targets = {"255.255.255.255"}
            for _local_ip, network_text in _private_ipv4_interfaces():
                try:
                    targets.add(str(ipaddress.ip_network(network_text, strict=False).broadcast_address))
                except ValueError:
                    continue
            for target in targets:
                try:
                    sock.sendto(data, (target, DISCOVERY_PORT))
                except OSError:
                    continue
        except OSError:
            pass
        finally:
            sock.close()

    def _beacon(self):
        while not self.stop_event.is_set():
            self._broadcast()
            # mDNS service records are refreshed by the resolver cache rather than
            # repeated callbacks; keep those discovered peers alive while the browser runs.
            now = time.time()
            with self.lock:
                mdns_ids = set(self.mdns_names.values())
                for peer_id in mdns_ids:
                    if peer_id in self.peers:
                        self.peers[peer_id]["last_seen"] = now
            self._remove_stale()
            self.stop_event.wait(DISCOVERY_INTERVAL)

    def _listen(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", DISCOVERY_PORT))
            sock.settimeout(1.0)
            while not self.stop_event.is_set():
                try:
                    raw, address = sock.recvfrom(8192)
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    data = json.loads(raw.decode("utf-8"))
                    peer = normalize_discovery_peer(
                        data, address, self.device_id, now=time.time()
                    )
                    if not peer:
                        continue
                    with self.lock:
                        previous = self.peers.get(peer["id"])
                        self.peers[peer["id"]] = peer
                        changed = (
                            previous is None
                            or any(previous.get(key) != peer.get(key)
                                   for key in ("name", "ip", "port", "share",
                                               "sharing", "auth_required", "version"))
                        )
                    if changed and self.on_change:
                        self.on_change()
                except (ValueError, TypeError, UnicodeDecodeError):
                    continue
        except OSError as exc:
            self.listener_error = str(exc)
            if self.on_change:
                self.on_change()
        finally:
            sock.close()

    def _remove_stale(self):
        now = time.time()
        changed = False
        with self.lock:
            expired = [
                peer_id for peer_id, peer in self.peers.items()
                if now - peer["last_seen"] > PEER_TIMEOUT
            ]
            for peer_id in expired:
                del self.peers[peer_id]
                changed = True
        if changed and self.on_change:
            self.on_change()

    def get_peers(self):
        with self.lock:
            return [dict(peer) for peer in self.peers.values()]


class RemoteFolderWindow:
    """A small WebDAV file manager for the selected computer."""

    def __init__(self, parent, peer, sync_manager=None):
        self.peer = peer
        self.sync_manager = sync_manager
        self.current_path = ""
        self.auth = None
        if peer.get("auth_required", True):
            password = simpledialog.askstring("Network Shared — Захищене підключення", f'Введіть пароль спільної папки комп\'ютера {peer["name"]}:', parent=parent, show="*")
            if not password:
                return
            self.auth = HTTPDigestAuth("network", password)
            if sync_manager:
                try:
                    sync_manager.set_password(peer["id"], password)
                except Exception:
                    pass
        self.window = tk.Toplevel(parent)
        self.window.title(f'Network Shared — {peer["name"]}')
        self.window.geometry("650x460")
        self.window.minsize(520, 350)

        header = tk.Frame(self.window)
        header.pack(fill="x", padx=12, pady=(12, 6))
        tk.Label(
            header,
            text=f'{peer["name"]}  •  {peer["ip"]}:{peer["port"]}',
            font=("Segoe UI", 10, "bold")
        ).pack(side="left")
        self.path_var = tk.StringVar(value="/")
        tk.Label(self.window, textvariable=self.path_var, fg="#555").pack(
            anchor="w", padx=14, pady=(0, 5)
        )

        self.listbox = tk.Listbox(
            self.window, font=("Segoe UI", 10), activestyle="dotbox",
            selectmode=tk.SINGLE
        )
        self.listbox.pack(fill="both", expand=True, padx=12, pady=5)
        self.listbox.bind("<Double-Button-1>", self.open_selected)
        if DND_FILES:
            try:
                self.listbox.drop_target_register(DND_FILES)
                self.listbox.dnd_bind("<<Drop>>", self.drop_upload)
            except Exception:
                pass

        buttons = tk.Frame(self.window)
        buttons.pack(fill="x", padx=12, pady=8)
        actions = [
            (tr("← Назад", "← Back"), self.go_up),
            (tr("Оновити", "Refresh"), self.refresh),
            (tr("Створити папку", "New folder"), self.create_folder),
            (tr("Новий TXT", "New TXT"), self.create_text_file),
            (tr("Передати файл", "Upload file"), self.upload),
            (tr("Завантажити", "Download"), self.download),
            (tr("Перейменувати", "Rename"), self.rename_selected),
            (tr("Видалити", "Delete"), self.delete_selected),
            (tr("Синхронізувати", "Sync folder"), self.sync_folder),
            (tr("Передати папку", "Upload folder"), self.upload_folder),
            (tr("Відкрити у Провіднику", "Open in Explorer"), self.mount_explorer),
        ]
        for index, (label, command) in enumerate(actions):
            button = tk.Button(buttons, text=label, command=command)
            button.grid(row=index // 3, column=index % 3, padx=3, pady=3, sticky="ew")
        for column in range(3):
            buttons.grid_columnconfigure(column, weight=1)
        self.window.protocol("WM_DELETE_WINDOW", self.close_window)
        self.status_var = tk.StringVar(value=tr("Підключення...", "Connecting..."))
        tk.Label(self.window, textvariable=self.status_var, anchor="w", fg="#555").pack(
            fill="x", padx=14, pady=(0, 8)
        )
        self.entries = []
        self.refresh()

    def _url(self, path=None):
        # Current directory URLs end with slash; file URLs must not,
        # otherwise WebDAV PUT/GET targets a directory collection.
        is_current_directory = path is None
        path = self.current_path if is_current_directory else path
        encoded = quote(path.strip("/"), safe="/")
        suffix = encoded + ("/" if is_current_directory and encoded else "")
        return f'http://{self.peer["ip"]}:{self.peer["port"]}/' + suffix

    def refresh(self):
        self.status_var.set(tr("Оновлюємо список...", "Refreshing file list..."))
        threading.Thread(target=self._refresh_worker, daemon=True).start()

    def _refresh_worker(self):
        try:
            response = requests.request(
                "PROPFIND", self._url(),
                headers={"Depth": "1"},
                data='<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>',
                auth=self.auth, timeout=15
            )
            response.raise_for_status()
            root = ET.fromstring(response.content)
            entries = []
            for item in root.findall(".//{DAV:}response"):
                href = item.findtext("{DAV:}href", "")
                parsed_path = unquote(urlparse(href).path).rstrip("/")
                current = "/" + self.current_path.strip("/") if self.current_path else ""
                if parsed_path.rstrip("/") == current.rstrip("/"):
                    continue
                name = parsed_path.rsplit("/", 1)[-1]
                if not name:
                    continue
                is_dir = item.find(".//{DAV:}resourcetype/{DAV:}collection") is not None
                try:
                    size = int(item.findtext(".//{DAV:}getcontentlength", "0") or 0)
                except ValueError:
                    size = 0
                entries.append({"name": name, "is_dir": is_dir, "size": size})
            entries.sort(key=lambda x: (not x["is_dir"], x["name"].lower()))
            self.window.after(0, lambda data=entries: self._apply_entries(data))
        except Exception as exc:
            self.window.after(0, lambda error=exc: self.status_var.set("Помилка підключення: {}".format(error)))

    def _apply_entries(self, entries):
        self.entries = entries
        self.listbox.delete(0, tk.END)
        for entry in entries:
            prefix = "📁 " if entry["is_dir"] else "📄 "
            suffix = "" if entry["is_dir"] else "  ({})".format(self._format_size(entry["size"]))
            self.listbox.insert(tk.END, prefix + entry["name"] + suffix)
        self.path_var.set("/" + self.current_path if self.current_path else "/")
        self.status_var.set("Елементів: {}".format(len(entries)))

    @staticmethod
    def _format_size(size):
        if size < 1024:
            return f"{size} Б"
        if size < 1024 * 1024:
            return f"{size / 1024:.1f} КБ"
        return f"{size / (1024 * 1024):.1f} МБ"

    def selected_entry(self):
        selected = self.listbox.curselection()
        if not selected:
            return None
        index = selected[0]
        if index >= len(self.entries):
            return None
        return self.entries[index]

    def open_selected(self, _event=None):
        entry = self.selected_entry()
        if entry and entry["is_dir"]:
            self.current_path = "/".join(filter(None, [self.current_path, entry["name"]]))
            self.refresh()
        elif entry:
            self.edit_selected()

    def go_up(self):
        if self.current_path:
            self.current_path = self.current_path.rsplit("/", 1)[0] if "/" in self.current_path else ""
            self.refresh()

    def edit_selected(self):
        entry = self.selected_entry()
        if not entry or entry["is_dir"]:
            return
        import tempfile
        import hashlib
        from pathlib import Path
        remote_path = "/".join(filter(None, [self.current_path, entry["name"]]))
        edit_root = Path(tempfile.gettempdir()) / "NetworkSharedEdit"
        edit_root.mkdir(parents=True, exist_ok=True)
        local_path = edit_root / (self.peer["id"][:8] + "_" + entry["name"])
        self.status_var.set(tr("Завантажуємо файл для редагування...", "Downloading file for editing..."))

        def digest_file(path):
            digest = hashlib.sha256()
            with open(path, "rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            return digest.hexdigest()

        def worker():
            try:
                response = requests.get(self._url(remote_path), auth=self.auth, stream=True, timeout=(15, 900))
                response.raise_for_status()
                with local_path.open("wb") as output:
                    for chunk in response.iter_content(1024 * 1024):
                        if chunk:
                            output.write(chunk)
                initial_mtime = local_path.stat().st_mtime_ns
                initial_hash = digest_file(local_path)
                os.startfile(str(local_path)) if os.name == "nt" else None
                self.window.after(0, lambda: self.status_var.set(
                    tr("Файл відкрито. Збережіть його у програмі — зміни буде надіслано на інший ПК.",
                       "File opened. Save it in its app and changes will be sent to the other PC.")
                ))

                def watch():
                    last_mtime = initial_mtime
                    last_hash = initial_hash
                    unchanged = 0
                    while unchanged < 1800:
                        time.sleep(2)
                        try:
                            if not local_path.exists():
                                break
                            mtime = local_path.stat().st_mtime_ns
                            if mtime != last_mtime:
                                last_mtime = mtime
                                digest = digest_file(local_path)
                                if digest != last_hash:
                                    with local_path.open("rb") as stream:
                                        result = requests.put(self._url(remote_path), data=stream,
                                            auth=self.auth, timeout=(15, 900))
                                    result.raise_for_status()
                                    last_hash = digest
                                    self.window.after(0, lambda: self.status_var.set(
                                        tr("Зміни збережено на іншому ПК.", "Changes saved to the other PC.")
                                    ))
                                unchanged = 0
                            else:
                                unchanged += 1
                        except Exception as exc:
                            self.window.after(0, lambda error=exc: self.status_var.set(
                                tr("Не вдалося синхронізувати змінений файл: ", "Could not sync edited file: ") + str(error)
                            ))
                            break
                threading.Thread(target=watch, daemon=True).start()
            except Exception as exc:
                self.window.after(0, lambda error=exc: self.status_var.set("Помилка відкриття файлу: {}".format(error)))

        threading.Thread(target=worker, daemon=True).start()

    def _remote_action(self, label, operation, success=None):
        self.status_var.set(label)
        def worker():
            try:
                operation()
                def done():
                    self.status_var.set(tr("Готово.", "Done."))
                    if success:
                        success()
                    else:
                        self.refresh()
                self.window.after(0, done)
            except Exception as exc:
                self.window.after(0, lambda error=exc: self.status_var.set("Помилка: {}".format(error)))
        threading.Thread(target=worker, daemon=True).start()

    def create_folder(self):
        name = simpledialog.askstring(tr("Нова папка", "New folder"), tr("Назва папки:", "Folder name:"), parent=self.window)
        if not name:
            return
        remote = "/".join(filter(None, [self.current_path, name.strip()])) + "/"
        self._remote_action(tr("Створюємо папку...", "Creating folder..."),
            lambda: requests.request("MKCOL", self._url(remote), auth=self.auth, timeout=30).raise_for_status())

    def create_text_file(self):
        name = simpledialog.askstring(tr("Новий текстовий файл", "New text file"), tr("Назва файлу:", "File name:"), parent=self.window, initialvalue="Нотатка.txt")
        if not name:
            return
        remote = "/".join(filter(None, [self.current_path, name.strip()]))
        def put():
            response = requests.put(self._url(remote), data=b"", auth=self.auth, timeout=30)
            response.raise_for_status()
        self._remote_action(tr("Створюємо файл...", "Creating file..."), put)

    def rename_selected(self):
        entry = self.selected_entry()
        if not entry:
            return
        name = simpledialog.askstring(tr("Перейменувати", "Rename"), tr("Нова назва:", "New name:"), parent=self.window, initialvalue=entry["name"])
        if not name or name == entry["name"]:
            return
        old = "/".join(filter(None, [self.current_path, entry["name"]])) + ("/" if entry["is_dir"] else "")
        new = "/".join(filter(None, [self.current_path, name.strip()])) + ("/" if entry["is_dir"] else "")
        def move():
            response = requests.request("MOVE", self._url(old),
                headers={"Destination": self._url(new), "Overwrite": "F"},
                auth=self.auth, timeout=60)
            response.raise_for_status()
        self._remote_action(tr("Перейменовуємо...", "Renaming..."), move)

    def delete_selected(self):
        entry = self.selected_entry()
        if not entry:
            return
        if not messagebox.askyesno(tr("Видалити", "Delete"), tr("Видалити «{}»?".format(entry["name"]), "Delete “{}”?".format(entry["name"])), parent=self.window):
            return
        remote = "/".join(filter(None, [self.current_path, entry["name"]])) + ("/" if entry["is_dir"] else "")
        def delete():
            response = requests.delete(self._url(remote), auth=self.auth, timeout=60)
            response.raise_for_status()
        self._remote_action(tr("Видаляємо...", "Deleting..."), delete)

    def upload(self):
        local_path = filedialog.askopenfilename(parent=self.window, title=tr("Оберіть файл для передавання", "Choose a file to upload"))
        if local_path:
            self.upload_paths([local_path])

    def upload_folder(self):
        folder = filedialog.askdirectory(parent=self.window, title=tr("Оберіть папку для передавання", "Choose a folder to upload"))
        if folder:
            self.upload_paths([folder])

    def drop_upload(self, event):
        try:
            paths = [p for p in self.window.tk.splitlist(event.data) if os.path.exists(p)]
            if paths:
                self.upload_paths(paths)
        except Exception as exc:
            self.status_var.set("Drag & Drop: " + str(exc))
        return "copy"

    def upload_paths(self, paths):
        def worker():
            try:
                count = 0
                for path in paths:
                    if os.path.isdir(path):
                        count += upload_tree(path, self._url(), self.auth,
                            remote_subfolder=os.path.basename(os.path.normpath(path)),
                            progress=lambda item: self.window.after(0, lambda p=item: self.status_var.set("Передаємо: " + p)))
                    elif os.path.isfile(path):
                        remote = "/".join(filter(None, [self.current_path, os.path.basename(path)]))
                        with open(path, "rb") as stream:
                            response = requests.put(self._url(remote), data=stream, auth=self.auth, timeout=(20, 1800))
                        response.raise_for_status()
                        count += 1
                self.window.after(0, lambda: self.status_var.set(tr("Передано елементів: ", "Uploaded items: ") + str(count)))
                self.window.after(0, self.refresh)
            except Exception as exc:
                self.window.after(0, lambda error=exc: self.status_var.set("Помилка передавання: " + str(error)))
        self.status_var.set(tr("Передавання файлів і папок...", "Uploading files and folders..."))
        threading.Thread(target=worker, daemon=True).start()

    def mount_explorer(self):
        if self.auth:
            messagebox.showwarning(tr("Підключення Windows", "Windows connection"),
                tr("Провідник Windows не підтримує поточний Digest-захист WebDAV безпечним способом. Вимкніть пароль лише в довіреній приватній мережі або використовуйте файловий менеджер програми.",
                   "Windows WebDAV redirector cannot safely use this Digest-protected share. Disable the password only on a trusted private LAN, or use the app's file manager."), parent=self.window)
            return
        try:
            result = mount_in_explorer(self.peer["ip"], self.peer["port"])
            messagebox.showinfo(tr("Провідник Windows", "Windows Explorer"), result, parent=self.window)
        except Exception as exc:
            messagebox.showerror(tr("Провідник Windows", "Windows Explorer"), str(exc), parent=self.window)

    def close_window(self):
        self.window.destroy()

    def start_auto_sync(self):
        if not self.sync_manager:
            self.status_var.set("Фонову синхронізацію не вдалося запустити.")
            return
        local_folder = filedialog.askdirectory(
            parent=self.window,
            title=tr("Оберіть локальну папку для постійної синхронізації",
                     "Choose a local folder for continuous synchronization")
        )
        if not local_folder:
            return
        if self.sync_manager.has_profile(self.peer["id"], local_folder):
            self.status_var.set("Ця папка вже додана до автосинхронізації.")
            return
        remote_folder = simpledialog.askstring(
            tr("Папка на віддаленому ПК", "Folder on remote PC"),
            tr("Як назвати папку на іншому комп’ютері?",
               "What should this folder be called on the other computer?"),
            parent=self.window,
            initialvalue=os.path.basename(os.path.normpath(local_folder)),
        )
        if not remote_folder:
            return
        if not messagebox.askyesno(
            "Network Shared",
            tr(
                f"Додати двосторонню синхронізацію в окрему папку «{remote_folder}» на іншому ПК? "
                "Вона працюватиме у фоні, навіть якщо це вікно закрити. "
                "Видалення файлів не поширюються; конфліктні копії зберігаються.",
                f"Add two-way sync to a separate folder named “{remote_folder}” on the other PC? "
                "It keeps running in the background after this window closes. "
                "Deletions are not propagated; conflicting copies are preserved."
            ),
            parent=self.window
        ):
            return
        try:
            self.sync_manager.add_profile(self.peer["id"], local_folder, remote_folder)
            self.status_var.set(
                tr("Папку додано. Фонова синхронізація працює, поки запущена програма.",
                   "Folder added. Background sync runs while the app is running.")
            )
        except Exception as exc:
            messagebox.showerror("Network Shared", str(exc), parent=self.window)

    def stop_auto_sync(self):
        if not self.sync_manager:
            return
        removed = self.sync_manager.remove_profiles(self.peer["id"])
        self.status_var.set(
            tr("Фонову синхронізацію для цього комп’ютера зупинено.",
               "Background sync for this computer has been stopped.")
            if removed else
            tr("Для цього комп’ютера немає активних профілів синхронізації.",
               "There are no sync profiles for this computer.")
        )

    def sync_folder(self):
        local_folder = filedialog.askdirectory(parent=self.window, title=tr("Оберіть локальну папку для синхронізації", "Choose a local folder to sync"))
        if not local_folder:
            return
        choice = simpledialog.askstring(
            "Network Shared — Синхронізація",
            tr("Режим: send — відправляти з цього ПК; receive — отримувати на цей ПК; two-way — двосторонньо.", "Mode: send — upload from this PC; receive — download to this PC; two-way — synchronize both directions."),
            parent=self.window, initialvalue="two-way"
        )
        mode = (choice or "").strip().lower()
        if mode not in ("send", "receive", "two-way"):
            messagebox.showinfo("Network Shared", "Вкажіть send, receive або two-way.", parent=self.window)
            return
        self.status_var.set("Синхронізація запущена. Видалення не поширюються; старі версії зберігаються.")
        def worker():
            try:
                count = sync_webdav_folder(
                    self.peer, self.auth, local_folder, mode,
                    progress=lambda path: self.window.after(0, lambda p=path: self.status_var.set("Синхронізація: " + p))
                )
                self.window.after(0, lambda: self.status_var.set(f"Готово. Оновлено об'єктів: {count}. Видалення не синхронізувалися."))
            except Exception as exc:
                self.window.after(0, lambda e=exc: self.status_var.set(f"Помилка синхронізації: {e}"))
        threading.Thread(target=worker, daemon=True).start()

    def download(self):
        entry = self.selected_entry()
        if not entry:
            messagebox.showinfo("Network Shared", tr("Оберіть файл або папку.", "Select a file or folder."), parent=self.window)
            return
        remote_path = "/".join(filter(None, [self.current_path, entry["name"]]))
        if entry["is_dir"]:
            target = filedialog.askdirectory(parent=self.window, title=tr("Оберіть місце для збереження папки", "Choose where to save the folder"))
            if not target:
                return
            destination = os.path.join(target, entry["name"])
            def worker_folder():
                try:
                    count = download_tree(self._url(remote_path) + "/", destination, self.auth,
                        progress=lambda item: self.window.after(0, lambda p=item: self.status_var.set("Завантажуємо: " + p)))
                    self.window.after(0, lambda: self.status_var.set(tr("Папку завантажено. Файлів: ", "Folder downloaded. Files: ") + str(count)))
                except Exception as exc:
                    self.window.after(0, lambda error=exc: messagebox.showerror("Network Shared", str(error), parent=self.window))
            threading.Thread(target=worker_folder, daemon=True).start()
            return
        target = filedialog.asksaveasfilename(parent=self.window, initialfile=entry["name"],
            title=tr("Зберегти файл на цьому комп'ютері", "Save file on this computer"))
        if not target:
            return
        self.status_var.set(tr("Завантажуємо файл...", "Downloading file..."))
        def worker():
            try:
                response = requests.get(self._url(remote_path), auth=self.auth, stream=True, timeout=(15, 1800))
                response.raise_for_status()
                with open(target, "wb") as output:
                    for chunk in response.iter_content(1024 * 1024):
                        if chunk:
                            output.write(chunk)
                self.window.after(0, lambda: self.status_var.set("Збережено: " + os.path.basename(target)))
            except Exception as exc:
                self.window.after(0, lambda error=exc: messagebox.showerror("Network Shared", "Не вдалося завантажити файл:\n{}".format(error), parent=self.window))
        threading.Thread(target=worker, daemon=True).start()


class NetworkSharedApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"Network Shared {APP_VERSION} — " + tr("Локальна мережа", "Local network"))
        self.root.geometry("680x560")
        self.root.minsize(640, 500)
        self.root.resizable(True, True)

        icon_file = resource_path("icon.ico")
        if os.path.isfile(icon_file):
            try:
                self.root.iconbitmap(icon_file)
            except Exception:
                pass

        self.server = None
        self.server_thread = None
        self.is_running = False
        self.share_password = load_share_password()
        self.pc_auth_enabled = False
        self.phone_portal = None
        self.other_devices = []
        self.project_offer = None
        self.language = get_language()
        self.pro_email = str(load_settings().get("pro_email", ""))
        self.pro_domain = str(load_settings().get("pro_domain", ""))
        self.is_pro = False
        self.device_limit_blocked = False
        self.device_registration_checked = False
        self.device_count = 1
        self._registration_lock = threading.Lock()
        self._pending_start_server = False
        self._device_limit_warning_shown = False
        self.pairing_gate = PairingGate()
        self.readonly_var = tk.BooleanVar(value=bool(load_settings().get("read_only", False)))
        self.tray = TrayController(
            lambda: self.root.after(0, self.show_window),
            lambda: self.root.after(0, self.toggle_server),
            lambda: self.root.after(0, self.exit_app),
            lambda: self.root.after(0, self.open_pro_checkout),
        )
        documents = os.path.join(os.path.expanduser("~"), "Documents")
        desktop = os.path.join(os.path.expanduser("~"), "Desktop")
        default_shared_folder = os.path.join(
            documents if os.path.isdir(documents) else desktop, "Network Shared"
        )
        saved_shared_folder = str(load_settings().get("shared_folder") or "").strip()
        self.shared_folder = (
            os.path.abspath(saved_shared_folder)
            if saved_shared_folder and os.path.isdir(saved_shared_folder)
            else default_shared_folder
        )
        os.makedirs(self.shared_folder, exist_ok=True)
        ensure_firewall_rules()
        self.discovery = NetworkDiscovery()
        self.discovery.on_change = self._discovery_changed
        self.discovery.start()

        self._build_ui()
        self.sync_manager = BackgroundSyncManager(
            self.discovery.get_peers,
            lambda peer_id: self.sync_manager.get_peer_password(peer_id) or self.share_password,
            on_status=self._background_sync_status,
        )
        self.root.after(5000, self.sync_manager.start)
        self.root.after(500, self.register_device)
        self.root.after(700, self.check_network_profile)
        self.root.after(600000, self._device_heartbeat)
        # Sharing starts automatically; licensing is checked independently.
        self.root.after(1200, self.start_server)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(1000, self.refresh_peers)
        self.root.after(500, self.poll_pairing_requests)
        self.root.after(1800, self.scan_other_devices)
        self.root.after(2200, self.load_ad_banner)
        self.root.after(2600, self.load_project_offer)
        self.root.after(3200, self.check_updates)
        if self.pro_email:
            self.root.after(3400, self.check_pro_status)
        if self.share_password:
            self.root.after(3800, self.start_phone_portal)
        self.tray.start()

    def _build_ui(self):
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True)
        self.main_tab = tk.Frame(self.notebook)
        self.settings_tab = tk.Frame(self.notebook)
        self.notebook.add(self.main_tab, text=tr("Головна", "Home"))
        self.notebook.add(self.settings_tab, text=tr("Налаштування", "Settings"))
        settings_shell = tk.Frame(self.settings_tab)
        settings_shell.pack(fill="both", expand=True)
        settings_canvas = tk.Canvas(settings_shell, highlightthickness=0)
        settings_scrollbar = tk.Scrollbar(settings_shell, orient="vertical", command=settings_canvas.yview)
        settings_canvas.configure(yscrollcommand=settings_scrollbar.set)
        settings_scrollbar.pack(side="right", fill="y")
        settings_canvas.pack(side="left", fill="both", expand=True)
        self.settings_content = tk.Frame(settings_canvas)
        settings_window = settings_canvas.create_window((0, 0), window=self.settings_content, anchor="nw")
        self.settings_content.bind("<Configure>", lambda _event: settings_canvas.configure(scrollregion=settings_canvas.bbox("all")))
        settings_canvas.bind("<Configure>", lambda event: settings_canvas.itemconfigure(settings_window, width=event.width))
        shell = tk.Frame(self.main_tab)
        shell.pack(fill="both", expand=True)
        canvas = tk.Canvas(shell, highlightthickness=0)
        scrollbar = tk.Scrollbar(shell, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        self.content = tk.Frame(canvas)
        content_window = canvas.create_window((0, 0), window=self.content, anchor="nw")
        self.content.bind("<Configure>", lambda _event: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure(content_window, width=event.width))
        canvas.bind_all("<MouseWheel>", lambda event: canvas.yview_scroll(int(-event.delta / 120), "units"))
        language_row = tk.Frame(self.settings_content)
        language_row.pack(fill="x", padx=18, pady=(8, 0))
        tk.Label(language_row, text="Мова / Language:").pack(side="left")
        self.language_var = tk.StringVar(value="Українська" if self.language == "uk" else "English")
        language_menu = tk.OptionMenu(language_row, self.language_var, "Українська", "English", command=self.change_language)
        language_menu.pack(side="left", padx=6)
        tk.Label(
            self.content, text="NETWORK SHARED",
            font=("Segoe UI", 17, "bold"), fg="#1557a6"
        ).pack(anchor="w", padx=18, pady=(14, 0))
        tk.Label(
            self.content,
            text=tr("Обмін файлами та синхронізація між комп’ютерами в одній локальній мережі.", "File sharing and synchronization between computers on the same local network."),
            font=("Segoe UI", 9), fg="#555"
        ).pack(anchor="w", padx=20, pady=(0, 12))
        self.network_warning_frame = tk.Frame(self.content, bd=1, relief="solid", padx=8, pady=6)
        self.network_warning_var = tk.StringVar(value="")
        tk.Label(self.network_warning_frame, textvariable=self.network_warning_var,
                 fg="#9a5b00", wraplength=480, justify="left").pack(side="left", fill="x", expand=True)
        self.network_fix_btn = tk.Button(
            self.network_warning_frame, text=tr("Виправити доступ", "Fix access"),
            command=self.fix_public_network_profile
        )
        self.network_fix_btn.pack(side="right", padx=4)
        self.network_warning_frame.pack(fill="x", padx=16, pady=(0, 8))
        self.network_warning_frame.pack_forget()

        share_box = tk.LabelFrame(self.content, text="  1. " + tr("Моя спільна папка", "My shared folder") + "  ", padx=12, pady=9)
        share_box.pack(fill="x", padx=16, pady=5)
        self.folder_var = tk.StringVar(value=self.shared_folder)
        folder_row = tk.Frame(share_box)
        folder_row.pack(fill="x")
        tk.Entry(folder_row, textvariable=self.folder_var, state="readonly").pack(
            side="left", fill="x", expand=True, ipady=4
        )
        self.browse_btn = tk.Button(folder_row, text=tr("Огляд...", "Browse..."), command=self.choose_folder)
        self.browse_btn.pack(side="left", padx=(7, 0))
        self.toggle_btn = tk.Button(
            share_box, text=tr("▶  ВІДКРИТИ ДОСТУП ДО ПАПКИ", "▶  START SHARING THIS FOLDER"),
            bg="#218838", fg="white", font=("Segoe UI", 10, "bold"),
            command=self.toggle_server, height=2
        )
        self.toggle_btn.pack(fill="x", pady=(9, 0))
        self.server_status = tk.StringVar(value=tr("Ваш комп'ютер поки не надає спільний доступ.", "Your computer is not sharing a folder yet."))
        tk.Label(share_box, textvariable=self.server_status, anchor="w", fg="#555").pack(
            fill="x", pady=(6, 0)
        )

        peers_box = tk.LabelFrame(self.content, text="  2. " + tr("Комп'ютери у вашій мережі", "Computers on your network") + "  ", padx=12, pady=9)
        peers_box.pack(fill="both", expand=True, padx=16, pady=9)
        top = tk.Frame(peers_box)
        top.pack(fill="x", pady=(0, 6))
        tk.Label(top, text=tr("Програма автоматично шукає доступні комп'ютери.", "The app automatically discovers available computers.")).pack(side="left")
        tk.Button(top, text=tr("↻ Оновити", "↻ Refresh"), command=self.refresh_peers).pack(side="right")
        self.peer_list = tk.Listbox(
            peers_box, font=("Segoe UI", 10), height=8,
            selectmode=tk.SINGLE, activestyle="dotbox"
        )
        self.peer_list.pack(fill="both", expand=True)
        self.peer_list.bind("<Double-Button-1>", self.connect_selected)
        self.peer_ids = []
        self.connect_btn = tk.Button(
            peers_box, text=tr("ПІДКЛЮЧИТИСЯ ДО ОБРАНОГО КОМП'ЮТЕРА", "CONNECT TO SELECTED COMPUTER"),
            bg="#1557a6", fg="white", font=("Segoe UI", 10, "bold"),
            command=self.connect_selected, height=2
        )
        self.connect_btn.pack(fill="x", pady=(8, 0))

        tk.Label(peers_box, text=tr("Інші пристрої в мережі (телефони, ТВ, ПК)", "Other devices on the network (phones, TVs, PCs)"),
                 anchor="w", font=("Segoe UI", 9, "bold")).pack(fill="x", pady=(10, 3))
        self.other_devices_list = tk.Listbox(peers_box, font=("Segoe UI", 9), height=4, activestyle="dotbox")
        self.other_devices_list.pack(fill="x")
        tk.Button(peers_box, text=tr("Оновити пристрої", "Refresh devices"),
                  command=self.scan_other_devices).pack(anchor="e", pady=(4, 0))

        security_box = tk.LabelFrame(self.settings_content, text="  3. " + tr("Налаштування доступу", "Access settings") + "  ", padx=10, pady=7)
        security_box.pack(fill="x", padx=16, pady=(0, 7))
        self.pc_auth_var = tk.BooleanVar(value=bool(load_settings().get("pc_auth_enabled", False)))
        tk.Checkbutton(security_box, text=tr("Вимагати пароль для підключення з іншого ПК", "Require a password for PC-to-PC connections"), variable=self.pc_auth_var, command=self.change_pc_auth).pack(anchor="w")
        security_actions = tk.Frame(security_box)
        security_actions.pack(fill="x", pady=(4, 0))
        tk.Button(security_actions, text=tr("Налаштувати доступ із телефона", "Set up phone access"), command=self.configure_phone_access).pack(side="left")
        self.phone_status_var = tk.StringVar(value=tr("Доступ із телефона: не налаштовано", "Phone access: not configured"))
        tk.Label(security_box, textvariable=self.phone_status_var, anchor="w", fg="#555").pack(fill="x", pady=(4, 0))

        self.autostart_var = tk.BooleanVar(value=is_autostart_enabled())
        tk.Checkbutton(
            self.settings_content,
            text=tr("Запускати Network Shared разом із Windows", "Start Network Shared with Windows"),
            variable=self.autostart_var,
            command=self.set_autostart,
        ).pack(anchor="w", padx=20)
        self.auto_share_var = tk.BooleanVar(value=bool(load_settings().get("auto_share", False)))
        tk.Checkbutton(
            self.settings_content,
            text=tr("Автоматично відкривати спільну папку під час запуску", "Automatically start sharing this folder"),
            variable=self.auto_share_var,
            command=self.set_auto_share,
        ).pack(anchor="w", padx=20)

        self.offer_frame = tk.LabelFrame(self.settings_content, text="  4. " + tr("Тариф FREE / PRO", "FREE / PRO plan") + "  ", padx=10, pady=6)
        self.offer_frame.pack(fill="x", padx=16, pady=(3, 6))
        self.offer_info_var = tk.StringVar(
            value=tr("FREE: до 2 комп’ютерів. PRO: необмежена кількість комп’ютерів і довічне використання.", "FREE: up to 2 computers. PRO: unlimited computers and lifetime use.")
        )
        tk.Label(self.offer_frame, textvariable=self.offer_info_var, anchor="w",
                 justify="left", wraplength=680, fg="#333").pack(fill="x")
        self.offer_price_var = tk.StringVar(value="Завантажуємо ціну PRO з UA Project Manager...")
        tk.Label(self.offer_frame, textvariable=self.offer_price_var, anchor="w",
                 font=("Segoe UI", 10, "bold"), fg="#1557a6").pack(fill="x", pady=(3, 2))
        self.offer_button = tk.Button(
            self.offer_frame, text="ОПЛАТИТИ PRO", command=self.open_pro_checkout,
            state="disabled", bg="#1557a6", fg="white", font=("Segoe UI", 9, "bold")
        )
        self.offer_button.pack(anchor="e", pady=(2, 0))
        self.privat_button = tk.Button(
            self.offer_frame,
            text=tr("ОПЛАТИТИ ЧЕРЕЗ ПРИВАТ КОНВЕРТ", "PAY WITH PRIVAT KONVERT"),
            command=self.open_privat_payment,
            state="disabled",
            bg="#2f7d32",
            fg="white",
            font=("Segoe UI", 9, "bold"),
        )
        self.privat_button.pack(anchor="e", pady=(3, 0))
        email_row = tk.Frame(self.offer_frame)
        email_row.pack(fill="x", pady=(5, 0))
        tk.Label(email_row, text=tr("Email покупки / домен:", "Purchase email / domain:")).pack(side="left")
        self.pro_email_var = tk.StringVar(value=self.pro_email or self.pro_domain)
        tk.Entry(email_row, textvariable=self.pro_email_var, width=32).pack(side="left", padx=6, fill="x", expand=True)
        tk.Button(email_row, text=tr("Перевірити PRO", "Check PRO"), command=self.check_pro_status).pack(side="right")

        self.ad_frame = tk.Frame(self.settings_content, bd=1, relief="groove", padx=8, pady=5)
        self.ad_image_label = tk.Label(self.ad_frame, cursor="hand2")
        self.ad_image_label.pack(fill="x")
        self.ad_label = tk.Label(self.ad_frame, text="", fg="#1557a6", cursor="hand2", font=("Segoe UI", 9, "underline"))
        self.ad_label.pack(fill="x")
        self.ad_frame.pack(fill="x", padx=16, pady=(4, 8))
        self.ad_frame.pack_forget()

        self.update_button = tk.Button(self.settings_content, text=tr("Перевірити оновлення", "Check for updates"), command=self.check_updates, bg="#eeeeee")
        self.update_button.pack(anchor="e", padx=18, pady=(0, 4))

        self.status_var = tk.StringVar(
            value=tr("Оберіть папку та натисніть «Відкрити доступ до папки».", "Choose a folder and click Start sharing.")
        )
        tk.Label(
            self.content, textvariable=self.status_var, anchor="w",
            fg="#555", wraplength=610, justify="left"
        ).pack(fill="x", padx=20, pady=(0, 12))
        self._build_settings_tab()


    def _build_settings_tab(self):
        page = self.settings_content
        children = page.winfo_children()
        before = children[0] if children else None
        heading = tk.Label(page, text=tr("Налаштування Network Shared", "Network Shared settings"),
                 font=("Segoe UI", 16, "bold"), fg="#1557a6")
        heading.pack(anchor="w", padx=22, pady=(18, 12), before=before)
        access = tk.LabelFrame(page, text=tr("Безпека та довірені пристрої", "Security and trusted devices"), padx=14, pady=12)
        access.pack(fill="x", padx=18, pady=8, before=before)
        tk.Checkbutton(access, text=tr("Тільки перегляд — заборонити зміну, завантаження та видалення файлів",
            "Read-only — prevent file changes, uploads and deletion"), variable=self.readonly_var,
            command=self.set_readonly).pack(anchor="w", pady=4)
        tk.Label(access, text=tr("Кожен новий комп’ютер має отримати ваше підтвердження. Дозвіл зберігається для його IP-адреси.",
            "Every new computer requires your approval. Approval is remembered for its IP address."),
            wraplength=560, justify="left", fg="#555").pack(anchor="w", pady=(5, 8))
        self.trusted_list = tk.Listbox(access, height=5, font=("Segoe UI", 9))
        self.trusted_list.pack(fill="x", pady=4)
        self.refresh_trusted_list()
        tk.Button(access, text=tr("Відкликати доступ обраного пристрою", "Revoke selected device"),
            command=self.revoke_selected_device).pack(anchor="e")

    def refresh_trusted_list(self):
        if not hasattr(self, "trusted_list"):
            return
        self.trusted_list.delete(0, tk.END)
        for address in self.pairing_gate.trusted_addresses():
            self.trusted_list.insert(tk.END, address)

    def revoke_selected_device(self):
        selection = self.trusted_list.curselection() if hasattr(self, "trusted_list") else ()
        if not selection:
            return
        self.pairing_gate.revoke(self.trusted_list.get(selection[0]))
        self.refresh_trusted_list()

    def poll_pairing_requests(self):
        request = self.pairing_gate.next_request()
        if request:
            address = request["address"]
            approved = messagebox.askyesno(
                tr("Новий пристрій — підтвердження доступу", "New device — approve access"),
                tr(f"Комп’ютер або пристрій {address} хоче отримати доступ до спільної папки. Дозволити цей пристрій?",
                   f"Device {address} wants to access your shared folder. Allow this device?"),
                parent=self.root)
            self.pairing_gate.approve(address, approved)
            self.refresh_trusted_list()
        self.root.after(500, self.poll_pairing_requests)

    def set_readonly(self):
        save_setting("read_only", bool(self.readonly_var.get()))
        was_running = self.is_running
        if was_running:
            self.stop_server()
            self.root.after(700, self.start_server)
        if self.phone_portal:
            try:
                self.phone_portal.stop()
            except Exception:
                pass
            self.phone_portal = None
            if self.share_password:
                self.root.after(1000, self.start_phone_portal)
        self.status_var.set(tr("Режим доступу оновлено.", "Access mode updated."))

    def check_network_profile(self):
        if os.name != "nt":
            return
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command",
                 "(Get-NetConnectionProfile | Where-Object {$_.IPv4Connectivity -ne 'Disconnected'} | Select-Object -ExpandProperty NetworkCategory) -join ','"],
                capture_output=True, text=True, timeout=8,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            categories = (result.stdout or "").strip().lower()
            if "public" in categories:
                self.network_warning_var.set(tr(
                    "Мережа Windows має профіль «Загальнодоступна». Windows блокує вхідні з’єднання. Натисніть «Виправити доступ», щоб змінити профіль на «Приватна».",
                    "Windows network is set to Public. Incoming connections are blocked. Select Fix access to change it to Private."
                ))
                self.network_warning_frame.pack(fill="x", padx=16, pady=(0, 8), before=self.network_warning_frame.master.winfo_children()[2])
            else:
                self.network_warning_frame.pack_forget()
        except Exception:
            return

    def fix_public_network_profile(self):
        if os.name != "nt":
            return
        script = "Get-NetConnectionProfile | Where-Object {$_.IPv4Connectivity -ne 'Disconnected' -and $_.NetworkCategory -eq 'Public'} | Set-NetConnectionProfile -NetworkCategory Private"
        try:
            import base64
            encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
            command = "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -EncodedCommand " + encoded + "'"
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", command],
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            )
            self.status_var.set(tr("Підтвердіть запит Windows. Перевіряємо профіль мережі...", "Approve the Windows prompt. Checking network profile..."))
            self.root.after(3000, self.check_network_profile)
        except Exception as exc:
            messagebox.showerror("Network Shared", str(exc), parent=self.root)

    def change_language(self, choice):
        selected = "uk" if choice == "Українська" else "en"
        set_language(selected)
        messagebox.showinfo(tr("Мова", "Language"), tr("Мову змінено. Перезапустіть програму, щоб застосувати її до всіх вікон.", "Language changed. Restart the app to apply it to all windows."))
        self.language = selected

    def check_pro_status(self):
        identity = (self.pro_email_var.get() or "").strip()
        email = identity if "@" in identity and "." in identity.rsplit("@", 1)[-1] else ""
        domain = "" if email else identity
        if not email and (not domain or "." not in domain or " " in domain):
            messagebox.showwarning(
                tr("Network Shared PRO", "Network Shared PRO"),
                tr("Вкажіть email покупки або домен, на який оформлено PRO.",
                   "Enter the purchase email or the domain licensed for PRO.")
            )
            return
        self.pro_email = email
        self.pro_domain = domain
        save_setting("pro_email", email)
        save_setting("pro_domain", domain)
        self.offer_price_var.set(tr("Перевіряємо ліцензію...", "Checking license..."))
        def worker():
            status = fetch_project_license_status(
                "https://uaserver.pp.ua", "network-shared", email, domain
            )
            self.root.after(0, lambda st=status: self.show_pro_status(st))
        threading.Thread(target=worker, daemon=True).start()

    def show_pro_status(self, status):
        self.is_pro = bool(status and status.get("premium"))
        if self.is_pro:
            state = status.get("state", "active")
            expiry = tr("Довічно", "Lifetime") if status.get("lifetime") else tr("Активна ліцензія", "Active license")
            self.offer_info_var.set(tr("Network Shared PRO активовано. Необмежена кількість комп’ютерів.", "Network Shared PRO is active. Unlimited computers.") + " " + expiry)
            self.offer_price_var.set(tr("Статус PRO: ", "PRO status: ") + state)
        else:
            state = (status or {}).get("state", "unavailable")
            self.offer_info_var.set(tr("FREE: до 2 комп’ютерів. Для безлімітного доступу активуйте PRO.", "FREE: up to 2 computers. Activate PRO for unlimited access."))
            self.offer_price_var.set(tr("PRO не активовано: ", "PRO not active: ") + state)
        if self.is_pro:
            self.device_limit_blocked = False
        self.root.after(500, self.register_device)

    def _background_sync_status(self, message):
        try:
            self.root.after(0, lambda value=message: self.status_var.set(value))
        except Exception:
            pass

    def show_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def exit_app(self):
        if self.is_running:
            self.stop_server()
        if getattr(self, "sync_manager", None):
            self.sync_manager.stop()
        self.discovery.stop()
        if self.phone_portal:
            self.phone_portal.stop()
            self.phone_portal = None
        self.tray.stop()
        self.root.destroy()

    def _start_auto_share_if_enabled(self):
        if getattr(self, "auto_share_var", None) and self.auto_share_var.get() and not self.is_running:
            self.start_server()

    def set_auto_share(self):
        save_setting("auto_share", bool(self.auto_share_var.get()))
        self.status_var.set(
            tr(
                "Автоматичне відкриття спільної папки під час запуску "
                + ("увімкнено." if self.auto_share_var.get() else "вимкнено."),
                "Automatic folder sharing at app startup "
                + ("enabled." if self.auto_share_var.get() else "disabled."),
            )
        )

    def set_autostart(self):
        try:
            if self.autostart_var.get():
                enable_autostart(os.path.abspath(sys.executable))
                self.status_var.set("Автозапуск увімкнено для поточного користувача Windows.")
            else:
                from network_features import disable_autostart
                disable_autostart()
                self.status_var.set("Автозапуск вимкнено.")
        except Exception as exc:
            messagebox.showerror("Network Shared", f"Не вдалося змінити автозапуск: {exc}")

    def check_updates(self):
        def worker():
            result = check_latest_release(APP_VERSION)
            self.root.after(0, lambda r=result: self.show_update_result(r))
        threading.Thread(target=worker, daemon=True).start()
        self.status_var.set("Перевіряємо оновлення на GitHub...")

    def show_update_result(self, result):
        if not result:
            self.status_var.set(tr("Не вдалося перевірити оновлення або ще немає опублікованого релізу.", "Could not check updates or no GitHub release has been published yet."))
            return
        if not result.get("available"):
            self.status_var.set(tr("Встановлено останню доступну версію Network Shared.", "You are using the latest available Network Shared version."))
            return
        if result.get("download_url"):
            if messagebox.askyesno("Network Shared", f"Доступна версія {result.get('version')}. Завантажити та встановити оновлення?"):
                try:
                    launch_update(result["download_url"])
                    self.status_var.set("Оновлення завантажується. Програма перезапуститься після заміни файлу.")
                except Exception as exc:
                    messagebox.showerror("Оновлення", str(exc))
        else:
            messagebox.showinfo("Оновлення", "Нова версія є, але EXE ще не прикріплено до GitHub Release.")

    def configure_phone_access(self):
        self.start_phone_portal(show_qr=True)

    def start_phone_portal(self, show_qr=False):
        try:
            if not self.phone_portal:
                self.phone_portal = PhonePortal(self.shared_folder, read_only=bool(self.readonly_var.get()))
                self.phone_portal.start()
            url = "http://{}:{}/?t={}".format(
                get_local_ip(), self.phone_portal.port, self.phone_portal.token
            )
            self.phone_status_var.set(tr(
                "Доступ із телефона готовий — відкрийте QR-код.",
                "Phone access is ready — open the QR code."
            ))
            if show_qr:
                self.show_phone_qr(url)
        except Exception as exc:
            self.phone_status_var.set("Не вдалося запустити доступ із телефона: " + str(exc))

    def show_phone_qr(self, url):
        try:
            import qrcode
            from PIL import ImageTk
            qr_image = qrcode.make(url).convert("RGB")
            photo = ImageTk.PhotoImage(qr_image)
            dialog = tk.Toplevel(self.root)
            dialog.title(tr("Підключення телефона", "Connect phone"))
            dialog.geometry("360x430")
            dialog.resizable(False, False)
            tk.Label(
                dialog,
                text=tr("Відскануйте QR-код камерою телефона", "Scan this QR code with your phone camera"),
                font=("Segoe UI", 11, "bold"), wraplength=320
            ).pack(padx=14, pady=(16, 8))
            image_label = tk.Label(dialog, image=photo)
            image_label.image = photo
            image_label.pack(pady=8)
            tk.Label(dialog, text=url, wraplength=320, justify="center").pack(padx=12, pady=8)
            tk.Button(
                dialog, text=tr("Копіювати посилання", "Copy link"),
                command=lambda: (self.root.clipboard_clear(), self.root.clipboard_append(url))
            ).pack(pady=6)
        except Exception as exc:
            messagebox.showerror(
                "Network Shared",
                tr("Не вдалося створити QR-код: ", "Could not create QR code: ") + str(exc),
                parent=self.root
            )

    def change_pc_auth(self):
        enabled = bool(self.pc_auth_var.get())
        from app_language import save_setting
        save_setting("pc_auth_enabled", enabled)
        if enabled and not self.share_password:
            password = simpledialog.askstring("Захист ПК", "Створіть пароль для підключення між ПК (мінімум 12 символів):", parent=self.root, show="*")
            if not password or len(password) < 12:
                self.pc_auth_var.set(False)
                messagebox.showwarning("Захист ПК", "Для захисту ПК потрібен пароль від 12 символів.")
                return
            confirm = simpledialog.askstring("Захист ПК", "Повторіть пароль:", parent=self.root, show="*")
            if password != confirm:
                self.pc_auth_var.set(False)
                messagebox.showwarning("Захист ПК", "Паролі не збігаються.")
                return
            self.share_password = password
            save_share_password(password)
        if self.is_running:
            self.stop_server()
            self.start_server()

    def scan_other_devices(self):
        def worker():
            try:
                devices = discover_lan_devices(timeout=2.0)
                tcp_peers = probe_network_shared_devices(devices)
                self.root.after(0, lambda d=devices, p=tcp_peers: self.render_other_devices(d, p))
            except Exception as exc:
                self.root.after(0, lambda e=exc: self.status_var.set(f"Пошук пристроїв: {e}"))
        threading.Thread(target=worker, daemon=True).start()
        self.status_var.set("Скануємо локальну підмережу. Це може тривати кілька секунд...")
        self.root.after(20000, self.scan_other_devices)

    def render_other_devices(self, devices, tcp_peers=None):
        self.other_devices = devices
        # Add WebDAV servers found by TCP probing as fallback peers when UDP/mDNS is blocked.
        for peer in (tcp_peers or []):
            with self.discovery.lock:
                existing = any(item.get("ip") == peer["ip"] and item.get("port") == peer["port"]
                               for item in self.discovery.peers.values())
                if not existing:
                    self.discovery.peers[peer["id"]] = peer
        if hasattr(self, "other_devices_list"):
            self.other_devices_list.delete(0, tk.END)
            for device in devices:
                label = device.get("display_name") or device.get("name") or device.get("ip")
                self.other_devices_list.insert(tk.END, "{}  ({})".format(label, device.get("ip", "")))
        self.status_var.set("Сканування завершено. Інших пристроїв у мережі: {}.".format(len(devices)))

    def open_other_device(self):
        messagebox.showinfo("Network Shared", "Підключення доступне лише до комп’ютерів Network Shared у верхньому списку. Роутери та інші LAN-пристрої не відкриваються як комп’ютери.")

    def load_project_offer(self):
        def worker():
            offer = fetch_project_offer(
                "https://uaserver.pp.ua", "network-shared",
                locale="uk-UA" if self.language == "uk" else "en-US",
                email=self.pro_email
            )
            self.root.after(0, lambda data=offer: self.show_project_offer(data))
        threading.Thread(target=worker, daemon=True).start()

    def show_project_offer(self, offer):
        self.project_offer = offer
        if not offer:
            self.offer_price_var.set("Ціна PRO та способи оплати ще не отримані. Перевірте Pay Box у UA Project Manager.")
            self.offer_button.config(state="disabled")
            self.privat_button.config(state="disabled")
            return
        price = offer.get("price") or "Ціна уточнюється"
        self.offer_price_var.set("Network Shared PRO: " + price)
        has_freemius = bool(offer.get("checkout_url"))
        has_privat = bool(offer.get("privat_enabled") and offer.get("privat_url"))
        self.offer_button.config(state="normal" if has_freemius else "disabled")
        self.privat_button.config(state="normal" if has_privat else "disabled")
        if not has_freemius and not has_privat:
            self.offer_price_var.set(
                "Network Shared PRO: " + price
                + " • Спосіб оплати ще не налаштований у Pay Box."
            )

    def open_pro_checkout(self):
        url = (self.project_offer or {}).get("checkout_url", "")
        if url:
            open_ad(url)
        else:
            messagebox.showinfo(
                "Network Shared PRO",
                "Freemius Checkout не налаштований у UA Project Manager → Pay Box."
            )

    def open_privat_payment(self):
        offer = self.project_offer or {}
        if not offer.get("privat_enabled"):
            messagebox.showinfo("Network Shared PRO", "Оплата через Приват Конверт не налаштована.")
            return
        identity_mode = str(offer.get("privat_identity") or "email").lower()
        entered = (self.pro_email_var.get() or "").strip()
        email = self.pro_email if "@" in self.pro_email else ""
        if identity_mode == "domain":
            identity = self.pro_domain or (entered if "@" not in entered else "")
            if not identity:
                identity = simpledialog.askstring(
                    tr("Network Shared PRO", "Network Shared PRO"),
                    tr("Вкажіть домен для активації PRO:", "Enter the domain for PRO activation:"),
                    parent=self.root,
                ) or ""
            if not identity or "." not in identity or " " in identity:
                messagebox.showwarning("Network Shared PRO", "Вкажіть коректний домен.")
                return
            email = self.pro_email
        else:
            email = entered if "@" in entered else self.pro_email
            if not email or "." not in email.rsplit("@", 1)[-1]:
                email = simpledialog.askstring(
                    tr("Network Shared PRO", "Network Shared PRO"),
                    tr("Вкажіть email для активації PRO:", "Enter the email for PRO activation:"),
                    parent=self.root,
                ) or ""
            if "@" not in email or "." not in email.rsplit("@", 1)[-1]:
                messagebox.showwarning("Network Shared PRO", "Вкажіть коректний email.")
                return
            identity = email
        crimea = ""
        if offer.get("privat_block_russian"):
            confirmed = messagebox.askyesno(
                tr("Перевірка доступу", "Access check"),
                tr("Підтверджуєте, що ви з України?", "Please confirm that you are in Ukraine."),
                parent=self.root,
            )
            if not confirmed:
                messagebox.showwarning("Network Shared PRO", "Оплату не продовжено.")
                return
            crimea = "ukrainian"
        self.offer_price_var.set(tr("Створюємо заявку на оплату...", "Creating payment request..."))
        def worker():
            result = create_privat_payment_request(
                "https://uaserver.pp.ua",
                "network-shared",
                email=email,
                identity=identity,
                crimea=crimea,
            )
            self.root.after(0, lambda data=result: self.show_privat_payment_request(data, email, identity))
        threading.Thread(target=worker, daemon=True).start()

    def show_privat_payment_request(self, result, email, identity):
        if not result or not result.get("ok"):
            message = (result or {}).get("message") or "Не вдалося створити заявку на оплату."
            self.offer_price_var.set(tr("Помилка створення заявки.", "Payment request failed."))
            messagebox.showwarning("Network Shared PRO", message, parent=self.root)
            return
        if email and "@" in email:
            self.pro_email = email
            save_setting("pro_email", email)
        if identity and "@" not in identity:
            self.pro_domain = identity
            save_setting("pro_domain", identity)
            self.pro_email_var.set(identity)
        comment = str(result.get("comment") or "")
        if comment:
            try:
                self.root.clipboard_clear()
                self.root.clipboard_append(comment)
            except Exception:
                pass
        lines = [
            str(result.get("notice") or "Заявку створено. Після підтвердження платежу перевірте PRO."),
            "",
            tr("Одержувач:", "Payee:") + " " + str(result.get("payee") or ""),
            tr("Реквізити:", "Payment details:") + " " + str(result.get("details") or ""),
            tr("Коментар (скопійовано):", "Payment comment (copied):") + " " + comment,
            tr("Термін:", "Term:") + " " + str(result.get("term_label") or ""),
        ]
        messagebox.showinfo("Privat Konvert", "\n".join(lines), parent=self.root)
        open_ad(str(result.get("payment_url") or ""))

    def load_ad_banner(self):
        def worker():
            ad = fetch_project_ad("https://uaserver.pp.ua", "network-shared")
            image_bytes = None
            if ad and ad.get("image_url"):
                try:
                    response = requests.get(ad["image_url"], timeout=6)
                    response.raise_for_status()
                    image_bytes = response.content
                except Exception:
                    image_bytes = None
            if ad:
                self.root.after(0, lambda a=ad, data=image_bytes: self.show_ad_banner(a, data))
        threading.Thread(target=worker, daemon=True).start()

    def show_ad_banner(self, ad, image_bytes=None):
        self.ad_label.config(text="РЕКЛАМА  •  " + ad["title"] + "   —   Відкрити")
        self.ad_label.bind("<Button-1>", lambda _e, url=ad["click_url"]: open_ad(url))
        if image_bytes:
            try:
                from io import BytesIO
                from PIL import Image, ImageTk
                image = Image.open(BytesIO(image_bytes)).convert("RGB")
                image.thumbnail((700, 90))
                self.ad_photo = ImageTk.PhotoImage(image)
                self.ad_image_label.config(image=self.ad_photo)
                self.ad_image_label.bind("<Button-1>", lambda _e, url=ad["click_url"]: open_ad(url))
            except Exception:
                pass
        self.ad_frame.pack(fill="x", padx=16, pady=(4, 8))

    def register_device(self):
        if not hasattr(self, "discovery"):
            return
        if not self._registration_lock.acquire(False):
            return
        device_id = self.discovery.device_id
        group_id = self.discovery.group_id
        email = self.pro_email
        domain = self.pro_domain

        def worker():
            try:
                result = register_network_device(
                    "https://uaserver.pp.ua",
                    "network-shared",
                    device_id,
                    group_id,
                    device_name=socket.gethostname(),
                    app_version=APP_VERSION,
                    email=email,
                    domain=domain,
                )
            except Exception as exc:
                result = {"success": False, "unavailable": True, "message": str(exc)}
            finally:
                self._registration_lock.release()
            try:
                self.root.after(
                    0,
                    lambda data=result, sent_group=group_id:
                        self._apply_device_registration(data, sent_group)
                )
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _apply_device_registration(self, result, sent_group):
        if sent_group != self.discovery.group_id:
            self.register_device()
            return
        self.device_registration_checked = True
        if result and result.get("success"):
            self.is_pro = bool(result.get("premium"))
            allowed = bool(result.get("allowed", True))
            self.device_count = int(result.get("device_count") or 1)
            self.device_limit_blocked = not allowed and not self.is_pro
            if self.device_limit_blocked:
                message = result.get("message") or tr(
                    "У FREE доступні лише два комп’ютери. Активуйте PRO для третього.",
                    "FREE supports two computers. Activate PRO to add a third."
                )
                if not self._device_limit_warning_shown:
                    self._device_limit_warning_shown = True
                    messagebox.showwarning("Network Shared PRO", message, parent=self.root)
                if hasattr(self, "status_var"):
                    self.status_var.set(tr("Ліміт FREE: потрібен PRO для цього пристрою.", "FREE device limit reached; PRO is required."))
                if self.is_running:
                    self.stop_server()
            else:
                self._device_limit_warning_shown = False
        else:
            # If the website or the registration endpoint is unavailable,
            # retain the local-network limit as a safe offline fallback.
            self.device_limit_blocked = False

        if self._pending_start_server:
            self._pending_start_server = False
            if not self.device_limit_blocked:
                self.start_server()
            elif hasattr(self, "status_var"):
                self.status_var.set(tr("Спільний доступ не запущено через ліміт FREE.", "Sharing was not started because the FREE limit was reached."))

    def _device_heartbeat(self):
        self.register_device()
        try:
            self.root.after(600000, self._device_heartbeat)
        except Exception:
            pass

    def _discovery_changed(self):
        try:
            self.root.after(0, self.refresh_peers)
        except Exception:
            pass
        manager = getattr(self, "sync_manager", None)
        if manager:
            manager.wake()

    def choose_folder(self):
        folder = filedialog.askdirectory(initialdir=self.shared_folder)
        if folder:
            was_running = self.is_running
            if was_running:
                self.stop_server()
            self.shared_folder = os.path.abspath(folder)
            save_setting("shared_folder", self.shared_folder)
            self.folder_var.set(self.shared_folder)
            if self.phone_portal:
                self.start_phone_portal()
            if was_running:
                self.start_server()

    def toggle_server(self):
        if self.is_running:
            self.stop_server()
        else:
            self.start_server()

    def start_server(self):
        # Local LAN sharing must not wait for remote licensing checks.
        if self.device_limit_blocked and not self.is_pro:
            messagebox.showwarning(
                "Network Shared PRO",
                tr("Ліміт FREE — два пристрої. Активуйте PRO для додаткових комп’ютерів.",
                   "FREE is limited to two devices. Activate PRO for additional computers."),
                parent=self.root,
            )
            return
        if not os.path.isdir(self.shared_folder):
            try:
                os.makedirs(self.shared_folder, exist_ok=True)
            except OSError as exc:
                messagebox.showerror("Network Shared", f"Не вдалося відкрити папку:\n{exc}")
                return

        if self.pc_auth_var.get() and not self.share_password:
            self.change_pc_auth()
            if not self.share_password:
                return

        try:
            # Start with the preferred port, then automatically try the next
            # ports. This avoids conflicts with Apache, Nginx, UAServer, etc.
            last_error = None
            for port in range(HTTP_PORT_DEFAULT, HTTP_PORT_MAX + 1):
                config = {
                    "host": "0.0.0.0",
                    "port": port,
                    "provider_mapping": {"/": {"root": self.shared_folder, "readonly": bool(self.readonly_var.get())}},
                    "http_authenticator": {
                        "accept_basic": False,
                        "accept_digest": bool(self.pc_auth_var.get()),
                        "default_to_digest": bool(self.pc_auth_var.get()),
                    },
                    "simple_dc": {"user_mapping": {"*": (
                        {"network": {"password": self.share_password or "", "roles": ["editor"]}}
                        if self.pc_auth_var.get() else True
                    )}},
                    "dir_browser": {"enable": False},
                    "verbose": 0,
                }
                # Cheroot binds its listening socket inside start().
                # Probe the port with a temporary standard socket instead:
                # cheroot.wsgi.Server does not expose the bind() method used
                # in the previous build.
                probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    probe.bind(("0.0.0.0", port))
                except OSError as bind_error:
                    last_error = bind_error
                    continue
                finally:
                    probe.close()

                self.server = wsgi.Server(
                    (config["host"], config["port"]),
                    self.pairing_gate.middleware(WsgiDAVApp(config))
                )
                self.http_port = port
                break
            else:
                raise OSError(
                    f"Не знайдено вільний порт у діапазоні "
                    f"{HTTP_PORT_DEFAULT}-{HTTP_PORT_MAX}. Остання помилка: {last_error}"
                )

            self.server_thread = threading.Thread(target=self._run_server, daemon=True)
            self.server_thread.start()
            self.is_running = True
            self.discovery.set_sharing(
                True, os.path.basename(self.shared_folder), self.http_port,
                auth_required=bool(self.pc_auth_var.get())
            )
            self.toggle_btn.config(text="⏹  ЗУПИНИТИ СПІЛЬНИЙ ДОСТУП", bg="#c82333")
            self.browse_btn.config(state="disabled")
            self.server_status.set(
                f"Доступ відкрито: http://{get_local_ip()}:{self.http_port}  •  "
                f"Комп'ютер видно іншим учасникам мережі."
            )
            self.status_var.set(f"Очікуємо підключення інших комп'ютерів. Порт: {self.http_port}")
        except Exception as exc:
            self.server = None
            self.is_running = False
            messagebox.showerror(
                "Network Shared — Помилка",
                f"Не вдалося запустити сервер.\n"
                f"Перевірено порти {HTTP_PORT_DEFAULT}-{HTTP_PORT_MAX}.\nДеталі: {exc}"
            )

    def _run_server(self):
        try:
            self.server.start()
        except Exception as exc:
            self.root.after(0, lambda error=exc: self._server_failed(error))

    def _server_failed(self, error):
        self.is_running = False
        self.discovery.set_sharing(False)
        self.server = None
        self.toggle_btn.config(text="▶  ВІДКРИТИ ДОСТУП ДО ПАПКИ", bg="#218838")
        self.browse_btn.config(state="normal")
        self.server_status.set("Спільний доступ зупинено.")
        messagebox.showerror(
            "Network Shared — Помилка",
            f"Не вдалося запустити сервер на порту {getattr(self, 'http_port', HTTP_PORT_DEFAULT)}.\n"
            f"Можливо, порт уже зайнятий. Деталі: {error}"
        )

    def stop_server(self):
        self.discovery.set_sharing(False)
        if self.server:
            try:
                self.server.stop()
            except Exception:
                pass
            self.server = None
        self.server_thread = None
        self.is_running = False
        self.toggle_btn.config(text="▶  ВІДКРИТИ ДОСТУП ДО ПАПКИ", bg="#218838")
        self.browse_btn.config(state="normal")
        self.server_status.set("Спільний доступ зупинено.")
        self.status_var.set("Пошук у локальній мережі продовжується.")

    def refresh_peers(self):
        peers = sorted(self.discovery.get_peers(), key=lambda peer: peer["name"].lower())
        selected_id = None
        selection = self.peer_list.curselection()
        if selection and selection[0] < len(self.peer_ids):
            selected_id = self.peer_ids[selection[0]]

        self.peer_list.delete(0, tk.END)
        self.peer_ids = []
        for peer in peers:
            self.peer_ids.append(peer["id"])
            self.peer_list.insert(
                tk.END,
                (
                    f'●  {peer["name"]}     {peer["ip"]}     '
                    + (
                        f'Папка доступна: {peer["share"]}'
                        if peer.get("sharing")
                        else 'Програма онлайн • спільну папку не відкрито'
                    )
                )
            )
        if selected_id in self.peer_ids:
            index = self.peer_ids.index(selected_id)
            self.peer_list.selection_set(index)
        if not peers:
            if self.discovery.listener_error:
                self.status_var.set("Помилка пошуку: " + self.discovery.listener_error)
            elif self.is_running:
                self.status_var.set("Спільна папка відкрита. Очікуємо інший комп'ютер...")
            else:
                self.status_var.set(tr("Оберіть папку та натисніть «Відкрити доступ до папки».", "Choose a folder and click Start sharing."))
        elif self.status_var.get().startswith("Комп'ютерів поки не знайдено"):
            self.status_var.set(f"Знайдено комп'ютерів: {len(peers)}. Оберіть потрібний і натисніть «Підключитися».")
        self.root.after(1000, self.refresh_peers)

    def connect_selected(self, _event=None):
        if self.device_limit_blocked and not self.is_pro:
            messagebox.showwarning(
                "Network Shared PRO",
                tr("Ліміт FREE — два пристрої. Активуйте PRO для додаткових комп’ютерів.",
                   "FREE is limited to two devices. Activate PRO for additional computers."),
                parent=self.root,
            )
            return
        selection = self.peer_list.curselection()
        if not selection:
            messagebox.showinfo("Network Shared", "Спочатку оберіть комп'ютер зі списку.")
            return
        index = selection[0]
        if index >= len(self.peer_ids):
            return
        peers_now = self.discovery.get_peers()
        peer_id = self.peer_ids[index]
        peer = next((item for item in peers_now if item["id"] == peer_id), None)
        if not peer:
            self.refresh_peers()
            messagebox.showwarning("Network Shared", "Комп'ютер більше не доступний у мережі.")
            return
        if not peer.get("sharing"):
            messagebox.showinfo(
                "Network Shared",
                f'Програма Network Shared запущена на комп’ютері {peer["name"]}, '
                "але спільну папку ще не відкрито. Попросіть користувача натиснути "
                "«Відкрити доступ до папки»."
            )
            return
        RemoteFolderWindow(self.root, peer, self.sync_manager)

    def on_close(self):
        self.root.withdraw()
        self.status_var.set("Network Shared працює у фоні. Натисніть значок у системному треї, щоб відкрити вікно.")


if __name__ == "__main__":
    create_desktop_shortcut()
    root = TkinterDnD.Tk() if TkinterDnD else tk.Tk()
    app = NetworkSharedApp(root)
    if "--background" in sys.argv:
        root.after(1200, root.withdraw)
    root.mainloop()
