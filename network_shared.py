import os
import sys
import json
import time
import uuid
import socket
import threading
import subprocess
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog
from urllib.parse import quote, unquote, urlparse
from xml.etree import ElementTree as ET

import requests
from requests.auth import HTTPDigestAuth
from network_features import TrayController, discover_lan_devices, enable_autostart, fetch_project_ad, fetch_project_offer, open_ad, sync_webdav_folder, load_share_password, save_share_password
from wsgidav.wsgidav_app import WsgiDAVApp
from cheroot import wsgi


APP_VERSION = "2.4.0"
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
    """Повертає адресу активного мережевого інтерфейсу без доступу до Інтернету."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                ip = item[4][0]
                if not ip.startswith("127."):
                    return ip
        except OSError:
            pass
        return "127.0.0.1"
    finally:
        sock.close()



def ensure_firewall_rules():
    """Create inbound firewall rules after one Windows UAC approval."""
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return
    ps = (
        "$rules=@(@{Name='Network Shared UDP';Protocol='UDP';Port='37020'},"
        "@{Name='Network Shared TCP';Protocol='TCP';Port='8080-8099'});"
        "foreach($r in $rules){if(-not (Get-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue)){"
        "New-NetFirewallRule -DisplayName $r.Name -Direction Inbound -Action Allow "
        "-Protocol $r.Protocol -LocalPort $r.Port -Profile Private,Domain | Out-Null}}"
    )
    try:
        import base64
        encoded = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
        outer = "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -EncodedCommand " + encoded + "'"
        subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", outer],
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        pass


class NetworkDiscovery:
    """UDP broadcast discovery: every running app listens; servers announce themselves."""

    def __init__(self, on_change=None):
        self.device_id = str(uuid.uuid4())
        self.hostname = socket.gethostname()
        self.on_change = on_change
        self.peers = {}
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.sharing = False
        self.share_name = ""
        self.http_port = HTTP_PORT_DEFAULT
        self.listener_thread = None
        self.beacon_thread = None
        self.listener_error = ""

    def start(self):
        self.listener_thread = threading.Thread(target=self._listen, daemon=True)
        self.listener_thread.start()
        self.beacon_thread = threading.Thread(target=self._beacon, daemon=True)
        self.beacon_thread.start()

    def set_sharing(self, enabled, share_name="", http_port=None):
        self.sharing = bool(enabled)
        self.share_name = share_name if enabled else ""
        if http_port is not None:
            self.http_port = int(http_port)
        self._broadcast()

    def stop(self):
        self.stop_event.set()
        self.sharing = False

    def _payload(self):
        return {
            "app": "network-shared",
            "version": APP_VERSION,
            "id": self.device_id,
            "name": self.hostname,
            "ip": get_local_ip(),
            "port": self.http_port,
            "sharing": self.sharing,
            "share": self.share_name,
            "time": int(time.time()),
        }

    def _broadcast(self):
        if not self.sharing:
            return
        data = json.dumps(self._payload(), ensure_ascii=False).encode("utf-8")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.sendto(data, ("255.255.255.255", DISCOVERY_PORT))
        except OSError:
            pass
        finally:
            sock.close()

    def _beacon(self):
        while not self.stop_event.is_set():
            if self.sharing:
                self._broadcast()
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
                    if data.get("app") != "network-shared":
                        continue
                    if data.get("id") == self.device_id or not data.get("sharing"):
                        continue
                    peer = {
                        "id": str(data.get("id", "")),
                        "name": str(data.get("name") or address[0]),
                        "ip": address[0],
                        "port": int(data.get("port", HTTP_PORT_DEFAULT)),
                        "share": str(data.get("share") or "Спільна папка"),
                        "version": str(data.get("version") or ""),
                        "last_seen": time.time(),
                    }
                    if not peer["id"]:
                        continue
                    with self.lock:
                        self.peers[peer["id"]] = peer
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

    def __init__(self, parent, peer):
        self.peer = peer
        self.current_path = ""
        password = simpledialog.askstring("Network Shared — Захищене підключення", f'Введіть пароль спільної папки комп\'ютера {peer["name"]}:', parent=parent, show="*")
        if not password:
            return
        self.auth = HTTPDigestAuth("network", password)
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

        buttons = tk.Frame(self.window)
        buttons.pack(fill="x", padx=12, pady=10)
        tk.Button(buttons, text="← Назад", command=self.go_up).pack(side="left")
        tk.Button(buttons, text="Оновити", command=self.refresh).pack(side="left", padx=5)
        tk.Button(buttons, text="Завантажити файл на ПК", command=self.upload).pack(side="left", padx=5)
        tk.Button(buttons, text="Зберегти на комп'ютер", command=self.download).pack(side="left", padx=5)
        tk.Button(buttons, text="Синхронізувати папку", command=self.sync_folder).pack(side="right")
        self.status_var = tk.StringVar(value="Підключення...")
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
        try:
            response = requests.request(
                "PROPFIND", self._url(),
                headers={"Depth": "1"},
                data='<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/><d:getlastmodified/></d:prop></d:propfind>',
                auth=self.auth,
                timeout=6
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
                size_text = item.findtext(".//{DAV:}getcontentlength", "0")
                try:
                    size = int(size_text or 0)
                except ValueError:
                    size = 0
                entries.append({"name": name, "is_dir": is_dir, "size": size})
            entries.sort(key=lambda x: (not x["is_dir"], x["name"].lower()))
            self.entries = entries
            self.listbox.delete(0, tk.END)
            for entry in entries:
                prefix = "📁 " if entry["is_dir"] else "📄 "
                suffix = "" if entry["is_dir"] else f'  ({self._format_size(entry["size"])})'
                self.listbox.insert(tk.END, prefix + entry["name"] + suffix)
            self.path_var.set("/" + self.current_path if self.current_path else "/")
            self.status_var.set(f"Елементів: {len(entries)}")
        except Exception as exc:
            self.status_var.set(f"Помилка підключення: {exc}")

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
            self.download()

    def go_up(self):
        if self.current_path:
            self.current_path = self.current_path.rsplit("/", 1)[0] if "/" in self.current_path else ""
            self.refresh()

    def upload(self):
        local_path = filedialog.askopenfilename(parent=self.window, title="Оберіть файл для передавання")
        if not local_path:
            return
        name = os.path.basename(local_path)
        remote_path = "/".join(filter(None, [self.current_path, name]))
        try:
            with open(local_path, "rb") as file_obj:
                response = requests.put(self._url(remote_path), data=file_obj, auth=self.auth, timeout=120)
            response.raise_for_status()
            self.status_var.set(f"Передано: {name}")
            self.refresh()
        except Exception as exc:
            messagebox.showerror("Network Shared", f"Не вдалося передати файл:\n{exc}", parent=self.window)

    def sync_folder(self):
        local_folder = filedialog.askdirectory(parent=self.window, title="Оберіть локальну папку для синхронізації")
        if not local_folder:
            return
        choice = simpledialog.askstring(
            "Network Shared — Синхронізація",
            "Режим: send — відправляти з цього ПК; receive — отримувати на цей ПК; two-way — двосторонньо.",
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
        if not entry or entry["is_dir"]:
            messagebox.showinfo("Network Shared", "Оберіть файл, а не папку.", parent=self.window)
            return
        target = filedialog.asksaveasfilename(
            parent=self.window, initialfile=entry["name"],
            title="Зберегти файл на цьому комп'ютері"
        )
        if not target:
            return
        remote_path = "/".join(filter(None, [self.current_path, entry["name"]]))
        try:
            response = requests.get(self._url(remote_path), auth=self.auth, stream=True, timeout=120)
            response.raise_for_status()
            with open(target, "wb") as output:
                for chunk in response.iter_content(1024 * 256):
                    if chunk:
                        output.write(chunk)
            self.status_var.set(f"Збережено: {os.path.basename(target)}")
        except Exception as exc:
            messagebox.showerror("Network Shared", f"Не вдалося завантажити файл:\n{exc}", parent=self.window)


class NetworkSharedApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"Network Shared {APP_VERSION} — Локальна мережа")
        self.root.geometry("760x840")
        self.root.minsize(650, 720)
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
        self.other_devices = []
        self.project_offer = None
        self.tray = TrayController(
            lambda: self.root.after(0, self.show_window),
            lambda: self.root.after(0, self.toggle_server),
            lambda: self.root.after(0, self.exit_app),
            lambda: self.root.after(0, self.open_pro_checkout),
        )
        self.shared_folder = os.path.join(application_dir(), "SharedDisk")
        os.makedirs(self.shared_folder, exist_ok=True)
        ensure_firewall_rules()
        self.discovery = NetworkDiscovery()
        self.discovery.on_change = self._discovery_changed
        self.discovery.start()

        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(700, self.start_server)
        self.root.after(1000, self.refresh_peers)
        self.root.after(1800, self.scan_other_devices)
        self.root.after(2200, self.load_ad_banner)
        self.root.after(2600, self.load_project_offer)
        self.tray.start()

    def _build_ui(self):
        tk.Label(
            self.root, text="NETWORK SHARED",
            font=("Segoe UI", 17, "bold"), fg="#1557a6"
        ).pack(anchor="w", padx=18, pady=(14, 0))
        tk.Label(
            self.root,
            text="Захищений обмін файлами між комп’ютерами в одній локальній мережі.",
            font=("Segoe UI", 9), fg="#555"
        ).pack(anchor="w", padx=20, pady=(0, 12))

        share_box = tk.LabelFrame(self.root, text="  1. Моя спільна папка  ", padx=12, pady=9)
        share_box.pack(fill="x", padx=16, pady=5)
        self.folder_var = tk.StringVar(value=self.shared_folder)
        folder_row = tk.Frame(share_box)
        folder_row.pack(fill="x")
        tk.Entry(folder_row, textvariable=self.folder_var, state="readonly").pack(
            side="left", fill="x", expand=True, ipady=4
        )
        self.browse_btn = tk.Button(folder_row, text="Огляд...", command=self.choose_folder)
        self.browse_btn.pack(side="left", padx=(7, 0))
        self.toggle_btn = tk.Button(
            share_box, text="▶  ВІДКРИТИ ДОСТУП ДО ПАПКИ",
            bg="#218838", fg="white", font=("Segoe UI", 10, "bold"),
            command=self.toggle_server, height=2
        )
        self.toggle_btn.pack(fill="x", pady=(9, 0))
        self.server_status = tk.StringVar(value="Ваш комп'ютер поки не надає спільний доступ.")
        tk.Label(share_box, textvariable=self.server_status, anchor="w", fg="#555").pack(
            fill="x", pady=(6, 0)
        )

        peers_box = tk.LabelFrame(self.root, text="  2. Комп'ютери у вашій Wi-Fi мережі  ", padx=12, pady=9)
        peers_box.pack(fill="both", expand=True, padx=16, pady=9)
        top = tk.Frame(peers_box)
        top.pack(fill="x", pady=(0, 6))
        tk.Label(top, text="Програма автоматично шукає доступні комп'ютери.").pack(side="left")
        tk.Button(top, text="↻ Оновити", command=self.refresh_peers).pack(side="right")
        self.peer_list = tk.Listbox(
            peers_box, font=("Segoe UI", 10), height=8,
            selectmode=tk.SINGLE, activestyle="dotbox"
        )
        self.peer_list.pack(fill="both", expand=True)
        self.peer_list.bind("<Double-Button-1>", self.connect_selected)
        self.peer_ids = []
        self.connect_btn = tk.Button(
            peers_box, text="ПІДКЛЮЧИТИСЯ ДО ОБРАНОГО КОМП'ЮТЕРА",
            bg="#1557a6", fg="white", font=("Segoe UI", 10, "bold"),
            command=self.connect_selected, height=2
        )
        self.connect_btn.pack(fill="x", pady=(8, 0))

        other_box = tk.LabelFrame(self.root, text="  3. Інші пристрої цього Wi-Fi  ", padx=10, pady=6)
        other_box.pack(fill="x", padx=16, pady=(0, 7))
        self.other_list = tk.Listbox(other_box, height=3, font=("Segoe UI", 9), activestyle="dotbox")
        self.other_list.pack(fill="x")
        other_actions = tk.Frame(other_box)
        other_actions.pack(fill="x", pady=(4, 0))
        tk.Button(other_actions, text="Знайти всі пристрої", command=self.scan_other_devices).pack(side="left")
        tk.Button(other_actions, text="Відкрити адресу пристрою", command=self.open_other_device).pack(side="left", padx=6)

        self.autostart_var = tk.BooleanVar(value=False)
        tk.Checkbutton(self.root, text="Запускати Network Shared разом із Windows", variable=self.autostart_var, command=self.set_autostart).pack(anchor="w", padx=20)

        self.offer_frame = tk.LabelFrame(self.root, text="  4. Тариф FREE / PRO  ", padx=10, pady=6)
        self.offer_frame.pack(fill="x", padx=16, pady=(3, 6))
        self.offer_info_var = tk.StringVar(
            value="FREE: до 2 пристроїв без обмеження строку. PRO: необмежена кількість пристроїв."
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

        self.ad_frame = tk.Frame(self.root, bd=1, relief="groove", padx=8, pady=5)
        self.ad_image_label = tk.Label(self.ad_frame, cursor="hand2")
        self.ad_image_label.pack(fill="x")
        self.ad_label = tk.Label(self.ad_frame, text="", fg="#1557a6", cursor="hand2", font=("Segoe UI", 9, "underline"))
        self.ad_label.pack(fill="x")
        self.ad_frame.pack(fill="x", padx=16, pady=(4, 8))
        self.ad_frame.pack_forget()

        self.status_var = tk.StringVar(
            value="Автоматично відкриваємо спільний доступ і шукаємо пристрої Wi-Fi..."
        )
        tk.Label(
            self.root, textvariable=self.status_var, anchor="w",
            fg="#555", wraplength=610, justify="left"
        ).pack(fill="x", padx=20, pady=(0, 12))

    def show_window(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def exit_app(self):
        if self.is_running:
            self.stop_server()
        self.discovery.stop()
        self.tray.stop()
        self.root.destroy()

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

    def scan_other_devices(self):
        def worker():
            try:
                devices = discover_lan_devices(timeout=3.5)
                self.root.after(0, lambda d=devices: self.render_other_devices(d))
            except Exception as exc:
                self.root.after(0, lambda e=exc: self.status_var.set(f"Пошук пристроїв: {e}"))
        threading.Thread(target=worker, daemon=True).start()
        self.status_var.set("Скануємо локальну підмережу. Це може тривати кілька секунд...")
        self.root.after(30000, self.scan_other_devices)

    def render_other_devices(self, devices):
        self.other_devices = devices
        self.other_list.delete(0, tk.END)
        for item in devices:
            self.other_list.insert(tk.END, f"{item['ip']}  |  {item['name']}  |  {item['kind']}")
        if devices:
            self.status_var.set(f"У мережі знайдено пристроїв: {len(devices)}. Не всі пристрої обов'язково підтримують обмін файлами.")
        else:
            self.status_var.set("Пристроїв не знайдено. Перевірте ізоляцію клієнтів на роутері та профіль мережі Windows.")

    def open_other_device(self):
        selected = self.other_list.curselection()
        if not selected or selected[0] >= len(self.other_devices):
            messagebox.showinfo("Network Shared", "Спочатку оберіть пристрій.")
            return
        ip = self.other_devices[selected[0]]["ip"]
        import webbrowser
        webbrowser.open(f"http://{ip}")

    def load_project_offer(self):
        def worker():
            offer = fetch_project_offer(
                "https://uaserver.pp.ua", "network-shared", locale="uk-UA"
            )
            self.root.after(0, lambda data=offer: self.show_project_offer(data))
        threading.Thread(target=worker, daemon=True).start()

    def show_project_offer(self, offer):
        self.project_offer = offer
        if not offer:
            self.offer_price_var.set("Ціна PRO та посилання на оплату ще не отримані. Перевірте налаштування Pay Box у UA Project Manager.")
            self.offer_button.config(state="disabled")
            return
        price = offer.get("price") or "Ціна уточнюється"
        self.offer_price_var.set("Network Shared PRO: " + price)
        if offer.get("checkout_url"):
            self.offer_button.config(state="normal")
        else:
            self.offer_price_var.set("Network Shared PRO: " + price + " • Посилання на оплату ще не налаштоване.")
            self.offer_button.config(state="disabled")

    def open_pro_checkout(self):
        url = (self.project_offer or {}).get("checkout_url", "")
        if url:
            open_ad(url)
        else:
            messagebox.showinfo(
                "Network Shared PRO",
                "Посилання на оплату ще не налаштоване. Додайте Freemius Product ID, Plan ID та Checkout URL у UA Project Manager → Pay Box."
            )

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

    def _discovery_changed(self):
        try:
            self.root.after(0, self.refresh_peers)
        except Exception:
            pass

    def choose_folder(self):
        folder = filedialog.askdirectory(initialdir=self.shared_folder)
        if folder:
            self.shared_folder = os.path.abspath(folder)
            self.folder_var.set(self.shared_folder)

    def toggle_server(self):
        if self.is_running:
            self.stop_server()
        else:
            self.start_server()

    def start_server(self):
        if not os.path.isdir(self.shared_folder):
            try:
                os.makedirs(self.shared_folder, exist_ok=True)
            except OSError as exc:
                messagebox.showerror("Network Shared", f"Не вдалося відкрити папку:\n{exc}")
                return

        if not self.share_password:
            password = simpledialog.askstring("Network Shared — Захист", "Створіть пароль спільної папки (мінімум 12 символів):", parent=self.root, show="*")
            if not password:
                self.status_var.set("Спільний доступ не запущено: пароль не задано.")
                return
            if len(password) < 12:
                messagebox.showwarning("Network Shared", "Пароль має містити щонайменше 12 символів.")
                return
            confirm = simpledialog.askstring("Network Shared — Підтвердження", "Повторіть пароль:", parent=self.root, show="*")
            if password != confirm:
                messagebox.showwarning("Network Shared", "Паролі не збігаються. Спробуйте ще раз.")
                return
            self.share_password = password
            try:
                save_share_password(password)
            except Exception as save_error:
                messagebox.showwarning("Network Shared", f"Пароль працюватиме до завершення сеансу, але його не вдалося зберегти для автозапуску: {save_error}")

        try:
            # Start with the preferred port, then automatically try the next
            # ports. This avoids conflicts with Apache, Nginx, UAServer, etc.
            last_error = None
            for port in range(HTTP_PORT_DEFAULT, HTTP_PORT_MAX + 1):
                config = {
                    "host": "0.0.0.0",
                    "port": port,
                    "provider_mapping": {"/": self.shared_folder},
                    "http_authenticator": {
                        "accept_basic": False,
                        "accept_digest": True,
                        "default_to_digest": True,
                    },
                    "simple_dc": {"user_mapping": {"*": {
                        "network": {"password": self.share_password, "roles": ["editor"]}
                    }}},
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
                    (config["host"], config["port"]), WsgiDAVApp(config)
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
                True, os.path.basename(self.shared_folder), self.http_port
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
            f"Не вдалося запустити сервер на порту {HTTP_PORT}.\n"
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
                f'●  {peer["name"]}     {peer["ip"]}     Папка: {peer["share"]}'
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
                self.status_var.set("Запускаємо спільний доступ...")
        elif self.status_var.get().startswith("Комп'ютерів поки не знайдено"):
            self.status_var.set(f"Знайдено комп'ютерів: {len(peers)}. Оберіть потрібний і натисніть «Підключитися».")
        self.root.after(1000, self.refresh_peers)

    def connect_selected(self, _event=None):
        selection = self.peer_list.curselection()
        if not selection:
            messagebox.showinfo("Network Shared", "Спочатку оберіть комп'ютер зі списку.")
            return
        index = selection[0]
        if index >= len(self.peer_ids):
            return
        peer_id = self.peer_ids[index]
        peer = next((item for item in self.discovery.get_peers() if item["id"] == peer_id), None)
        if not peer:
            self.refresh_peers()
            messagebox.showwarning("Network Shared", "Комп'ютер більше не доступний у мережі.")
            return
        RemoteFolderWindow(self.root, peer)

    def on_close(self):
        self.root.withdraw()
        self.status_var.set("Network Shared працює у фоні. Натисніть значок у системному треї, щоб відкрити вікно.")


if __name__ == "__main__":
    create_desktop_shortcut()
    root = tk.Tk()
    app = NetworkSharedApp(root)
    if "--background" in sys.argv:
        root.after(1200, root.withdraw)
    root.mainloop()
