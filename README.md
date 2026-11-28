# Network Shared 2.4.0

Windows application for protected file sharing and folder synchronization on one private Wi-Fi/Ethernet LAN.

## Included in 2.3.0

- Password-protected WebDAV sharing using HTTP Digest authentication (no anonymous share).
- Share password is stored encrypted for the current Windows user with Windows DPAPI.
- Tray icon: open the window, pause/resume sharing, or exit.
- Optional Windows user autostart; starts hidden in the tray after first-time password setup.
- Network Shared peer discovery by UDP broadcast.
- Additional LAN discovery using the Windows ARP table, bounded private-subnet ping scan, and SSDP multicast responses (many smart TVs/media devices).
- Remote file browser with upload and download.
- Manual folder synchronization modes: `send`, `receive`, and `two-way`.
- Sync does not propagate deletions. When replacing local files in two-way mode, prior local copies are kept in `.NetworkShared-Versions`.
- UA Project Manager ad integration reads the public endpoint `/wp-json/uapm/v1/ad/network-shared`; the banner appears only when the matching UAPM project and active ad block exist.
- FREE/PRO offer panel reads the public Pay Box service endpoint `/wp-json/upb/v1/service?service=network-shared&locale=uk-UA`.
- PRO price and hosted Freemius checkout link are read from UA Project Manager; the Windows app contains no Freemius SDK and receives no Freemius secret/API keys.
- Ukrainian price is displayed in UAH using the NBU exchange-rate conversion performed by UA Project Manager.
- Tray menu includes a separate **Оплатити Network Shared PRO** item.

## First start

1. Install/run the same EXE on each Windows PC that should share folders.
2. On first launch, create the share password (minimum 12 characters). The password is stored with Windows DPAPI for the current Windows account.
3. Select the shared folder and keep sharing enabled.
4. On another PC, select the discovered Network Shared peer, enter the share password, and open its shared folder.
5. To synchronize, open a peer and choose **Синхронізувати папку**. Select a local folder and mode:
   - `send`: local folder is the source; files are sent to the remote share.
   - `receive`: remote share is the source; files are downloaded locally.
   - `two-way`: newer files are copied in either direction; overwritten local versions are backed up.
6. Enable **Запускати Network Shared разом із Windows** to register a hidden startup launch. Closing the window minimizes the app to the tray; use the tray menu to exit.

## Network requirements

- Devices must be on the same private LAN/subnet.
- Router AP/client isolation and guest Wi-Fi must be disabled.
- Windows network profile should be Private or Domain.
- UDP 37020 is used by Network Shared discovery; TCP 8080–8099 by protected WebDAV sharing.
- SSDP discovery uses UDP multicast 239.255.255.250:1900.
- A sleeping device, a host blocking ICMP, or a router filtering multicast/broadcast may not appear in the general device scan.
- General device discovery does not grant file access to phones, TVs, printers or other devices. They must expose a compatible service and require their own credentials/permissions.

## Security notes

- Do not forward Network Shared ports to the Internet.
- Use a trusted private network and a strong unique password.
- Windows DPAPI password storage is tied to the Windows user account on that PC.
- The app firewall rule is restricted to Private/Domain profiles.

## Current scope / not yet enabled

- FREE/PRO device entitlement enforcement is not enabled yet. The application now displays the server-configured FREE/PRO offer and opens the hosted Freemius checkout. The 2-device FREE limit and unlimited PRO entitlement still require server-side device registration/verification before they can be securely enforced.
- Folder sync is user-started, not a continuously running background sync service. It intentionally does not propagate deletions; it is a conservative transfer workflow for testing.
- The UA Project Manager project slug `network-shared` must exist and have an active ad block configured. If it does not, the app hides the ad area.

## Build

GitHub Actions builds the Windows EXE after each push:
Actions → latest successful run → Artifacts → `Network-Shared-Windows`.

Local build:

```bash
python -m pip install -r requirements.txt
python -m py_compile network_shared.py network_features.py
pyinstaller --noconfirm --clean --noconsole --onefile --collect-all wsgidav --collect-all cheroot --collect-all requests --collect-all pystray --collect-all PIL --icon=icon.ico --add-data "icon.ico;." --name Network-Shared network_shared.py
```
