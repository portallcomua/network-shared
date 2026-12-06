# Network Shared 2.8.0

Windows application for simple file sharing between PCs on the same private Wi-Fi/Ethernet network, with a separate protected browser for phones.

## What is included

- Select a folder on each PC and start sharing with one click.
- Automatic UDP discovery of other running Network Shared PCs using a persistent device identity, including devices that have not opened a shared folder yet. The list clearly distinguishes online devices from devices currently sharing a folder; only active shares can be opened.
- PC-to-PC password is optional. It can be enabled in Access settings; when disabled, WebDAV sharing uses anonymous access on the trusted private LAN.
- Phone/Smart TV access is a separate, password-protected, read-only browser. It is restricted to the selected shared folder and does not expose the rest of the PC. Video and audio files support browser playback and seeking through HTTP range requests; the phone password is stored using Windows DPAPI.
- Remote file manager supports browsing, recursive folder upload/download and drag-and-drop from Windows Explorer. It can mount a share in Windows Explorer through the built-in WebClient service on trusted LANs when Digest authentication is disabled.
- Manual synchronization and saved background two-way sync profiles. Each local sync profile uses its own named folder on the remote PC. Profiles continue working after the remote file window is closed and resume automatically when the app starts and the peer becomes available. Sync runs every 60 seconds while the app is running. Deletions are intentionally not propagated; overwritten versions are retained in `.NetworkShared-Versions`. This is scheduled background sync, not instantaneous real-time mirroring.
- Ukrainian/English selection, automatically detected from Windows UI language on first launch. The choice is saved and applies after restart.
- Windows tray mode and optional autostart. The background sync engine keeps running while the app is minimized to the tray.
- Hidden PowerShell helper processes and firewall rules restricted to Private/Domain networks. Windows may still show a one-time UAC prompt to create firewall rules.
- UA Project Manager 1.2.17 / Pay Box integration: live PRO price, hosted Freemius checkout, Privat Konvert payment requests, and PRO status checks by purchaser email or licensed domain. No Freemius secret or Privat Konvert credentials are stored in the EXE.
- Server-side device registration through Pay Box: two FREE devices per public network address; additional devices require an active PRO entitlement. Device slots expire after 30 days without a heartbeat. The server stores only a salted hash of the public IP, not the raw address.
- Dynamic advertisement banner from UA Project Manager.
- GitHub Releases updater. The updater downloads the EXE release asset and replaces/restarts the installed EXE where Windows permissions allow.

## First start

1. Run the same EXE on both Windows PCs.
2. Select the folder to share on each PC and click Start sharing.
3. Leave the PC password checkbox off for a trusted home LAN, or enable it and set a password.
4. Other running Network Shared PCs appear automatically, even before sharing is enabled. Select the peer and connect to its active shared folder.
5. To access files from a phone or Smart TV, choose Set up phone access, set a password, then open the displayed local IP and port on the device connected to the same Wi-Fi.
6. For background sync, open a peer, add one or more local folders to auto sync, and choose a separate destination folder name for each on the remote PC. Use matching destination names on both PCs when setting up the reverse direction. Different profiles use separate folders to prevent overwrites.
7. To make the setup work after Windows restarts without manual steps, enable both “Start Network Shared with Windows” and “Automatically start sharing this folder”. Saved sync profiles resume when the peer is available.

## Network requirements

- Both PCs and the phone must be on the same private LAN/Wi-Fi.
- Disable guest Wi-Fi/client isolation.
- Windows network profile should be Private or Domain.
- UDP 37020 is used for PC discovery; TCP 8080–8099 for PC WebDAV; TCP 8100–8110 for phone browser access.
- Do not forward these ports to the Internet. The phone portal uses HTTP on the local LAN; use it only on a trusted network.

## PRO configuration

Install UA Project Manager 1.2.17 or newer. Create or update the `network-shared` license service in UA Project Manager → Pay Box. Configure Freemius Product ID, Plan ID, Secret Key, API token, and hosted checkout URL in the plugin; configure Privat Konvert there if that payment method is enabled. These secrets remain on the WordPress server.

The app checks PRO by purchaser email or licensed domain and registers its stable device ID with `/wp-json/upb/v1/device/register`. The server enforces two active FREE devices on the same public network address. A third device is denied until an active PRO entitlement is found. Devices inactive for 30 days release their slot. If the Pay Box endpoint is unavailable, the app retains the local-network two-device fallback.

## Build

GitHub Actions validates Python syntax, runs automated tests, builds the Windows onedir application, compiles the Inno Setup installer, and publishes `Network-Shared-Setup.exe` plus a portable ZIP on pushes to `main`. First-time LAN clients must be approved on the host PC.