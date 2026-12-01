"""Validated UDP discovery message parsing for Network Shared."""
import ipaddress
import time
from uuid import UUID


def normalize_discovery_peer(data, address, own_id, now=None):
    """Return a safe peer record, including peers that have not opened a share."""
    if not isinstance(data, dict) or data.get("app") != "network-shared":
        return None

    peer_id = data.get("id")
    if not isinstance(peer_id, str):
        return None
    peer_id = peer_id.strip()
    if not peer_id or len(peer_id) > 128 or peer_id == own_id:
        return None

    try:
        source_ip = str(ipaddress.ip_address(address[0]))
    except (ValueError, TypeError, IndexError):
        return None

    port = data.get("port", 8080)
    if isinstance(port, bool):
        return None
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    if not 8080 <= port <= 8099:
        return None

    sharing = data.get("sharing") is True
    name = data.get("name")
    if not isinstance(name, str) or not name.strip():
        name = source_ip
    name = name.strip()[:80]

    share = data.get("share")
    if not isinstance(share, str):
        share = ""
    share = share.strip()[:120] if sharing else ""

    version = data.get("version")
    if not isinstance(version, str):
        version = ""
    version = version[:32]

    group_id = data.get("group_id")
    try:
        group_id = str(UUID(str(group_id)))
    except (ValueError, TypeError, AttributeError):
        group_id = ""

    return {
        "id": peer_id,
        "group_id": group_id,
        "name": name,
        "ip": source_ip,
        "port": port,
        "share": share or ("Спільна папка" if sharing else ""),
        "sharing": sharing,
        "auth_required": data.get("auth_required") is True,
        "version": version,
        "last_seen": float(time.time() if now is None else now),
    }
