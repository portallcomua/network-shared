"""Safe recursive WebDAV transfer helpers used by the desktop file manager."""
import os
from pathlib import Path
from urllib.parse import quote, unquote, urlparse
from xml.etree import ElementTree as ET
import requests

PROPFIND_BODY = '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/></d:prop></d:propfind>'


def _url(base, relative=""):
    root = base.rstrip("/") + "/"
    return root + "/".join(quote(part) for part in str(relative).strip("/").split("/") if part)


def upload_tree(local_folder, remote_base, auth=None, remote_subfolder="", progress=None):
    root = Path(local_folder).resolve()
    if not root.is_dir():
        raise ValueError("Оберіть наявну папку.")
    base = remote_base.rstrip("/") + "/"
    prefix = str(remote_subfolder or "").strip("/")
    if prefix:
        response = requests.request("MKCOL", _url(base, prefix) + "/", auth=auth, timeout=30)
        if response.status_code not in (200, 201, 301, 405):
            response.raise_for_status()
        base = _url(base, prefix) + "/"
    count = 0
    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".NetworkShared-Versions", "System Volume Information", "$RECYCLE.BIN")]
        rel_dir = Path(current).relative_to(root).as_posix()
        if rel_dir == ".":
            rel_dir = ""
        if rel_dir:
            response = requests.request("MKCOL", _url(base, rel_dir) + "/", auth=auth, timeout=30)
            if response.status_code not in (200, 201, 301, 405):
                response.raise_for_status()
        for name in files:
            local = Path(current) / name
            rel = "/".join(x for x in (rel_dir, name) if x)
            if progress:
                progress(rel)
            with local.open("rb") as stream:
                response = requests.put(_url(base, rel), data=stream, auth=auth, timeout=(20, 1800))
            response.raise_for_status()
            count += 1
    return count


def download_tree(remote_url, destination, auth=None, progress=None):
    root = Path(destination).resolve()
    root.mkdir(parents=True, exist_ok=True)
    base = remote_url.rstrip("/") + "/"
    queue = [("", root)]
    count = 0
    while queue:
        rel_dir, local_dir = queue.pop(0)
        response = requests.request("PROPFIND", _url(base, rel_dir) + ("/" if rel_dir else ""),
            headers={"Depth": "1"}, data=PROPFIND_BODY, auth=auth, timeout=60)
        response.raise_for_status()
        xml = ET.fromstring(response.content)
        current_path = unquote(urlparse(_url(base, rel_dir)).path).rstrip("/")
        for item in xml.findall(".//{DAV:}response"):
            href = item.findtext("{DAV:}href", "")
            path = unquote(urlparse(href).path).rstrip("/")
            if path == current_path:
                continue
            if not path.startswith(current_path + "/"):
                continue
            name = unquote(path[len(current_path) + 1:])
            if not name or "/" in name or name in (".", ".."):
                continue
            is_dir = item.find(".//{DAV:}resourcetype/{DAV:}collection") is not None
            rel = "/".join(x for x in (rel_dir, name) if x)
            target = local_dir / name
            if is_dir:
                target.mkdir(parents=True, exist_ok=True)
                queue.append((rel, target))
                continue
            if progress:
                progress(rel)
            file_response = requests.get(_url(base, rel), auth=auth, stream=True, timeout=(20, 1800))
            file_response.raise_for_status()
            target.parent.mkdir(parents=True, exist_ok=True)
            temp = target.with_name(target.name + ".networkshared-part")
            with temp.open("wb") as output:
                for chunk in file_response.iter_content(1024 * 1024):
                    if chunk:
                        output.write(chunk)
            os.replace(temp, target)
            count += 1
    return count
