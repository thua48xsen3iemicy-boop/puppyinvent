# Блок для манифеста группы. Заменяет прежние объявления каталогов и сборщика.
if $facts['kernel'] == 'Linux' {
  file { '/etc/facter':
    ensure => directory,
  }

  file { '/etc/facter/facts.d':
    ensure  => directory,
    require => File['/etc/facter'],
  }

  file { '/etc/facter/facts.d/hardware_inventory.sh':
    ensure  => file,
    require => File['/etc/facter/facts.d'],
    owner   => 'root',
    group   => 'root',
    mode    => '0755',
    content => @(COLLECTOR),
#!/usr/bin/python3
import ipaddress
import json
import os
import pwd
import re
import socket
import subprocess
import time
from queue import Empty, Queue
from threading import Thread
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

USB_SYSFS = Path("/sys/bus/usb/devices")
CUPS_PPD = Path("/etc/cups/ppd")
NETWORK_SCHEMES = {"ipp", "ipps", "socket", "lpd", "smb", "http", "https"}
LOCAL_FILESYSTEMS = {"btrfs", "bcachefs", "ext2", "ext3", "ext4", "f2fs", "jfs",
                     "nilfs2", "reiserfs", "tmpfs", "xfs", "zfs"}
USER_CLASSES = {"user", "user-early", "user-light", "user-early-light"}

ENVIRONMENT = os.environ.copy()
ENVIRONMENT.update(PATH="/usr/bin:/usr/sbin:/bin:/sbin", LC_ALL="C")


def run(*arguments):
    return subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          encoding="utf-8", errors="replace", env=ENVIRONMENT, timeout=4)


def command_lines(*arguments):
    try:
        result = run(*arguments)
        return [line for line in result.stdout.splitlines() if line] if result.returncode == 0 else []
    except (OSError, subprocess.TimeoutExpired):
        return []


def read(path):
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def user_fact(account, source):
    return {"login": account.pw_name, "gecos": account.pw_gecos.partition(",")[0].strip(),
            "source": source}


def graphical_user(minimum_uid):
    sessions = command_lines("loginctl", "--no-pager", "--no-legend", "list-sessions")
    ids = [line.split()[0] for line in sessions if line.split()]
    if not ids:
        return {}
    fields = ("Id", "User", "Class", "Type", "Active", "Remote", "Seat", "Service", "TimestampMonotonic")
    properties = ["--property=" + name for name in fields]
    output = command_lines("loginctl", "--no-pager", "--all", *properties,
                           "show-session", "--", *ids)
    # loginctl печатает объект для каждой сессии. Поля идут в порядке D-Bus.
    sessions = [{}]
    for line in output:
        key, separator, value = line.partition("=")
        if not separator:
            continue
        if key in sessions[-1]:
            sessions.append({})
        sessions[-1][key] = value

    candidates = []
    for session in sessions:
        if session.get("Class") not in USER_CLASSES or session.get("Active") != "yes":
            continue
        is_xrdp = session.get("Service") == "xrdp-sesman"
        if session.get("Type") not in {"x11", "wayland"} and not is_xrdp:
            continue
        try:
            uid = int(session["User"])
        except (KeyError, ValueError):
            continue
        if uid < minimum_uid or uid in {0, 65534}:
            continue
        remote = is_xrdp or session.get("Remote") == "yes"
        priority = 0 if remote else 2 if session.get("Seat") else 1
        timestamp = session.get("TimestampMonotonic", "")
        started = int(timestamp) if timestamp.isdecimal() else 0
        candidates.append((priority, started, uid, remote))

    for _, _, uid, remote in sorted(candidates, reverse=True):
        try:
            account = pwd.getpwuid(uid)
        except KeyError:
            continue
        return user_fact(account, "graphical_remote" if remote else "graphical")
    return {}


def newest_local_home(home, minimum_uid):
    mounts = {}
    for line in read(Path("/proc/self/mountinfo")).splitlines():
        options, separator, filesystem = line.partition(" - ")
        if not separator:
            continue
        mountpoint = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), options.split()[4])
        mounts[Path(mountpoint)] = filesystem.split()[0]

    def is_local(path):
        for parent in (path, *path.parents):
            if parent in mounts:
                return mounts[parent] in LOCAL_FILESYSTEMS
        return False

    root = home.resolve()
    if not is_local(root):
        return {}

    candidates = []
    with os.scandir(root) as entries:
        for entry in entries:
            path = root / entry.name
            if not is_local(path):
                continue
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if info.st_uid >= minimum_uid and info.st_uid not in {0, 65534}:
                candidates.append((info.st_mtime_ns, entry.name, info.st_uid))

    for modified, login, uid in sorted(candidates, reverse=True):
        try:
            account = pwd.getpwnam(login)
        except KeyError:
            continue
        if account.pw_uid != uid or Path(account.pw_dir) not in {home / login, root / login}:
            continue
        fact = user_fact(account, "home_mtime")
        fact["home_mtime"] = datetime.fromtimestamp(modified / 10**9, timezone.utc).isoformat(timespec="seconds")
        return fact
    return {}


def workstation_user():
    minimum = re.search(r"^\s*UID_MIN\s+(\d+)", read(Path("/etc/login.defs")), re.M)
    minimum_uid = int(minimum[1]) if minimum else 1000
    try:
        return graphical_user(minimum_uid) or newest_local_home(Path("/home"), minimum_uid)
    except (OSError, RuntimeError):
        return {}


def usb_printers():
    interfaces = USB_SYSFS.glob("*:*")
    devices = set()
    for interface in interfaces:
        if read(interface / "bInterfaceClass").lower() == "07":
            devices.add(interface.name.split(":", 1)[0])

    printers = []
    for name in sorted(devices):
        device = USB_SYSFS / name
        manufacturer = read(device / "manufacturer")
        product = read(device / "product")
        label = product
        if manufacturer and not product.casefold().startswith(manufacturer.casefold()):
            label = " ".join(filter(None, (manufacturer, product)))
        if not label:
            identifiers = ":".join(filter(None, (read(device / "idVendor"), read(device / "idProduct"))))
            label = "USB " + (identifiers or name)
        printers.append(label)
    return printers


def local_host(host):
    if not host:
        return False
    if host.rstrip(".").lower() in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def connection(uri, backend):
    if backend == "usb" or re.match(r"^hp(?:fax)?:/usb/", uri, re.I):
        return "usb"
    if re.match(r"^hp(?:fax)?:/net/", uri, re.I):
        return "network"
    if backend == "dnssd":
        return "discovery"
    if backend in NETWORK_SCHEMES:
        try:
            host = urlsplit(uri).hostname
        except ValueError:
            host = None
        return "local" if local_host(host) else "network"
    if backend in {"serial", "parallel", "bluetooth"}:
        return "local"
    if backend in {"file", "cups-pdf", "pdf"}:
        return "virtual"
    return "unknown"


DEFAULT_PORTS = {"socket": 9100, "ipp": 631, "ipps": 631, "lpd": 515,
                 "http": 80, "https": 443}


def endpoint(uri, backend):
    try:
        parsed = urlsplit(uri)
        if backend in {"hp", "hpfax"}:
            params = dict(parse_qsl(parsed.query))
            host = params.get("ip") or params.get("hostname") or ""
            # HPLIP port=1,2,3 selects a logical JetDirect output.
            port = int(params.get("port", "9100"))
            if 1 <= port <= 3:
                port += 9099
        elif backend in DEFAULT_PORTS:
            path = unquote(parsed.path).lower()
            if re.search(r"/(?:printers|classes|queues)(?:/|$)", path):
                return None
            host = parsed.hostname or ""
            port = parsed.port if parsed.port is not None else DEFAULT_PORTS[backend]
        else:
            return None
        host = host.lower()
        if not host or local_host(host) or not 1 <= port <= 65535:
            return None
        if ":" in host:
            host = str(ipaddress.IPv6Address(host))
        elif not re.fullmatch(r"[\w.-]+", host):
            return None
        return host, port
    except ValueError:
        return None


def check_services(targets):
    # DNS may outlive the socket timeout. Daemon workers never delay agent exit.
    pending = Queue()
    for target in targets:
        pending.put(target)
    results = {}
    deadline = time.monotonic() + 4

    def worker():
        while time.monotonic() < deadline:
            try:
                target = pending.get_nowait()
            except Empty:
                return
            try:
                with socket.create_connection(target, timeout=1.5):
                    results[target] = True
            except (OSError, ValueError, OverflowError):
                results[target] = False

    workers = []
    for _ in range(min(6, len(targets))):
        thread = Thread(target=worker, daemon=True)
        try:
            thread.start()
        except RuntimeError:
            break
        workers.append(thread)
    for thread in workers:
        thread.join(max(0, deadline - time.monotonic()))
    for target, rows in targets.items():
        reachable = results.get(target)
        for row in rows:
            row["reachable"] = reachable


def printer_model(queue):
    ppd = CUPS_PPD / (queue + ".ppd")
    match = re.search(r'^\*NickName:\s*"([^"\r\n]+)"', read(ppd), re.M)
    return (match.group(1), "ppd") if match else ("", "")


def cups_queues():
    server = "/run/cups/cups.sock" if Path("/run/cups/cups.sock").is_socket() else "localhost"
    try:
        result = run("lpstat", "-h", server, "-v")
    except FileNotFoundError:
        return "missing_lpstat", []
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable", []

    if result.returncode != 0:
        status = "ok" if "No destinations added" in result.stderr else "unavailable"
        return status, []

    queues = []
    targets = {}
    for line in result.stdout.splitlines():
        match = re.fullmatch(r"device for ([^/\s]+):\s*(\S.*)", line)
        if not match:
            continue
        queue, uri = match.groups()
        backend = uri.partition(":")[0].lower() if ":" in uri else ""
        link = connection(uri, backend)
        if link == "usb":
            continue  # Physical devices are reported separately by usb_printers().
        model, source = printer_model(queue)
        queues.append({"queue": queue, "backend": backend, "connection": link,
                       "model": model, "model_source": source})
        if link in {"network", "discovery"}:
            row = queues[-1]
            row.update(host=None, port=None, reachable=None)
            target = endpoint(uri, backend)
            if target:
                row["host"], row["port"] = target
                targets.setdefault(target, []).append(row)
    check_services(targets)
    return "ok", queues


def monitor_model(data):
    data = data[:128]
    model = "Unknown"
    generic = {"VGA", "HDMI", "HDMI1", "HDMI2", "DP", "DISPLAYPORT", "DVI",
               "MONITOR", "LCD", "LCD MONITOR", "DIGITAL", "ANALOG", "DEFAULT", "UNKNOWN"}
    if (len(data) == 128 and data[:8] == bytes.fromhex("00ffffffffffff00")
            and sum(data) % 256 == 0):
        code = int.from_bytes(data[8:10], "big")
        vendor = "".join(chr(64 + ((code >> shift) & 31)) for shift in (10, 5, 0))
        product = int.from_bytes(data[10:12], "little")
        model = f"{vendor}-{product:04X}"
        for i in range(54, 126, 18):
            if data[i:i+5] != bytes.fromhex("000000fc00"):
                continue
            name = data[i+5:i+18].split(b"\n")[0].strip(b" \x00").decode("ascii", "replace")
            if not name:
                continue
            if name.upper() not in generic:
                model = name
            elif data[21] and data[22]:
                diagonal = (data[21] ** 2 + data[22] ** 2) ** 0.5 / 2.54
                model += f' {diagonal:.1f}"'
            break
    return model


def xrandr_monitors():
    env = dict(ENVIRONMENT, DISPLAY=":0", XAUTHORITY="/var/run/lightdm/root/:0")
    try:
        result = subprocess.run(["xrandr", "--props"], env=env, timeout=4,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if result.returncode:
        return {}

    outputs = {}
    port = None
    reading = False
    for line in result.stdout.splitlines():
        if line and not line[0].isspace():
            match = re.match(r"(\S+)\s+connected\b", line)
            port = match[1] if match else None
            reading = False
            if port:
                outputs[port] = "Unknown"
        elif port and line.strip() == "EDID:":
            reading = True
            block = bytearray()
        elif reading:
            if not re.fullmatch(r"[0-9a-fA-F]{32}", line.strip()):
                reading = False
                continue
            block.extend(bytes.fromhex(line))
            if len(block) == 128:
                outputs[port] = monitor_model(bytes(block))
                reading = False
    return outputs


def connector_type(port):
    return re.sub(r"-\d+$", "", port).replace("HDMI-A", "HDMI")


def monitors(root=Path("/sys/class/drm")):
    screens = []
    for path in sorted(root.glob("card*-*/status")):
        if read(path) != "connected":
            continue
        port = re.sub(r"^card\d+-", "", path.parent.name)
        try:
            data = (path.parent / "edid").read_bytes()
        except OSError:
            data = b""
        screens.append((port, monitor_model(data)))

    if not screens:
        screens = list(xrandr_monitors().items())
    elif any(model == "Unknown" for _, model in screens):
        outputs = xrandr_monitors()
        # NVIDIA может называть DVI-D-1 и HDMI-A-1 как DVI-D-0 и HDMI-0.
        # При нескольких однотипных выходах не угадываем порядок портов.
        missing = {connector_type(p) for p, model in screens if model == "Unknown"}
        for kind in missing:
            indices = [i for i, (p, _) in enumerate(screens) if connector_type(p) == kind]
            candidates = [p for p in outputs if connector_type(p) == kind]
            if len(indices) != len(candidates):
                continue
            ports = [screens[i][0] for i in indices]
            if sorted(ports) == sorted(candidates):
                for i in indices:
                    port, model = screens[i]
                    if model == "Unknown":
                        screens[i] = (port, outputs[port])
            elif len(indices) == 1:
                screens[indices[0]] = (ports[0], outputs[candidates[0]])
            elif (all(screens[i][1] == "Unknown" for i in indices)
                  and all(outputs[p] != "Unknown" for p in candidates)):
                # Используем имена XRandR вместе с моделями, без привязки к номерам DRM.
                for i, port in zip(indices, candidates):
                    screens[i] = (port, outputs[port])

    return [f"{model} [{port}]" for port, model in screens]


status, printers = cups_queues()
gpu = [line for line in command_lines("lspci", "-nn")
       if re.search(r" (?:VGA compatible controller|3D controller|Display controller) \[", line)]
print(json.dumps({"hardware_inventory": {
    "monitors": monitors(),
    "gpu": gpu, "usb": command_lines("lsusb"), "usb_printers": usb_printers(),
    "cups_status": status, "printers": printers,
}, "workstation_user": workstation_user()}))
COLLECTOR
  }
}
