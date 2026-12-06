#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WAN Combiner v2 - combine several internet connections on one Windows PC.

1. Proxy mode
   A local SOCKS5 proxy on 127.0.0.1:1080. Every new connection goes to the
   least-busy healthy line, so browsing / apps spread over all ticked links.
2. Fast download mode
   Paste a file link. The file is split into 4 MB pieces that are downloaded
   over ALL ticked lines at the same time, so a single file gets the
   combined speed (works when the server supports resumable downloads,
   which almost all do).

Lines are health-checked every few seconds; dead ones are skipped
automatically and come back when they recover.

Extra speed only comes from adapters that reach DIFFERENT internet lines.
Two adapters on the same router share that router's one line.

Stdlib only - no pip install needed. Windows only (uses IP_UNICAST_IF).
"""

import socket
import struct
import threading
import ctypes
import ctypes.wintypes as wt
import time
import sys
import os
import re
import ssl
import queue
import http.client
import urllib.parse

try:
    import tkinter as tk
    from tkinter import ttk
except Exception:
    tk = None

# ---------------------------------------------------------------- interfaces
AF_INET = 2
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_SKIP_DNS_SERVER = 0x0008


class SOCKADDR(ctypes.Structure):
    _fields_ = [("sa_family", wt.USHORT), ("sa_data", ctypes.c_ubyte * 14)]


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.POINTER(SOCKADDR)),
                ("iSockaddrLength", ctypes.c_int)]


class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass


IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", wt.ULONG),
    ("Flags", wt.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", SOCKET_ADDRESS),
    ("PrefixOrigin", ctypes.c_int),
    ("SuffixOrigin", ctypes.c_int),
    ("DadState", ctypes.c_int),
    ("ValidLifetime", wt.ULONG),
    ("PreferredLifetime", wt.ULONG),
    ("LeaseLifetime", wt.ULONG),
    ("OnLinkPrefixLength", ctypes.c_ubyte),
]


class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", wt.ULONG),
    ("IfIndex", wt.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", wt.LPWSTR),
    ("Description", wt.LPWSTR),
    ("FriendlyName", wt.LPWSTR),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", wt.DWORD),
    ("Flags", wt.DWORD),
    ("Mtu", wt.DWORD),
    ("IfType", wt.DWORD),
    ("OperStatus", ctypes.c_int),
]


def list_interfaces():
    """Return active IPv4 adapters: [{name, ip, ifindex, up}]."""
    iphlp = ctypes.windll.iphlpapi
    size = wt.ULONG(15000)
    buf = ctypes.create_string_buffer(size.value)
    flags = GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
    ret = iphlp.GetAdaptersAddresses(AF_INET, flags, None, buf, ctypes.byref(size))
    if ret == 111:  # ERROR_BUFFER_OVERFLOW
        buf = ctypes.create_string_buffer(size.value)
        ret = iphlp.GetAdaptersAddresses(AF_INET, flags, None, buf, ctypes.byref(size))
    if ret != 0:
        return []
    out = []
    p = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
    while p:
        a = p.contents
        ua = a.FirstUnicastAddress
        ip = None
        while ua:
            sa = ua.contents.Address.lpSockaddr.contents
            if sa.sa_family == AF_INET:
                ip = socket.inet_ntoa(bytes(sa.sa_data[2:6]))
                break
            ua = ua.contents.Next
        name = a.FriendlyName or a.Description or "adapter"
        desc = a.Description or ""
        up = (a.OperStatus == 1)
        if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
            out.append({"name": name, "ip": ip, "ifindex": a.IfIndex, "up": up,
                        "desc": desc, "type": a.IfType,
                        "virtual": is_virtual(name, desc, a.IfType, ip)})
        p = a.Next
    return out



VIRTUAL_WORDS = ("virtual", "vpn", "wireguard", "clash", "merge", "vethernet", "hyper-v",
                 "vmware", "virtualbox", "loopback", "tailscale", "zerotier", "proton",
                 "hamachi", "npcap", "wintun", "sing-box", "mihomo", "v2ray", "radmin",
                 "bluetooth", "openvpn", "nordlynx", "warp", "pseudo")


CAPTURE_WORDS = ("tun", "tap", "wintun", "wireguard", "vpn", "clash", "mihomo", "sing-box",
                 "v2ray", "merge", "proton", "nordlynx", "warp", "openvpn", "meta")


def captures_traffic(i):
    """A virtual adapter that most likely routes ALL internet traffic through itself."""
    if not i.get("virtual"):
        return False
    text = f"{i.get('name', '')} {i.get('desc', '')}".lower()
    return is_fake_ip(i.get("ip", "")) or any(re.search(rf"\b{w}", text) for w in CAPTURE_WORDS)


def is_virtual(name, desc, iftype, ip):
    """True for VPN/TUN/VM adapters that are not real internet lines."""
    text = f"{name} {desc}".lower()
    if iftype not in (6, 71):            # 6 = Ethernet, 71 = Wi-Fi
        return True
    if ip.startswith(("198.18.", "198.19.")):  # TUN / fake-IP range
        return True
    if re.search(r"\b(tap|tun)\b", text):
        return True
    return any(w in text for w in VIRTUAL_WORDS)


class MIB_IFROW(ctypes.Structure):
    _fields_ = [("wszName", ctypes.c_wchar * 256), ("dwIndex", wt.DWORD),
                ("dwType", wt.DWORD), ("dwMtu", wt.DWORD), ("dwSpeed", wt.DWORD),
                ("dwPhysAddrLen", wt.DWORD), ("bPhysAddr", ctypes.c_ubyte * 8),
                ("dwAdminStatus", wt.DWORD), ("dwOperStatus", wt.DWORD),
                ("dwLastChange", wt.DWORD), ("dwInOctets", wt.DWORD),
                ("dwInUcastPkts", wt.DWORD), ("dwInNUcastPkts", wt.DWORD),
                ("dwInDiscards", wt.DWORD), ("dwInErrors", wt.DWORD),
                ("dwInUnknownProtos", wt.DWORD), ("dwOutOctets", wt.DWORD),
                ("dwOutUcastPkts", wt.DWORD), ("dwOutNUcastPkts", wt.DWORD),
                ("dwOutDiscards", wt.DWORD), ("dwOutErrors", wt.DWORD),
                ("dwOutQLen", wt.DWORD), ("dwDescrLen", wt.DWORD),
                ("bDescr", ctypes.c_ubyte * 256)]


def if_counters(ifindex):
    """Windows' own byte counters for an adapter: (in_bytes, out_bytes, link_bps)."""
    try:
        row = MIB_IFROW()
        row.dwIndex = ifindex
        if ctypes.windll.iphlpapi.GetIfEntry(ctypes.byref(row)) != 0:
            return None
        return row.dwInOctets, row.dwOutOctets, row.dwSpeed
    except Exception:
        return None


def wifi_info():
    """SSID / signal / band for each Wi-Fi adapter, keyed by adapter name."""
    import subprocess
    try:
        out = subprocess.run(["netsh", "wlan", "show", "interfaces"], capture_output=True,
                             text=True, errors="replace", timeout=6,
                             creationflags=0x08000000).stdout
    except Exception:
        return {}
    info, cur = {}, None
    for line in out.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "name":
            cur = info.setdefault(v, {})
        elif cur is not None:
            if k == "ssid":
                cur["ssid"] = v
            elif k == "signal":
                cur["signal"] = v
            elif k == "band":
                cur["band"] = v
            elif k == "state":
                cur["state"] = v
            elif k.startswith("receive rate"):
                cur["rx"] = v
    return info


class WifiError(Exception):
    pass


def _netsh(cmd, timeout=12):
    """Run a netsh command line (string, so quoted names reach netsh as-is)."""
    import subprocess
    r = subprocess.run("netsh " + cmd, capture_output=True, text=True, errors="replace",
                       timeout=timeout, creationflags=0x08000000)
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def _q(name):
    if '"' in name:
        raise WifiError("Names with a double quote (\") are not supported.")
    return name


def router_key(ssid):
    """'mri-1-2.4G' and 'mri-1-5G' -> 'mri-1': same router, different band."""
    k = ssid.strip().lower()
    k2 = re.sub(r"[\s_\-.]*(2\.4\s?g(hz)?|2g|5\s?g(hz)?|6\s?g(hz)?|ext)$", "", k)
    k2 = re.sub(r"[\s_\-.]+$", "", k2)
    return k2 or k


def parse_scan(out):
    """Parse 'netsh wlan show networks mode=bssid'."""
    nets, cur = [], None
    for line in out.splitlines():
        m = re.match(r"^SSID \d+\s*:\s*(.*)$", line.strip())
        if m:
            cur = {"ssid": m.group(1).strip(), "auth": "", "signal": 0, "band": ""}
            if cur["ssid"]:
                nets.append(cur)
            continue
        if cur is None or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "authentication":
            cur["auth"] = v
        elif k == "signal":
            sig = int(re.sub(r"\D", "", v) or 0)
            cur["signal"] = max(cur["signal"], sig)
        elif k == "band" and not cur["band"]:
            cur["band"] = v
        elif k == "channel" and not cur["band"]:
            ch = int(re.sub(r"\D", "", v) or 0)
            cur["band"] = "2.4 GHz" if 0 < ch <= 14 else ("5 GHz" if ch else "")
    best = {}
    for n in nets:  # same SSID seen on several BSSIDs -> keep the strongest
        if n["ssid"] not in best or n["signal"] > best[n["ssid"]]["signal"]:
            best[n["ssid"]] = n
    return sorted(best.values(), key=lambda n: -n["signal"])


def wlan_scan():
    """Ask Windows for a FRESH Wi-Fi scan on every adapter (netsh only shows the
    last cached list, which can be just the connected network)."""
    try:
        w = ctypes.windll.wlanapi
        w.WlanOpenHandle.argtypes = [wt.DWORD, wt.LPVOID, ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.HANDLE)]
        w.WlanEnumInterfaces.argtypes = [wt.HANDLE, wt.LPVOID, ctypes.POINTER(ctypes.c_void_p)]
        w.WlanScan.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        w.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        w.WlanCloseHandle.argtypes = [wt.HANDLE, wt.LPVOID]
    except Exception:
        return False
    h, ver = wt.HANDLE(), wt.DWORD()
    if w.WlanOpenHandle(2, None, ctypes.byref(ver), ctypes.byref(h)) != 0:
        return False
    try:
        plist = ctypes.c_void_p()
        if w.WlanEnumInterfaces(h, None, ctypes.byref(plist)) != 0 or not plist.value:
            return False
        try:
            n = ctypes.c_uint32.from_address(plist.value).value
            for i in range(min(n, 16)):
                # WLAN_INTERFACE_INFO_LIST: 2 DWORDs, then items of 532 bytes (GUID first)
                guid = (ctypes.c_byte * 16).from_address(plist.value + 8 + i * 532)
                w.WlanScan(h, ctypes.byref(guid), None, None, None)
        finally:
            w.WlanFreeMemory(plist)
    finally:
        w.WlanCloseHandle(h, None)
    return True


def wifi_scan(adapter, wait=4.0):
    if wlan_scan():
        time.sleep(wait)  # give the radio time to hear every network
    code, out = _netsh(f'wlan show networks interface="{_q(adapter)}" mode=bssid')
    low = out.lower()
    if "location" in low and ("permission" in low or "services" in low):
        raise WifiError("LOCATION")
    if code != 0 and "ssid" not in low:
        raise WifiError(out.strip()[:200] or "Could not scan for networks.")
    return parse_scan(out)


AUTH_MAP = {"wpa3-personal": ("WPA3SAE", "AES"), "wpa2-personal": ("WPA2PSK", "AES"),
            "wpa-personal": ("WPAPSK", "AES"), "open": ("open", "none")}


def profile_xml(ssid, auth, enc, password):
    from xml.sax.saxutils import escape
    key = "" if auth == "open" else f"""
   <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{escape(password)}</keyMaterial></sharedKey>"""
    return f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
 <name>{escape(ssid)}</name>
 <SSIDConfig><SSID><name>{escape(ssid)}</name></SSID></SSIDConfig>
 <connectionType>ESS</connectionType>
 <connectionMode>auto</connectionMode>
 <MSM><security>
  <authEncryption><authentication>{auth}</authentication><encryption>{enc}</encryption><useOneX>false</useOneX></authEncryption>{key}
 </security></MSM>
</WLANProfile>
"""


def _profile_exists(ssid, adapter):
    code, out = _netsh(f'wlan show profile name="{ssid}" interface="{adapter}"')
    low = out.lower()
    return code == 0 and "not found" not in low and "is not found" not in low


def _wait_connected(adapter, ssid, seconds):
    deadline = time.time() + seconds
    last = ""
    while time.time() < deadline:
        time.sleep(1.2)
        info = wifi_info().get(adapter, {})
        last = info.get("state", "")
        if last.lower() == "connected" and info.get("ssid") == ssid:
            return True, last
    return False, last


def wifi_connect(adapter, net, password, progress=lambda t: None):
    """Connect one Wi-Fi adapter to one network. Raises WifiError on failure.
    A network saved before is backed up and restored if the new password fails."""
    import tempfile
    import shutil
    import glob
    ssid, a = _q(net["ssid"]), _q(adapter)
    cur = wifi_info().get(adapter, {})
    if cur.get("state", "").lower() == "connected" and cur.get("ssid") == net["ssid"]:
        return True  # already there
    authname = net.get("auth", "").lower()
    if "enterprise" in authname or "802.1x" in authname:
        raise WifiError("Work/enterprise networks need Windows Settings to connect.")
    mapping = AUTH_MAP.get(authname, AUTH_MAP["wpa2-personal"])
    is_open = mapping[0] == "open"
    exists = _profile_exists(ssid, a)

    # 1) No new password and a saved profile exists: just use it.
    if not password and not is_open:
        if not exists:
            raise WifiError("Type the Wi-Fi password.")
        progress(f"Connecting {adapter} to {net['ssid']} (saved password)...")
        code, out = _netsh(f'wlan connect name="{ssid}" ssid="{ssid}" interface="{a}"')
        if code != 0:
            raise WifiError(out.strip()[:200] or "Could not start the connection.")
        ok, state = _wait_connected(adapter, net["ssid"], 25)
        if ok:
            return True
        raise WifiError("The saved password didn't work. Type the password and press Connect again.")

    if not is_open and not (8 <= len(password) <= 63):
        raise WifiError("Wi-Fi passwords are 8 to 63 characters long.")

    # 2) Back up an existing profile so a wrong password never loses a working one.
    tmp = tempfile.mkdtemp()
    backup = None
    try:
        if exists:
            _netsh(f'wlan export profile name="{ssid}" folder="{tmp}" interface="{a}" key=clear')
            found = glob.glob(os.path.join(tmp, "*.xml"))
            backup = found[0] if found else None
            _netsh(f'wlan delete profile name="{ssid}" interface="{a}"')

        tries = [mapping] + ([AUTH_MAP["wpa2-personal"]] if mapping[0] == "WPA3SAE" else []) \
            + ([AUTH_MAP["wpa3-personal"]] if mapping[0] == "WPA2PSK" else [])
        last_err = ""
        for auth, enc in tries:
            path = os.path.join(tmp, "new.xml")
            with open(path, "w", encoding="utf-8") as f:
                f.write(profile_xml(net["ssid"], auth, enc, password))
            code, out = _netsh(f'wlan add profile filename="{path}" interface="{a}" user=current')
            os.remove(path)
            if code != 0:
                last_err = out.strip()
                continue
            progress(f"Connecting {adapter} to {net['ssid']}...")
            code, out = _netsh(f'wlan connect name="{ssid}" ssid="{ssid}" interface="{a}"')
            if code == 0:
                ok, state = _wait_connected(adapter, net["ssid"], 22)
                if ok:
                    return True
                last_err = f"Windows reports: {state or 'not connected'}"
            else:
                last_err = out.strip()
            _netsh(f'wlan delete profile name="{ssid}" interface="{a}"')  # remove the failed attempt

        if backup:  # put the old, working profile back
            _netsh(f'wlan add profile filename="{backup}" interface="{a}" user=current')
        msg = "Could not connect - the password is probably wrong, or the network is out of range."
        if last_err:
            msg += f"\n({last_err[:160]})"
        if backup:
            msg += "\nYour previously saved settings for this network were restored."
        raise WifiError(msg)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def fmt_link(bps):
    if not bps:
        return ""
    if bps >= 1e9:
        return f"{bps / 1e9:g} Gbps"
    return f"{bps / 1e6:g} Mbps"


# ---------------------------------------------------------------- stats
class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.by_if = {}

    def ensure(self, idx, name):
        with self.lock:
            if idx not in self.by_if:
                self.by_if[idx] = {"name": name, "sent": 0, "recv": 0,
                                   "active": 0, "conns": 0, "healthy": None, "pubip": None}

    def open(self, idx):
        with self.lock:
            self.by_if[idx]["active"] += 1
            self.by_if[idx]["conns"] += 1

    def close(self, idx):
        with self.lock:
            self.by_if[idx]["active"] -= 1

    def add(self, idx, sent=0, recv=0):
        with self.lock:
            self.by_if[idx]["sent"] += sent
            self.by_if[idx]["recv"] += recv

    def active(self, idx):
        with self.lock:
            return self.by_if[idx]["active"]

    def set_health(self, idx, ok):
        with self.lock:
            self.by_if[idx]["healthy"] = ok

    def set_pubip(self, idx, ip):
        with self.lock:
            if idx in self.by_if:
                self.by_if[idx]["pubip"] = ip

    def healthy(self, idx):
        with self.lock:
            return self.by_if[idx]["healthy"] is not False  # unknown = try it

    def snapshot(self):
        with self.lock:
            return {k: dict(v) for k, v in self.by_if.items()}


# ---------------------------------------------------------------- sockets
IP_UNICAST_IF = 31


def bind_outgoing(sock, iface):
    """Force this socket out of a specific adapter (Windows)."""
    try:
        sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF,
                        socket.htonl(iface["ifindex"]))
    except OSError:
        pass
    try:
        sock.bind((iface["ip"], 0))
    except OSError:
        pass


def is_fake_ip(ip):
    """198.18.0.0/15: addresses VPN/TUN apps hand out instead of real ones."""
    return ip.startswith(("198.18.", "198.19."))


def _dns_query(host):
    import random
    tid = random.randint(0, 65535)
    q = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    for part in host.rstrip(".").split("."):
        b = part.encode("idna")
        q += bytes([len(b)]) + b
    return tid, q + b"\0" + struct.pack("!HH", 1, 1)


def _dns_parse(tid, data):
    rid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
    if rid != tid or flags & 0x000F:
        return []

    def skip(off):
        while True:
            ln = data[off]
            if ln == 0:
                return off + 1
            if ln & 0xC0 == 0xC0:
                return off + 2
            off += 1 + ln
    off = 12
    for _ in range(qd):
        off = skip(off) + 4
    ips = []
    for _ in range(an):
        off = skip(off)
        typ, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if typ == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(data[off:off + 4]))
        off += rdlen
    return ips


_dns_cache = {}
DNS_SERVERS = (("1.1.1.1", 53), ("8.8.8.8", 53))


def resolve_via(iface, host, timeout=2.5):
    """Look up host through this line's own connection (not the system DNS,
    which VPN/TUN apps hijack with fake 198.18.x.x answers)."""
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return host
    if iface.get("virtual"):
        return socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    key = (iface["ifindex"], host.lower())
    hit = _dns_cache.get(key)
    if hit and hit[1] > time.time():
        return hit[0]
    for server in DNS_SERVERS:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            bind_outgoing(s, iface)
            s.settimeout(timeout)
            tid, q = _dns_query(host)
            s.sendto(q, server)
            data, _ = s.recvfrom(4096)
            ips = [ip for ip in _dns_parse(tid, data) if not is_fake_ip(ip)]
            if ips:
                _dns_cache[key] = (ips[0], time.time() + 120)
                return ips[0]
        except Exception:
            continue
        finally:
            s.close()
    addrs = [a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)]
    real = [a for a in addrs if not is_fake_ip(a)]
    if real:
        return real[0]
    raise OSError(f"DNS gives only fake 198.18.x.x addresses for {host} - a VPN/TUN app "
                  "(like net-merge) is taking over the internet. Close it and try again.")


def connect_via(iface, host, port, timeout):
    """Open a TCP connection to host:port through one adapter."""
    addr = (resolve_via(iface, host), port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        bind_outgoing(sock, iface)
        sock.settimeout(timeout)
        sock.connect(addr)
    except Exception:
        sock.close()
        raise
    return sock


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("client closed")
        buf += chunk
    return buf


def relay(src, dst, idx, stats, direction):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
            if direction == "down":
                stats.add(idx, recv=len(data))
            else:
                stats.add(idx, sent=len(data))
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


# ---------------------------------------------------------------- health
class HealthChecker(threading.Thread):
    TARGETS = (("1.1.1.1", 443), ("8.8.8.8", 443))

    def __init__(self, pool_getter, stats, every=8):
        super().__init__(daemon=True)
        self.pool_getter, self.stats, self.every = pool_getter, stats, every
        self.ip_checked = {}

    def probe(self, iface):
        for host, port in self.TARGETS:
            try:
                connect_via(iface, host, port, 3).close()
                self.stats.set_health(iface["ifindex"], True)
                self.public_ip(iface)
                return
            except Exception:
                continue
        self.stats.set_health(iface["ifindex"], False)

    def public_ip(self, iface):
        """Which public address this line uses. Two lines with the same one
        are almost surely the same internet connection."""
        idx = iface["ifindex"]
        if time.time() - self.ip_checked.get(idx, 0) < 60:
            return
        self.ip_checked[idx] = time.time()
        try:
            resp, conn, _ = http_get(iface, "https://www.cloudflare.com/cdn-cgi/trace", timeout=5)
            body = resp.read(4096).decode("utf-8", "replace")
            conn.close()
            m = re.search(r"^ip=(\S+)", body, re.M)
            if m:
                self.stats.set_pubip(idx, m.group(1))
        except Exception:
            pass

    def run(self):
        while True:
            ts = [threading.Thread(target=self.probe, args=(i,), daemon=True)
                  for i in self.pool_getter()]
            [t.start() for t in ts]
            [t.join(8) for t in ts]
            time.sleep(self.every)


class WeightedPicker:
    """Smooth weighted round-robin: a line with weight 6 gets twice the
    connections of a line with weight 3, spread evenly over time.
    Offline lines are skipped automatically."""
    def __init__(self):
        self.cw = {}
        self.lock = threading.Lock()

    def pick(self, pool, stats, exclude=()):
        cands = [i for i in pool if i["ifindex"] not in exclude]
        good = [i for i in cands if stats.healthy(i["ifindex"])] or cands
        if not good:
            return None
        with self.lock:
            total, best = 0, None
            for i in good:
                w = max(1, int(i.get("weight", 1)))
                total += w
                self.cw[i["ifindex"]] = self.cw.get(i["ifindex"], 0) + w
                if best is None or self.cw[i["ifindex"]] > self.cw[best["ifindex"]]:
                    best = i
            self.cw[best["ifindex"]] -= total
            return best


# ---------------------------------------------------------------- proxy
FAIL = b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00"


class Proxy(threading.Thread):
    def __init__(self, pool_getter, stats, host="127.0.0.1", port=1080):
        super().__init__(daemon=True)
        self.pool_getter, self.stats = pool_getter, stats
        self.host, self.port = host, port
        self.picker = WeightedPicker()
        self.srv = None
        self.running = False

    def run(self):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((self.host, self.port))
        self.srv.listen(256)
        self.running = True
        while self.running:
            try:
                client, _ = self.srv.accept()
            except OSError:
                break
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def stop(self):
        self.running = False
        try:
            self.srv.close()
        except Exception:
            pass

    def handle(self, client):
        idx = None
        try:
            client.settimeout(30)
            ver_nm = recv_exact(client, 2)
            if ver_nm[0] != 5:
                client.close(); return
            recv_exact(client, ver_nm[1])
            client.sendall(b"\x05\x00")
            hdr = recv_exact(client, 4)
            if hdr[1] != 1:
                client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                client.close(); return
            atyp = hdr[3]
            if atyp == 1:
                addr = socket.inet_ntoa(recv_exact(client, 4))
            elif atyp == 3:
                ln = recv_exact(client, 1)[0]
                addr = recv_exact(client, ln).decode("ascii", "replace")
            elif atyp == 4:
                recv_exact(client, 16)
                client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                client.close(); return
            else:
                client.close(); return
            port = struct.unpack("!H", recv_exact(client, 2))[0]

            # Try links until one connects (automatic failover).
            pool = self.pool_getter()
            tried, upstream = set(), None
            for _ in range(max(1, len(pool))):
                iface = self.picker.pick(pool, self.stats, tried)
                if iface is None:
                    break
                tried.add(iface["ifindex"])
                self.stats.open(iface["ifindex"])  # reserve while connecting
                try:
                    upstream = connect_via(iface, addr, port, 10)
                    idx = iface["ifindex"]
                    break
                except Exception:
                    self.stats.close(iface["ifindex"])
            if upstream is None:
                client.sendall(FAIL); client.close(); return

            upstream.settimeout(None)
            client.settimeout(None)
            client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            t = threading.Thread(target=relay,
                                 args=(upstream, client, idx, self.stats, "down"),
                                 daemon=True)
            t.start()
            relay(client, upstream, idx, self.stats, "up")
            t.join()
        except Exception:
            try:
                client.sendall(FAIL)
            except Exception:
                pass
        finally:
            if idx is not None:
                self.stats.close(idx)
            try:
                client.close()
            except Exception:
                pass


# ---------------------------------------------------------------- downloader
def http_get(iface, url, headers=None, timeout=20, max_redirects=6):
    """GET through one adapter; follows redirects. Returns (resp, conn, url)."""
    for _ in range(max_redirects + 1):
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https"):
            raise ValueError("Only http:// or https:// links are supported")
        port = u.port or (443 if u.scheme == "https" else 80)
        sock = connect_via(iface, u.hostname, port, timeout)
        if u.scheme == "https":
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=u.hostname)
        conn = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
        conn.sock = sock
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        h = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) WAN-Combiner/2",
             "Accept": "*/*", "Accept-Encoding": "identity"}
        h.update(headers or {})
        conn.request("GET", path, headers=h)
        resp = conn.getresponse()
        if resp.status in (301, 302, 303, 307, 308):
            loc = resp.getheader("Location")
            resp.read(); conn.close()
            if not loc:
                raise IOError("Redirect without a target")
            url = urllib.parse.urljoin(url, loc)
            continue
        return resp, conn, url
    raise IOError("Too many redirects")


def file_name(resp, url):
    cd = resp.getheader("Content-Disposition") or ""
    m = re.search(r"filename\*=UTF-8''([^;]+)", cd, re.I) or re.search(r'filename="?([^";]+)"?', cd, re.I)
    name = urllib.parse.unquote(m.group(1)) if m else \
        urllib.parse.unquote(os.path.basename(urllib.parse.urlsplit(url).path))
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name).strip(" .")
    return name or "download"


def unique_path(folder, name):
    base, ext = os.path.splitext(name)
    path, n = os.path.join(folder, name), 1
    while os.path.exists(path):
        path = os.path.join(folder, f"{base} ({n}){ext}")
        n += 1
    return path


class Downloader(threading.Thread):
    CHUNK = 4 * 1024 * 1024
    PER_LINK = 2      # used to size the pieces
    MAX_PER_LINK = 4  # parallel pieces for the highest-weight line

    def __init__(self, url, folder, pool_getter, stats):
        super().__init__(daemon=True)
        self.url, self.folder = url.strip(), folder
        self.pool_getter, self.stats = pool_getter, stats
        self.lock = threading.Lock()
        self.state, self.error, self.path = "Starting", "", ""
        self.done, self.total = 0, 0
        self.failed = False
        self.cancelled = False

    def add_done(self, n):
        with self.lock:
            self.done += n

    def run(self):
        try:
            self._run()
        except Exception as e:
            self.failed = True
            self.error = str(e) or e.__class__.__name__
            self.state = "Failed"

    def _run(self):
        pool = self.pool_getter()
        links = [i for i in pool if self.stats.healthy(i["ifindex"])] or pool
        if not links:
            raise IOError("Tick at least one line first")
        os.makedirs(self.folder, exist_ok=True)

        # Probe: does the server allow downloading in pieces?
        resp, conn, final = http_get(links[0], self.url, {"Range": "bytes=0-0"})
        name = file_name(resp, final)
        self.path = unique_path(self.folder, name)
        if resp.status == 206:
            m = re.match(r"bytes\s+\d+-\d+/(\d+)", resp.getheader("Content-Range") or "")
            resp.read(); conn.close()
            if not m:
                raise IOError("Server did not report the file size")
            self.total = int(m.group(1))
            self._parallel(links, final)
        elif resp.status == 200:
            cl = resp.getheader("Content-Length")
            self.total = int(cl) if cl and cl.isdigit() else 0
            self.state = "Downloading (server allows one line only)"
            self._single(resp, conn, links[0]["ifindex"])
        else:
            raise IOError(f"Server answered {resp.status} {resp.reason}")
        if not self.failed and not self.cancelled:
            self.state = "Done"

    def _single(self, resp, conn, idx):
        self.stats.open(idx)
        try:
            with open(self.path, "wb") as f:
                while not self.cancelled:
                    data = resp.read(65536)
                    if not data:
                        break
                    f.write(data)
                    self.stats.add(idx, recv=len(data))
                    self.add_done(len(data))
        finally:
            self.stats.close(idx)
            conn.close()

    def _parallel(self, links, url):
        self.state = f"Downloading over {len(links)} line(s)"
        with open(self.path, "wb") as f:
            f.truncate(self.total)
        if self.total == 0:
            return
        # Small enough pieces that every line gets several, big enough to be efficient.
        chunk = self.total // (len(links) * self.PER_LINK * 3) or self.CHUNK
        chunk = max(256 * 1024, min(self.CHUNK, chunk))
        q = queue.Queue()
        for start in range(0, self.total, chunk):
            q.put((start, min(start + chunk, self.total) - 1, 0))

        for _round in range(4):  # extra rounds pick up pieces orphaned by dead lines
            if q.empty() or self.failed or self.cancelled:
                break
            live = [i for i in links if self.stats.healthy(i["ifindex"])] or links
            top = max(int(l.get("weight", 1)) for l in live)
            ws = [threading.Thread(target=self._worker, args=(link, url, q), daemon=True)
                  for link in live
                  for _ in range(max(1, round(self.MAX_PER_LINK * int(link.get("weight", 1)) / top)))]
            [w.start() for w in ws]
            [w.join() for w in ws]
        if not q.empty() and not self.cancelled:
            self.failed = True
            raise IOError(self.error or "Some pieces could not be downloaded")

    def _worker(self, link, url, q):
        idx = link["ifindex"]
        strikes = 0
        with open(self.path, "r+b") as fh:
            while not self.failed and not self.cancelled:
                try:
                    start, end, tries = q.get_nowait()
                except queue.Empty:
                    return
                got = 0
                self.stats.open(idx)
                try:
                    resp, conn, _ = http_get(link, url, {"Range": f"bytes={start}-{end}"})
                    if resp.status != 206:
                        resp.read(0); conn.close()
                        raise IOError(f"Server refused a piece ({resp.status})")
                    fh.seek(start)
                    while not self.cancelled:
                        data = resp.read(65536)
                        if not data:
                            break
                        fh.write(data)
                        got += len(data)
                        self.stats.add(idx, recv=len(data))
                        self.add_done(len(data))
                    conn.close()
                    if start + got <= end and not self.cancelled:
                        raise IOError("connection dropped mid-piece")
                    strikes = 0
                except Exception as e:
                    self.error = str(e)
                    if start + got <= end:
                        if tries >= 8:
                            self.failed = True
                        else:
                            q.put((start + got, end, tries + 1))
                    strikes += 1
                    if strikes >= 3:  # this line keeps failing; let others finish
                        return
                    time.sleep(1)
                finally:
                    self.stats.close(idx)



class SpeedTest(threading.Thread):
    """Download from Cloudflare over every line at once for a few seconds."""
    # Tried in order; if a server refuses a line (rate limit, block), that line moves on.
    URLS = ["https://speed.cloudflare.com/__down?bytes=50000000",
            "https://nbg1-speed.hetzner.com/100MB.bin",
            "https://fsn1-speed.hetzner.com/100MB.bin",
            "https://proof.ovh.net/files/100Mb.dat",
            "http://speedtest.tele2.net/100MB.zip"]
    URL = URLS[0]

    def __init__(self, lines, seconds=8, conns=3, live=False):
        super().__init__(daemon=True)
        self.lines, self.seconds, self.conns, self.live = lines, seconds, conns, live
        self._reported = False
        self.lock = threading.Lock()
        self.bytes = {l["ifindex"]: 0 for l in lines}
        self.errors = {}
        self.url_at = {}
        self.start_t = None
        self.done = False

    def elapsed(self):
        if not self.start_t:
            return 0.0
        return min(self.seconds, time.time() - self.start_t)

    def mbps(self, idx):
        e = self.elapsed()
        with self.lock:
            b = self.bytes.get(idx, 0)
        return b * 8 / e / 1e6 if e > 0.5 else 0.0

    def total(self):
        return sum(self.mbps(i) for i in self.bytes)

    def run(self):
        self.start_t = time.time()
        deadline = self.start_t + self.seconds
        ts = [threading.Thread(target=self._worker, args=(l, deadline), daemon=True)
              for l in self.lines for _ in range(self.conns)]
        [t.start() for t in ts]
        [t.join(self.seconds + 10) for t in ts]
        self.done = True

    def _worker(self, line, deadline):
        idx = line["ifindex"]
        urls = self.URLS if self.URL == self.URLS[0] else [self.URL]
        while time.time() < deadline:
            with self.lock:
                k = self.url_at.get(idx, 0)
            if k >= len(urls):
                return  # every server refused this line
            url = urls[k]
            host = urllib.parse.urlsplit(url).hostname
            got = 0
            try:
                resp, conn, _ = http_get(line, url, timeout=6)
                if resp.status not in (200, 206):
                    conn.close()
                    raise IOError(f"HTTP {resp.status} {resp.reason}")
                while time.time() < deadline:
                    data = resp.read(65536)
                    if not data:
                        break
                    got += len(data)
                    with self.lock:
                        self.bytes[idx] += len(data)
                conn.close()
            except Exception as e:
                self.errors[idx] = f"{host}: {e}"
                if got == 0:
                    with self.lock:  # this server isn't working for this line: try the next one
                        if self.url_at.get(idx, 0) == k:
                            self.url_at[idx] = k + 1
                time.sleep(0.3)


def diagnose_line(line):
    """Step-by-step checks for one line. Returns list of (ok, step, detail)."""
    out = []

    def step(name, fn):
        t0 = time.time()
        try:
            detail = fn()
            out.append((True, name, f"{detail}  ({(time.time() - t0) * 1000:.0f} ms)"))
            return True
        except Exception as e:
            out.append((False, name, str(e) or e.__class__.__name__))
            return False

    def tcp():
        connect_via(line, "1.1.1.1", 443, 4).close()
        return "connected to 1.1.1.1"

    def dns():
        _dns_cache.pop((line["ifindex"], "speed.cloudflare.com"), None)
        return "speed.cloudflare.com = " + resolve_via(line, "speed.cloudflare.com")

    def pub():
        resp, conn, _ = http_get(line, "https://www.cloudflare.com/cdn-cgi/trace", timeout=6)
        body = resp.read(4096).decode("utf-8", "replace")
        conn.close()
        m = re.search(r"^ip=(\S+)", body, re.M)
        loc = re.search(r"^loc=(\S+)", body, re.M)
        return f"public IP {m.group(1) if m else '?'}" + (f" ({loc.group(1)})" if loc else "")

    step("Internet connection", tcp)
    step("Website lookup (DNS)", dns)
    step("Public address", pub)
    for url in SpeedTest.URLS:
        host = urllib.parse.urlsplit(url).hostname

        def dl(url=url):
            t0 = time.time()
            resp, conn, _ = http_get(line, url, {"Range": "bytes=0-1048575"}, timeout=8)
            if resp.status not in (200, 206):
                conn.close()
                raise IOError(f"HTTP {resp.status} {resp.reason}")
            n = 0
            while n < 1048576:
                d = resp.read(65536)
                if not d:
                    break
                n += len(d)
            conn.close()
            sec = max(time.time() - t0, 0.001)
            return f"{n // 1024} KB, ~{n * 8 / sec / 1e6:.1f} Mbps"
        step(f"Test server {host}", dl)
    return out


class DiagnoseWindow:
    def __init__(self, app):
        self.app = app
        top = self.top = tk.Toplevel(app.root)
        top.title("Diagnose lines")
        top.configure(bg=BG)
        top.geometry("760x620")
        top.transient(app.root)
        try:
            top.iconphoto(False, app._logo64)
        except Exception:
            pass
        w = tk.Frame(top, bg=BG)
        w.pack(fill="both", expand=True, padx=20, pady=16)
        tk.Label(w, text="Diagnose lines", bg=BG, fg=FG, font=(F, 15, "bold")).pack(anchor="w")
        tk.Label(w, text="Checks every line step by step. Copy the report and send it if something fails.",
                 bg=BG, fg=MUTED, font=(F, 9)).pack(anchor="w", pady=(2, 10))
        box = card(w)
        box.pack(fill="both", expand=True)
        self.txt = tk.Text(box, bg=CARD, fg=FG, relief="flat", font=("Consolas", 10), wrap="word",
                           highlightthickness=0, padx=12, pady=10)
        self.txt.pack(fill="both", expand=True)
        for tag, col in (("ok", GREEN), ("bad", RED), ("head", CYAN), ("dim", MUTED)):
            self.txt.tag_config(tag, foreground=col)
        br = tk.Frame(w, bg=BG)
        br.pack(fill="x", pady=(10, 0))
        self.status = tk.Label(br, text="Running checks...", bg=BG, fg=CYAN, font=(F, 9, "bold"))
        self.status.pack(side="left")
        Btn(br, "Close", top.destroy, color=CARD_HI, fg=FG).pack(side="right")
        Btn(br, "Copy report", self.copy, color=BLUE).pack(side="right", padx=8)
        self.report = []
        self.lines = [i for i in app.ifaces.values()]
        self.results = {}
        threading.Thread(target=self.run, daemon=True).start()
        self.poll()

    def run(self):
        ts = []
        for line in self.lines:
            th = threading.Thread(target=lambda l=line: self.results.__setitem__(l["ifindex"], diagnose_line(l)),
                                  daemon=True)
            th.start()
            ts.append(th)
        for th in ts:
            th.join(90)
        self.finished = True

    def poll(self):
        if not self.top.winfo_exists():
            return
        if not getattr(self, "finished", False):
            self.status.config(text=f"Running checks... {len(self.results)}/{len(self.lines)} lines done")
            self.top.after(400, self.poll)
            return
        self.txt.delete("1.0", "end")
        rep = [f"WAN Combiner diagnostics  -  {time.strftime('%Y-%m-%d %H:%M')}"]
        self.txt.insert("end", rep[0] + "\n\n", "dim")
        for line in self.lines:
            idx = line["ifindex"]
            on = self.app.vars.get(idx).get() if idx in self.app.vars else False
            head = (f"{line['name']}  -  {line['ip']}  -  "
                    f"{'virtual' if line.get('virtual') else ('Wi-Fi' if line.get('type') == 71 else 'cable')}"
                    f"  -  {'ON' if on else 'off'}")
            wi = self.app.wifi.get(line["name"], {})
            if wi.get("ssid"):
                head += f"  -  {wi['ssid']}"
            self.txt.insert("end", head + "\n", "head")
            rep.append("")
            rep.append(head)
            for ok, name, detail in self.results.get(idx, []):
                mark = "\u2713" if ok else "\u2717"
                self.txt.insert("end", f"  {mark} {name}: ", "ok" if ok else "bad")
                self.txt.insert("end", detail + "\n")
                rep.append(f"  {'OK  ' if ok else 'FAIL'} {name}: {detail}")
            self.txt.insert("end", "\n")
        cap = [i["name"] for i in self.app.ifaces.values() if captures_traffic(i)]
        extra = f"VPN/TUN adapters present: {', '.join(cap) if cap else 'none'}"
        self.txt.insert("end", extra + "\n", "dim")
        rep += ["", extra]
        self.report = rep
        bad = sum(1 for r in self.results.values() for ok, *_ in r if not ok)
        self.status.config(text="All checks passed" if not bad else f"{bad} check(s) failed - press Copy report",
                           fg=GREEN if not bad else AMBER)

    def copy(self):
        if not self.report:
            return
        self.top.clipboard_clear()
        self.top.clipboard_append("\n".join(self.report))
        self.status.config(text="Report copied - paste it in the chat", fg=GREEN)


class Optimizer(threading.Thread):
    """Adjust best: test every line ALONE (its real max), then all together."""
    def __init__(self, lines, solo_seconds=5, together_seconds=6):
        super().__init__(daemon=True)
        self.lines = lines
        self.solo_s, self.tog_s = solo_seconds, together_seconds
        self.solo, self.together, self.errors = {}, {}, {}
        self.current, self.step, self.n = None, "Starting...", 0
        self.done = False
        self._reported = False

    def _measure(self, lines, seconds):
        t = SpeedTest(lines, seconds=seconds, conns=3)
        t.optimizer = True
        self.current = t
        t.run()  # runs in this thread
        self.errors.update(t.errors)
        return {i: t.mbps(i) for i in t.bytes}

    def run(self):
        try:
            for n, line in enumerate(self.lines, 1):
                self.n = n
                self.step = f"{line['name']} ({n}/{len(self.lines)})"
                self.solo.update(self._measure([line], self.solo_s))
            good = [l for l in self.lines if self.solo.get(l["ifindex"], 0) > 0.05]
            if len(good) > 1:
                self.step = "all lines together"
                self.together = self._measure(good, self.tog_s)
        finally:
            self.done = True


# ---------------------------------------------------------------- GUI
def human(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} TB"


_Canvas = tk.Canvas if tk else object
_Label = tk.Label if tk else object

# Palette
BG = "#0d1017"
CARD = "#151a24"
CARD_HI = "#1b2130"
FIELD = "#0f131c"
BORDER = "#252c3c"
FG = "#e9ecf3"
MUTED = "#8b93a7"
DIM = "#5b6376"
GREEN = "#22c55e"
BLUE = "#3b82f6"
CYAN = "#38bdf8"
RED = "#f43f5e"
AMBER = "#f59e0b"
LINE_COLORS = ["#38bdf8", "#a78bfa", "#f472b6", "#fb923c", "#facc15", "#4ade80", "#2dd4bf", "#f87171"]
F = "Segoe UI"


def round_rect(c, x1, y1, x2, y2, r, **kw):
    r = max(0, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
           x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return c.create_polygon(pts, smooth=True, **kw)


def mix(c1, c2, t):
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{int(x + (y - x) * t):02x}" for x, y in zip(a, b))


class Toggle(_Canvas):
    """iOS-style on/off switch bound to a BooleanVar."""
    def __init__(self, parent, var, color, bg):
        super().__init__(parent, width=42, height=24, bg=bg, highlightthickness=0, cursor="hand2")
        self.var, self.color = var, color
        self.bind("<Button-1>", lambda e: self.var.set(not self.var.get()))
        tid = var.trace_add("write", lambda *a: self.draw())
        self.bind("<Destroy>", lambda e: self._untrace(tid))
        self.draw()

    def _untrace(self, tid):
        try:
            self.var.trace_remove("write", tid)
        except Exception:
            pass

    def draw(self):
        self.delete("all")
        on = self.var.get()
        round_rect(self, 1, 2, 41, 22, 10, fill=self.color if on else "#323a4c", outline="")
        x = 30 if on else 12
        self.create_oval(x - 8, 4, x + 8, 20, fill="#ffffff", outline="")


class Btn(_Label):
    """Flat button with hover state."""
    def __init__(self, parent, text, command, color=BLUE, fg="#ffffff", small=False):
        super().__init__(parent, text=text, bg=color, fg=fg, cursor="hand2",
                         font=(F, 9 if small else 10, "bold"),
                         padx=10 if small else 18, pady=4 if small else 8)
        self.color, self.command = color, command
        self.bind("<Enter>", lambda e: self.config(bg=mix(self.color, "#ffffff", 0.15)))
        self.bind("<Leave>", lambda e: self.config(bg=self.color))
        self.bind("<Button-1>", lambda e: self.command())

    def style(self, text=None, color=None):
        if color:
            self.color = color
            self.config(bg=color)
        if text:
            self.config(text=text)


class Bar(_Canvas):
    """Rounded progress / share bar."""
    def __init__(self, parent, width=120, height=8, color=GREEN, bg=CARD):
        super().__init__(parent, width=width, height=height, bg=bg, highlightthickness=0)
        self.color, self.v = color, 0.0
        self.bind("<Configure>", lambda e: self.draw())

    def set(self, v, color=None):
        self.v = max(0.0, min(1.0, v))
        if color:
            self.color = color
        self.draw()

    def draw(self):
        self.delete("all")
        w, h = self.winfo_width(), int(self["height"])
        if w <= 2:
            w = int(self["width"])
        round_rect(self, 0, 0, w, h, h / 2, fill="#232a3a", outline="")
        if self.v > 0.004:
            round_rect(self, 0, 0, max(h, w * self.v), h, h / 2, fill=self.color, outline="")


class Graph(_Canvas):
    """Stacked live download graph: one colored layer per line."""
    POINTS = 90
    NICE = (1, 2, 5, 10, 20, 50, 100, 200, 300, 500, 1000, 2000, 5000, 10000)

    def __init__(self, parent):
        super().__init__(parent, height=120, bg=CARD, highlightthickness=0)
        self.hist, self.colors = [], {}
        self.bind("<Configure>", lambda e: self.draw())

    def push(self, rates, colors):
        self.colors = colors
        self.hist.append(dict(rates))
        self.hist = self.hist[-self.POINTS:]
        self.draw()

    def draw(self):
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 40:
            return
        top, bot, left, right = 10, h - 20, 6, w - 44
        peak = max([sum(p.values()) for p in self.hist] + [0.0]) * 1.15
        ymax = next((v for v in self.NICE if v >= peak), peak) or 1
        for i in range(3):
            v = ymax * i / 2
            y = bot - (bot - top) * i / 2
            self.create_line(left, y, right, y, fill="#1f2534")
            self.create_text(w - 6, y, text=f"{v:g}", fill=DIM, font=(F, 8), anchor="e")
        self.create_text(w - 6, bot + 12, text="Mbps", fill=DIM, font=(F, 8), anchor="e")
        self.create_text(left, bot + 12, text="last 45 seconds", fill=DIM, font=(F, 8), anchor="w")
        n = len(self.hist)
        if n < 2:
            return
        step = (right - left) / (self.POINTS - 1)
        x0 = right - step * (n - 1)
        base = [0.0] * n
        for idx in sorted({k for p in self.hist for k in p}):
            vals = [self.hist[i].get(idx, 0.0) for i in range(n)]
            if max(vals) <= 0:
                continue
            tops = [b + v for b, v in zip(base, vals)]
            yt = [bot - (bot - top) * v / ymax for v in tops]
            yb = [bot - (bot - top) * v / ymax for v in base]
            pts = []
            for i in range(n):
                pts += [x0 + step * i, yt[i]]
            for i in range(n - 1, -1, -1):
                pts += [x0 + step * i, yb[i]]
            col = self.colors.get(idx, CYAN)
            self.create_polygon(pts, fill=mix(col, CARD, 0.6), outline="")
            self.create_line(pts[:2 * n], fill=col, width=2)
            base = tops


class Slider(_Canvas):
    """Weight slider (1-10) bound to an IntVar. Click, drag or scroll."""
    def __init__(self, parent, var, color, bg, lo=1, hi=10, width=200):
        super().__init__(parent, width=width, height=22, bg=bg, highlightthickness=0, cursor="hand2")
        self.var, self.color, self.lo, self.hi = var, color, lo, hi
        self.active = True
        self.bind("<Button-1>", lambda e: self._set(e.x))
        self.bind("<B1-Motion>", lambda e: self._set(e.x))
        self.bind("<MouseWheel>", lambda e: self._nudge(1 if e.delta > 0 else -1))
        self.bind("<Configure>", lambda e: self.draw())
        tid = var.trace_add("write", lambda *a: self.draw())
        self.bind("<Destroy>", lambda e: self._untrace(tid))

    def _untrace(self, tid):
        try:
            self.var.trace_remove("write", tid)
        except Exception:
            pass

    def _nudge(self, d):
        self.var.set(max(self.lo, min(self.hi, self.var.get() + d)))
        return "break"

    def _set(self, x):
        w = max(self.winfo_width(), 40)
        f = (x - 10) / (w - 20)
        v = max(self.lo, min(self.hi, round(self.lo + f * (self.hi - self.lo))))
        if v != self.var.get():
            self.var.set(v)

    def set_active(self, on):
        if on != self.active:
            self.active = on
            self.draw()

    def draw(self):
        self.delete("all")
        w = self.winfo_width()
        if w < 40:
            w = int(self["width"])
        f = (self.var.get() - self.lo) / (self.hi - self.lo)
        x = 10 + f * (w - 20)
        col = self.color if self.active else "#475063"
        round_rect(self, 10, 8, w - 10, 14, 3, fill="#262d3d", outline="")
        round_rect(self, 10, 8, max(16, x), 14, 3, fill=col, outline="")
        for k in range(self.hi - self.lo + 1):
            tx = 10 + k * (w - 20) / (self.hi - self.lo)
            self.create_line(tx, 17, tx, 19, fill="#323a4c")
        self.create_oval(x - 8, 3, x + 8, 19, fill=CARD, outline=col, width=3)


class SplitBar(_Canvas):
    """One bar split into colored segments: how traffic is shared."""
    def __init__(self, parent, bg):
        super().__init__(parent, height=10, bg=bg, highlightthickness=0)
        self.parts = []
        self.bind("<Configure>", lambda e: self.draw())

    def set(self, parts):
        if parts != self.parts:
            self.parts = parts
            self.draw()

    def draw(self):
        self.delete("all")
        w = self.winfo_width()
        if w < 20:
            return
        if not self.parts:
            round_rect(self, 0, 0, w, 10, 5, fill="#262d3d", outline="")
            return
        gap, x = 4, 0.0
        avail = w - gap * (len(self.parts) - 1)
        for pct, col in self.parts:
            seg = avail * pct / 100
            if seg > 1:
                round_rect(self, x, 0, x + seg, 10, 5, fill=col, outline="")
            x += seg + gap


def split_percent(weights):
    """Weights -> whole percentages that add up to exactly 100."""
    tot = sum(weights.values())
    if not tot:
        return {k: 0 for k in weights}
    raw = {k: v * 100 / tot for k, v in weights.items()}
    out = {k: int(v) for k, v in raw.items()}
    left = 100 - sum(out.values())
    for k in sorted(raw, key=lambda k: raw[k] - out[k], reverse=True)[:left]:
        out[k] += 1
    return out


SETTINGS = os.path.join(os.path.expanduser("~"), ".wan_combiner.json")


def load_settings():
    try:
        import json
        with open(SETTINGS, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_settings(data):
    try:
        import json
        with open(SETTINGS, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
    except Exception:
        pass


class Icon(_Canvas):
    """Small Wi-Fi / cable / virtual glyph."""
    def __init__(self, parent, kind, color, bg):
        super().__init__(parent, width=30, height=26, bg=bg, highlightthickness=0)
        self.kind, self.bgc = kind, bg
        self.set(color)

    def set(self, color):
        self.delete("all")
        if self.kind == "wifi":
            for r in (12, 8, 4):
                self.create_arc(15 - r, 21 - r, 15 + r, 21 + r, start=45, extent=90,
                                style="arc", outline=color, width=2)
            self.create_oval(13, 19, 17, 23, fill=color, outline="")
        elif self.kind == "lan":
            round_rect(self, 6, 6, 24, 20, 3, fill="", outline=color, width=2)
            for x in (10, 13.5, 17, 20.5):
                self.create_line(x - 1, 9, x - 1, 13, fill=color, width=2)
            self.create_line(15, 20, 15, 25, fill=color, width=2)
        else:
            round_rect(self, 5, 4, 25, 22, 5, fill="", outline=color, width=2, dash=(3, 2))
            self.create_text(15, 13, text="V", fill=color, font=(F, 9, "bold"))


def card(parent, **kw):
    return tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER, **kw)


class SignalBars(_Canvas):
    def __init__(self, parent, pct, bg):
        super().__init__(parent, width=22, height=16, bg=bg, highlightthickness=0)
        n = 0 if pct <= 0 else min(4, 1 + pct // 25)
        for k in range(4):
            h = 4 + k * 3.5
            self.create_rectangle(2 + k * 5, 15 - h, 5 + k * 5, 15,
                                  fill=GREEN if k < n else "#323a4c", outline="")


class AddWifi:
    """Dialog: pick a Wi-Fi adapter + a network, type password, connect."""
    MAX = 5

    def __init__(self, app):
        self.app = app
        self.top = top = tk.Toplevel(app.root)
        top.title("Add Wi-Fi line")
        top.configure(bg=BG)
        top.geometry("620x800")
        top.minsize(560, 720)
        top.transient(app.root)
        try:
            top.iconphoto(False, app._logo64)
        except Exception:
            pass
        self.adapter, self.net = None, None
        self.info, self.nets = {}, []
        self.busy = False

        w = tk.Frame(top, bg=BG)
        w.pack(fill="both", expand=True, padx=22, pady=18)
        tk.Label(w, text="Add a Wi-Fi line", bg=BG, fg=FG, font=(F, 16, "bold")).pack(anchor="w")
        tk.Label(w, text="Each Wi-Fi adapter joins one network. Plug in USB Wi-Fi adapters to "
                 f"add more lines (up to {self.MAX}).", bg=BG, fg=MUTED, font=(F, 9),
                 wraplength=540, justify="left").pack(anchor="w", pady=(2, 14))

        tk.Label(w, text="1  \u00b7  WI-FI ADAPTER", bg=BG, fg=MUTED, font=(F, 9, "bold")).pack(anchor="w")
        self.ad_frame = tk.Frame(w, bg=BG)
        self.ad_frame.pack(fill="x", pady=(6, 14))

        nh = tk.Frame(w, bg=BG)
        nh.pack(fill="x")
        tk.Label(nh, text="2  \u00b7  NETWORK", bg=BG, fg=MUTED, font=(F, 9, "bold")).pack(side="left")
        Btn(nh, "\u21bb  Scan again", self.scan, color=CARD_HI, fg=FG, small=True).pack(side="right")
        box = card(w)
        box.pack(fill="x", pady=(6, 14))
        self.ncanvas = tk.Canvas(box, bg=CARD, highlightthickness=0, yscrollincrement=20, height=230)
        self.ncanvas.pack(fill="both", expand=True)
        self.net_frame = tk.Frame(self.ncanvas, bg=CARD)
        nwin = self.ncanvas.create_window(0, 0, window=self.net_frame, anchor="nw")
        self.ncanvas.bind("<Configure>", lambda e: self.ncanvas.itemconfig(nwin, width=e.width))
        self.net_frame.bind("<Configure>", lambda e: self.ncanvas.config(
            scrollregion=(0, 0, 0, self.net_frame.winfo_reqheight())))
        self.ncanvas.bind("<Enter>", lambda e: top.bind_all("<MouseWheel>", self._wheel))
        self.ncanvas.bind("<Leave>", lambda e: top.unbind_all("<MouseWheel>"))

        tk.Label(w, text="3  \u00b7  PASSWORD", bg=BG, fg=MUTED, font=(F, 9, "bold")).pack(anchor="w")
        pr = tk.Frame(w, bg=BG)
        pr.pack(fill="x", pady=(6, 10))
        pbox = tk.Frame(pr, bg=FIELD, highlightthickness=1, highlightbackground=BORDER, highlightcolor=BLUE)
        pbox.pack(side="left", fill="x", expand=True)
        self.pw = tk.Entry(pbox, bg=FIELD, fg=FG, insertbackground=FG, relief="flat", show="\u2022",
                           font=(F, 11), highlightthickness=0)
        self.pw.pack(fill="x", padx=8, pady=7)
        self.pw.bind("<Return>", lambda e: self.connect())
        self.show_btn = Btn(pr, "Show", self.toggle_pw, color=CARD_HI, fg=FG, small=True)
        self.show_btn.pack(side="left", padx=(8, 0))

        self.note = tk.Label(w, text="", bg=BG, fg=AMBER, font=(F, 9), wraplength=540, justify="left")
        self.note.pack(anchor="w")
        br = tk.Frame(w, bg=BG)
        br.pack(fill="x", pady=(10, 0))
        self.status = tk.Label(br, text="", bg=BG, fg=MUTED, font=(F, 9, "bold"), wraplength=360,
                               justify="left")
        self.status.pack(side="left")
        Btn(br, "Cancel", top.destroy, color=CARD_HI, fg=FG).pack(side="right")
        self.go = Btn(br, "Connect", self.connect, color=GREEN)
        self.go.pack(side="right", padx=8)
        self.load_adapters()

    # -- background helper: run fn in a thread, then call done(result, error) on the UI thread
    def bg(self, fn, done):
        box = {}

        def work():
            try:
                box["r"] = fn()
            except Exception as e:
                box["e"] = e
        t = threading.Thread(target=work, daemon=True)
        t.start()

        def poll():
            if not self.top.winfo_exists():
                return
            if getattr(self, "_progress", None):
                self.set_status(self._progress, CYAN)
                self._progress = None
            if t.is_alive():
                self.top.after(150, poll)
            else:
                done(box.get("r"), box.get("e"))
        poll()

    def _wheel(self, e):
        self.ncanvas.yview_scroll(int(-e.delta / 120), "units")

    def toggle_pw(self):
        hidden = self.pw.cget("show") != ""
        self.pw.config(show="" if hidden else "\u2022")
        self.show_btn.style("Hide" if hidden else "Show")

    def set_status(self, text, color=MUTED):
        if self.top.winfo_exists():
            self.status.config(text=text, fg=color)

    # -- step 1
    def load_adapters(self):
        self.set_status("Looking for Wi-Fi adapters...")
        self.bg(wifi_info, self._show_adapters)

    def _show_adapters(self, info, err):
        self.info = info or {}
        for c in self.ad_frame.winfo_children():
            c.destroy()
        if not self.info:
            e = card(self.ad_frame)
            e.pack(fill="x")
            tk.Label(e, text="No Wi-Fi adapter found", bg=CARD, fg=FG, font=(F, 10, "bold")).pack(pady=(12, 0))
            tk.Label(e, text="Plug in a USB Wi-Fi adapter, then open this window again.",
                     bg=CARD, fg=MUTED, font=(F, 9)).pack(pady=(0, 12))
            self.set_status("")
            return
        names = sorted(self.info, key=lambda n: (self.info[n].get("state", "").lower() == "connected", n))
        tk.Label(self.ad_frame, text=f"{len(names)} of {self.MAX} Wi-Fi slots in use by adapters",
                 bg=BG, fg=DIM, font=(F, 8)).pack(anchor="w", pady=(0, 4))
        self.ad_rows = {}
        for n in names:
            st = self.info[n]
            conn = st.get("state", "").lower() == "connected" and st.get("ssid")
            r = tk.Frame(self.ad_frame, bg=CARD, highlightthickness=2, highlightbackground=CARD, cursor="hand2")
            r.pack(fill="x", pady=2)
            ic = Icon(r, "wifi", CYAN if conn else MUTED, CARD)
            ic.pack(side="left", padx=(10, 8), pady=3)
            tk.Label(r, text=n, bg=CARD, fg=FG, font=(F, 10, "bold")).pack(side="left")
            tk.Label(r, text=f"connected to {st['ssid']}" if conn else "free - ready for a network",
                     bg=CARD, fg=GREEN if not conn else MUTED, font=(F, 9)).pack(side="right", padx=12)
            for wdg in [r] + list(r.winfo_children()):
                wdg.bind("<Button-1>", lambda e, n=n: self.pick_adapter(n))
            self.ad_rows[n] = r
        free = [n for n in names if not (self.info[n].get("state", "").lower() == "connected")]
        self.pick_adapter(free[0] if free else names[0])

    def pick_adapter(self, name):
        self.adapter = name
        for n, r in self.ad_rows.items():
            r.config(highlightbackground=BLUE if n == name else CARD)
        st = self.info.get(name, {})
        if st.get("state", "").lower() == "connected" and st.get("ssid"):
            self.note.config(text=f"{name} is already on {st['ssid']}. Connecting it to another network "
                                  "moves it there.", fg=AMBER)
        else:
            self.note.config(text="")
        self.scan()

    # -- step 2
    def scan(self):
        if not self.adapter:
            return
        self.set_status(f"Scanning with {self.adapter} - takes a few seconds...", CYAN)
        a = self.adapter
        self.bg(lambda: wifi_scan(a), self._show_nets)

    def _show_nets(self, nets, err):
        for c in self.net_frame.winfo_children():
            c.destroy()
        self.net = None
        if err is not None:
            if str(err) == "LOCATION":
                tk.Label(self.net_frame, text="Windows needs Location turned on to scan Wi-Fi.",
                         bg=CARD, fg=AMBER, font=(F, 10, "bold")).pack(pady=(16, 6))
                Btn(self.net_frame, "Open Location settings",
                    lambda: os.startfile("ms-settings:privacy-location"), color=BLUE, small=True).pack()
            else:
                tk.Label(self.net_frame, text=str(err), bg=CARD, fg=RED, font=(F, 9),
                         wraplength=500).pack(pady=16)
            self.set_status("")
            return
        self.nets = nets or []
        used = {}  # ssid -> adapter using it
        for n, st in self.info.items():
            if st.get("state", "").lower() == "connected" and st.get("ssid"):
                used[st["ssid"]] = n
        self.net_rows = {}
        if not self.nets:
            tk.Label(self.net_frame, text="No networks found. Press Scan again, or type a name below.",
                     bg=CARD, fg=MUTED, font=(F, 9)).pack(pady=16)
        for net in self.nets:
            ssid = net["ssid"]
            r = tk.Frame(self.net_frame, bg=CARD, cursor="hand2", highlightthickness=2,
                         highlightbackground=CARD)
            r.pack(fill="x", padx=6, pady=2)
            SignalBars(r, net["signal"], CARD).pack(side="left", padx=(8, 8), pady=8)
            tk.Label(r, text=ssid, bg=CARD, fg=FG, font=(F, 10, "bold")).pack(side="left")
            locked = net["auth"].lower() != "open"
            meta = f"{net['signal']}%  \u00b7  {net['band'] or '?'}  \u00b7  " + ("secured" if locked else "open")
            tk.Label(r, text=meta, bg=CARD, fg=MUTED, font=(F, 9)).pack(side="right", padx=10)
            tag, col = "", MUTED
            if ssid in used:
                tag, col = f"in use on {used[ssid]}", CYAN
            else:
                twin = [u for u in used if router_key(u) == router_key(ssid)]
                if twin:
                    tag, col = f"same router as {twin[0]}", AMBER
            if tag:
                tk.Label(r, text=f" {tag} ", bg=CARD_HI, fg=col, font=(F, 8, "bold")).pack(side="left", padx=8)
            for wdg in [r] + list(r.winfo_children()):
                wdg.bind("<Button-1>", lambda e, n=net: self.pick_net(n))
            self.net_rows[ssid] = r
        other = tk.Frame(self.net_frame, bg=CARD, cursor="hand2", highlightthickness=2,
                         highlightbackground=CARD)
        other.pack(fill="x", padx=6, pady=(6, 2))
        ol = tk.Label(other, text="\uff0b  Other network... (type its name)", bg=CARD, fg=CYAN,
                      font=(F, 10, "bold"), cursor="hand2")
        ol.pack(side="left", padx=10, pady=8)
        for wdg in (other, ol):
            wdg.bind("<Button-1>", lambda e: self.other_network())
        self.net_rows["\x00other"] = other
        self.set_status(f"{len(self.nets)} network(s) found" if self.nets else "No networks found", 
                        MUTED if self.nets else AMBER)

    def other_network(self):
        r = self.net_rows.get("\x00other")
        for c in list(r.winfo_children()):
            c.destroy()
        tk.Label(r, text="Name:", bg=CARD, fg=MUTED, font=(F, 9)).pack(side="left", padx=(10, 6), pady=6)
        box = tk.Frame(r, bg=FIELD, highlightthickness=1, highlightbackground=BORDER)
        box.pack(side="left", fill="x", expand=True, pady=6)
        e = tk.Entry(box, bg=FIELD, fg=FG, insertbackground=FG, relief="flat", font=(F, 10),
                     highlightthickness=0)
        e.pack(fill="x", padx=6, pady=4)
        e.focus_set()
        self.other_entry = e

        def use(_=None):
            name = e.get().strip()
            if name:
                self.pick_net({"ssid": name, "auth": "WPA2-Personal", "signal": 0, "band": "", "other": True})
                for ssid, row in self.net_rows.items():
                    row.config(highlightbackground=BLUE if ssid == "\x00other" else CARD)
                self.pw.focus_set()
        e.bind("<Return>", use)
        e.bind("<FocusOut>", use)
        Btn(r, "Use", use, color=CARD_HI, fg=FG, small=True).pack(side="left", padx=8)

    def pick_net(self, net):
        self.net = net
        for ssid, r in self.net_rows.items():
            r.config(highlightbackground=BLUE if ssid == net["ssid"] else CARD)
        open_net = net["auth"].lower() == "open"
        self.pw.config(state="disabled" if open_net else "normal")
        used = [st["ssid"] for st in self.info.values() if st.get("ssid") and st.get("state", "").lower() == "connected"]
        twin = [u for u in used if router_key(u) == router_key(net["ssid"]) and u != net["ssid"]]
        if twin:
            self.note.config(fg=AMBER, text=f"{net['ssid']} looks like the other band of {twin[0]} - the same "
                             "router. It becomes its own line in the app, but both share that router's one "
                             "internet connection. It helps only if Wi-Fi signal is your bottleneck.")
        elif "enterprise" in net["auth"].lower():
            self.note.config(fg=RED, text="This is a work/enterprise network - connect it in Windows Settings.")
        else:
            self.note.config(text="")
        if not open_net:
            self.pw.focus_set()

    # -- step 3
    def connect(self):
        if self.busy:
            return
        oe = getattr(self, "other_entry", None)
        if oe is not None and oe.winfo_exists() and oe.get().strip() and (self.net is None or self.net.get("other")):
            self.net = {"ssid": oe.get().strip(), "auth": "WPA2-Personal", "signal": 0, "band": "", "other": True}
        if not self.adapter or not self.net:
            self.set_status("Choose an adapter and a network first.", RED)
            return
        pw = self.pw.get() if self.net["auth"].lower() != "open" else ""
        self.busy = True
        self.go.style("Connecting...", "#475063")
        a, net = self.adapter, self.net
        self.set_status(f"Connecting {a} to {net['ssid']}...", CYAN)

        def done(ok, err):
            self.busy = False
            if not self.top.winfo_exists():
                return
            self.go.style("Connect", GREEN)
            if err is not None:
                self.set_status(str(err), RED)
                return
            self.set_status(f"\u2713  {a} is connected to {net['ssid']}", GREEN)
            self.app.notify(f"\u2713  {a} connected to {net['ssid']} - it appears as a new line", GREEN)
            self.app.last_scan = 0
            self.top.after(1400, self.top.destroy)
        def progress(text):  # called from the worker thread: hand over, the UI loop shows it
            self._progress = text
        self.bg(lambda: wifi_connect(a, net, pw, progress), done)


APP_NAME = "WAN Combiner"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def autostart_command():
    """Command line Windows runs at sign-in (starts hidden near the clock)."""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --tray'
    exe = sys.executable
    pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    if os.path.exists(pyw):
        exe = pyw
    return f'"{exe}" "{os.path.abspath(sys.argv[0])}" --tray'


def autostart_enabled():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, APP_NAME)
            return True
    except Exception:
        return False


def set_autostart(on):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, autostart_command())
        else:
            try:
                winreg.DeleteValue(k, APP_NAME)
            except FileNotFoundError:
                pass


class Tray(threading.Thread):
    """Icon near the clock (Windows notification area), with its own tiny window
    and message loop in this thread. Commands go to the app through a queue."""
    WM_TRAY = 0x0400 + 20

    def __init__(self, ico_path, commands):
        super().__init__(daemon=True)
        self.ico_path, self.commands = ico_path, commands
        self.hwnd = None
        self.ready = threading.Event()
        self.ok = False

    def _api(self):
        u, sh, k = ctypes.windll.user32, ctypes.windll.shell32, ctypes.windll.kernel32
        LRESULT = ctypes.c_ssize_t
        self.WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)
        u.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
        u.DefWindowProcW.restype = LRESULT
        u.CreateWindowExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.c_int, ctypes.c_int,
                                      ctypes.c_int, ctypes.c_int, wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID]
        u.CreateWindowExW.restype = wt.HWND
        u.LoadImageW.argtypes = [wt.HINSTANCE, wt.LPCWSTR, wt.UINT, ctypes.c_int, ctypes.c_int, wt.UINT]
        u.LoadImageW.restype = wt.HANDLE
        u.CreatePopupMenu.restype = wt.HMENU
        u.AppendMenuW.argtypes = [wt.HMENU, wt.UINT, ctypes.c_size_t, wt.LPCWSTR]
        u.TrackPopupMenu.argtypes = [wt.HMENU, wt.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.HWND, wt.LPVOID]
        u.TrackPopupMenu.restype = ctypes.c_int
        u.DestroyMenu.argtypes = [wt.HMENU]
        u.SetForegroundWindow.argtypes = [wt.HWND]
        u.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
        u.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
        u.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
        u.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
        u.DispatchMessageW.restype = LRESULT
        u.RegisterWindowMessageW.argtypes = [wt.LPCWSTR]
        u.RegisterWindowMessageW.restype = wt.UINT
        k.GetModuleHandleW.argtypes = [wt.LPCWSTR]
        k.GetModuleHandleW.restype = wt.HMODULE
        sh.Shell_NotifyIconW.argtypes = [wt.DWORD, wt.LPVOID]
        sh.Shell_NotifyIconW.restype = wt.BOOL

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [("style", wt.UINT), ("lpfnWndProc", self.WNDPROC), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", wt.HINSTANCE), ("hIcon", wt.HICON),
                        ("hCursor", wt.HANDLE), ("hbrBackground", wt.HBRUSH), ("lpszMenuName", wt.LPCWSTR),
                        ("lpszClassName", wt.LPCWSTR)]

        class NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [("cbSize", wt.DWORD), ("hWnd", wt.HWND), ("uID", wt.UINT), ("uFlags", wt.UINT),
                        ("uCallbackMessage", wt.UINT), ("hIcon", wt.HICON), ("szTip", ctypes.c_wchar * 128),
                        ("dwState", wt.DWORD), ("dwStateMask", wt.DWORD), ("szInfo", ctypes.c_wchar * 256),
                        ("uTimeoutOrVersion", wt.UINT), ("szInfoTitle", ctypes.c_wchar * 64),
                        ("dwInfoFlags", wt.DWORD), ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", wt.HICON)]
        self.u, self.sh, self.k = u, sh, k
        self.WNDCLASSW, self.NID = WNDCLASSW, NOTIFYICONDATAW

    def _nid(self, flags):
        n = self.NID()
        n.cbSize = ctypes.sizeof(self.NID)
        n.hWnd, n.uID, n.uFlags = self.hwnd, 1, flags
        n.uCallbackMessage, n.hIcon = self.WM_TRAY, self.hicon
        return n

    def _add(self):
        n = self._nid(0x1 | 0x2 | 0x4)  # NIF_MESSAGE | NIF_ICON | NIF_TIP
        n.szTip = APP_NAME
        return bool(self.sh.Shell_NotifyIconW(0, ctypes.byref(n)))  # NIM_ADD

    def run(self):
        try:
            self._api()
            hinst = self.k.GetModuleHandleW(None)
            self._proc = self.WNDPROC(self._wndproc)  # keep a reference
            wc = self.WNDCLASSW()
            wc.lpfnWndProc, wc.hInstance, wc.lpszClassName = self._proc, hinst, "WANCombinerTray"
            self.u.RegisterClassW(ctypes.byref(wc))
            self.hwnd = self.u.CreateWindowExW(0, "WANCombinerTray", APP_NAME, 0, 0, 0, 0, 0,
                                               None, None, hinst, None)
            sm = self.u.GetSystemMetrics(49)  # SM_CXSMICON
            self.hicon = self.u.LoadImageW(None, self.ico_path, 1, sm, sm, 0x10)  # IMAGE_ICON, LR_LOADFROMFILE
            self.msg_taskbar = self.u.RegisterWindowMessageW("TaskbarCreated")
            self.ok = bool(self.hwnd and self.hicon and self._add())
        except Exception:
            self.ok = False
        self.ready.set()
        if not self.ok:
            return
        msg = wt.MSG()
        while self.u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self.u.TranslateMessage(ctypes.byref(msg))
            self.u.DispatchMessageW(ctypes.byref(msg))

    def _wndproc(self, hwnd, msg, wp, lp):
        try:
            if msg == self.WM_TRAY:
                if lp in (0x0202, 0x0203):  # left click / double click
                    self.commands.put("show")
                elif lp == 0x0205:  # right click
                    self._menu()
                return 0
            if msg == getattr(self, "msg_taskbar", -1):  # Explorer restarted: put the icon back
                self._add()
                return 0
            if msg == 0x0002:  # WM_DESTROY
                n = self._nid(0)
                self.sh.Shell_NotifyIconW(2, ctypes.byref(n))  # NIM_DELETE
                self.u.PostQuitMessage(0)
                return 0
        except Exception:
            pass
        return self.u.DefWindowProcW(hwnd, msg, wp, lp)

    def _menu(self):
        m = self.u.CreatePopupMenu()
        auto = autostart_enabled()
        self.u.AppendMenuW(m, 0, 1, "Open WAN Combiner")
        self.u.AppendMenuW(m, 0, 2, "\u2728  Adjust best")
        self.u.AppendMenuW(m, 0x800, 0, None)  # separator
        self.u.AppendMenuW(m, 0x8 if auto else 0, 3, "Start with Windows")
        self.u.AppendMenuW(m, 0x800, 0, None)
        self.u.AppendMenuW(m, 0, 4, "Exit")
        pt = wt.POINT()
        self.u.GetCursorPos(ctypes.byref(pt))
        self.u.SetForegroundWindow(self.hwnd)
        cmd = self.u.TrackPopupMenu(m, 0x100 | 0x80 | 0x2, pt.x, pt.y, 0, self.hwnd, None)
        self.u.PostMessageW(self.hwnd, 0, 0, 0)
        self.u.DestroyMenu(m)
        c = {1: "show", 2: "best", 3: "autostart", 4: "exit"}.get(cmd)
        if c:
            self.commands.put(c)

    def set_tip(self, text):
        if not self.ok:
            return
        n = self._nid(0x4)
        n.szTip = text[:127]
        self.sh.Shell_NotifyIconW(1, ctypes.byref(n))  # NIM_MODIFY

    def balloon(self, title, text):
        if not self.ok:
            return
        n = self._nid(0x10)  # NIF_INFO
        n.szInfoTitle, n.szInfo, n.dwInfoFlags = title[:63], text[:255], 0x1
        self.sh.Shell_NotifyIconW(1, ctypes.byref(n))

    def stop(self):
        if self.ok and self.hwnd:
            self.u.PostMessageW(self.hwnd, 0x0010, 0, 0)  # WM_CLOSE -> WM_DESTROY removes the icon


def tray_icon_file():
    """Write the small tray icon to the user's app-data folder and return its path."""
    import base64
    folder = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "WANCombiner")
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "tray.ico")
    data = base64.b64decode(TRAY_ICO)
    try:
        if not os.path.exists(path) or os.path.getsize(path) != len(data):
            with open(path, "wb") as f:
                f.write(data)
    except OSError:
        pass
    return path


class App:
    def __init__(self, root):
        self.root = root
        root.title("WAN Combiner")
        root.configure(bg=BG)
        root.geometry("1040x960")
        root.minsize(940, 820)
        try:  # dark title bar on Windows 10/11
            hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
            v = ctypes.c_int(1)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(v), 4)
        except Exception:
            pass

        self.stats = Stats()
        self.proxy = self.dl = self.test = None
        self.vars, self.ifaces, self.rows, self.colors = {}, {}, {}, {}
        self.cnt_prev, self.down, self.up, self.link = {}, {}, {}, {}
        self.app_prev, self.tested, self.wifi = {}, {}, {}
        self.weights = {}
        self.settings = load_settings()
        self.live_var = tk.BooleanVar(value=False)
        self.live_rounds = 0
        self.test_bytes = 0
        self.live_bytes = 0
        self.live_started = 0.0
        self._optimize = False
        self.opt = None
        self._pending_opt = False
        self.max_total = None
        self.max_lines = 0
        self.line_errors = {}
        self._save_job = None
        self.dl_prev, self.dl_rate = 0, 0.0
        self.last_tick = time.time()
        self.last_scan = time.time()
        self._toast_job = None

        wrap = tk.Frame(root, bg=BG)
        wrap.pack(fill="both", expand=True, padx=22, pady=14)
        self._wrap = wrap
        root.bind("<Configure>", self._center)

        # ---------- header
        head = tk.Frame(wrap, bg=BG)
        head.pack(fill="x")
        left = tk.Frame(head, bg=BG)
        left.pack(side="left", anchor="n")
        try:
            self._logo40 = tk.PhotoImage(data=LOGO_40)
            self._logo64 = tk.PhotoImage(data=LOGO_64)
            root.iconphoto(True, self._logo64)
            tk.Label(left, image=self._logo40, bg=BG).pack(side="left", padx=(0, 12))
        except Exception:
            pass
        tt = tk.Frame(left, bg=BG)
        tt.pack(side="left")
        tk.Label(tt, text="WAN Combiner", bg=BG, fg=FG, font=(F, 18, "bold")).pack(anchor="w")
        tk.Label(tt, text="Use all your internet lines together", bg=BG, fg=MUTED,
                 font=(F, 10)).pack(anchor="w")

        right = tk.Frame(head, bg=BG)
        right.pack(side="right", anchor="n")
        r1 = tk.Frame(right, bg=BG)
        r1.pack(anchor="e")
        tk.Label(r1, text="↓", bg=BG, fg=GREEN, font=(F, 22, "bold")).pack(side="left", anchor="s", pady=(0, 5))
        self.total_num = tk.Label(r1, text="0.0", bg=BG, fg=MUTED, font=(F, 30, "bold"))
        self.total_num.pack(side="left")
        tk.Label(r1, text=" Mbps", bg=BG, fg=MUTED, font=(F, 13)).pack(side="left", anchor="s", pady=(0, 9))
        self.total_sub = tk.Label(right, text="", bg=BG, fg=MUTED, font=(F, 9))
        self.total_sub.pack(anchor="e")

        # max speed (from the last test) - next to the live number
        tk.Frame(head, bg=BORDER, width=1).pack(side="right", fill="y", padx=22, pady=6)
        mx = tk.Frame(head, bg=BG)
        mx.pack(side="right", anchor="n")
        m1 = tk.Frame(mx, bg=BG)
        m1.pack(anchor="e")
        self.max_num = tk.Label(m1, text="--", bg=BG, fg=MUTED, font=(F, 30, "bold"))
        self.max_num.pack(side="left")
        tk.Label(m1, text=" Mbps", bg=BG, fg=MUTED, font=(F, 13)).pack(side="left", anchor="s", pady=(0, 9))
        self.max_sub = tk.Label(mx, text="max speed  ·  press ✨ Adjust best", bg=BG, fg=MUTED, font=(F, 9))
        self.max_sub.pack(anchor="e")

        # ---------- VPN/TUN warning
        self.warn = tk.Frame(wrap, bg="#2a2112", highlightthickness=1, highlightbackground="#5c4415")
        self.warn_lbl = tk.Label(self.warn, text="", bg="#2a2112", fg="#fbbf24", font=(F, 10),
                                 justify="left", anchor="w", wraplength=1100)
        self.warn_lbl.pack(side="left", fill="x", expand=True, padx=14, pady=10)
        self.warn.bind("<Configure>", lambda e: self.warn_lbl.config(wraplength=max(300, e.width - 40)))
        self._warn_shown = False

        # ---------- graph
        g = card(wrap)
        g.pack(fill="x", pady=(12, 12))
        self.graph_card = g
        gt = tk.Frame(g, bg=CARD)
        gt.pack(fill="x", padx=14, pady=(10, 0))
        tk.Label(gt, text="Live download, all lines", bg=CARD, fg=FG, font=(F, 10, "bold")).pack(side="left")
        self.legend = tk.Frame(gt, bg=CARD)
        self.legend.pack(side="right")
        self.graph = Graph(g)
        self.graph.pack(fill="x", padx=10, pady=(4, 8))

        # ---------- lines header
        lh = tk.Frame(wrap, bg=BG)
        lh.pack(fill="x")
        tk.Label(lh, text="INTERNET LINES", bg=BG, fg=MUTED, font=(F, 9, "bold")).pack(side="left")
        self.lines_sub = tk.Label(lh, text="", bg=BG, fg=DIM, font=(F, 9))
        self.lines_sub.pack(side="left", padx=8)
        self.best_btn = Btn(lh, "\u2728  Adjust best", self.adjust_best, color="#16a34a", small=True)
        self.best_btn.pack(side="right")
        self.test_btn = Btn(lh, "\u26a1  Speed test", self.speed_test, color="#4338ca", small=True)
        self.test_btn.pack(side="right", padx=(6, 6))
        Btn(lh, "\uff0b  Add Wi-Fi", lambda: self.open_add_wifi(), color=CARD_HI, fg=CYAN, small=True).pack(side="right")
        Btn(lh, "\u21bb", self.refresh, color=CARD_HI, fg=FG, small=True).pack(side="right", padx=6)
        Btn(lh, "Diagnose", self.open_diagnose, color=CARD_HI, fg=FG, small=True).pack(side="right")
        lv = tk.Frame(lh, bg=BG)
        lv.pack(side="right", padx=(0, 10))
        Toggle(lv, self.live_var, CYAN, BG).pack(side="left")
        tk.Label(lv, text="Live test", bg=BG, fg=FG, font=(F, 9, "bold")).pack(side="left", padx=(6, 0))
        self.live_var.trace_add("write", lambda *a: self._live_changed())

        # ---------- traffic split
        sp = card(wrap)
        sp.pack(fill="x", pady=(8, 0))
        spi = tk.Frame(sp, bg=CARD)
        spi.pack(fill="x", padx=14, pady=10)
        top_sp = tk.Frame(spi, bg=CARD)
        top_sp.pack(fill="x")
        tk.Label(top_sp, text="Traffic split", bg=CARD, fg=FG, font=(F, 10, "bold")).pack(side="left")
        tk.Label(top_sp, text="  drag the Weight sliders to change it", bg=CARD, fg=DIM,
                 font=(F, 9)).pack(side="left")
        self.test_lbl = tk.Label(top_sp, text="", bg=CARD, fg=MUTED, font=(F, 9, "bold"))
        self.test_lbl.pack(side="right")
        self.split = SplitBar(spi, CARD)
        self.split.pack(fill="x", pady=(8, 6))
        self.split_legend = tk.Frame(spi, bg=CARD)
        self.split_legend.pack(fill="x")
        self._legend_key = None

        # ---------- lines (scrolls when there are many)
        self.lcanvas = tk.Canvas(wrap, bg=BG, highlightthickness=0, height=60, yscrollincrement=20)
        self.lcanvas.pack(fill="x", pady=(8, 0))
        self.more_lbl = tk.Label(wrap, text="", bg=BG, fg=DIM, font=(F, 8))
        self.more_lbl.pack(fill="x", pady=(0, 6))
        self.lines = tk.Frame(self.lcanvas, bg=BG)
        self.lwin = self.lcanvas.create_window(0, 0, window=self.lines, anchor="nw")
        self.lcanvas.bind("<Configure>", lambda e: self.lcanvas.itemconfig(self.lwin, width=e.width))
        self.lines.bind("<Configure>", lambda e: self._fit_lines())
        self.lcanvas.bind("<Enter>", lambda e: self.root.bind_all("<MouseWheel>", self._wheel))
        self.lcanvas.bind("<Leave>", lambda e: self.root.unbind_all("<MouseWheel>"))

        # ---------- action cards
        acts = tk.Frame(wrap, bg=BG)
        acts.pack(fill="x")
        acts.columnconfigure(0, weight=1, uniform="a")
        acts.columnconfigure(1, weight=1, uniform="a")

        pc = card(acts)
        pc.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        pin = tk.Frame(pc, bg=CARD)
        pin.pack(fill="both", expand=True, padx=16, pady=14)
        top = tk.Frame(pin, bg=CARD)
        top.pack(fill="x")
        tk.Label(top, text="Browsing & apps", bg=CARD, fg=FG, font=(F, 12, "bold")).pack(side="left")
        self.pill = tk.Label(top, text="  OFF  ", bg="#3a2230", fg=RED, font=(F, 8, "bold"))
        self.pill.pack(side="right")
        tk.Label(pin, text="Spreads every connection over all switched-on lines.",
                 bg=CARD, fg=MUTED, font=(F, 9)).pack(anchor="w", pady=(2, 10))
        row = tk.Frame(pin, bg=CARD)
        row.pack(fill="x")
        self.start_btn = Btn(row, "Start", self.toggle, color=GREEN)
        self.start_btn.pack(side="left")
        chip = tk.Frame(row, bg=FIELD, highlightthickness=1, highlightbackground=BORDER)
        chip.pack(side="left", padx=10)
        tk.Label(chip, text="SOCKS5  127.0.0.1 : 1080", bg=FIELD, fg=FG,
                 font=("Consolas", 10), padx=8, pady=6).pack(side="left")
        Btn(chip, "Copy", self.copy_addr, color=CARD_HI, fg=FG, small=True).pack(side="left", padx=4)
        Btn(pin, "\u2197  Open combined browser", self.open_browser, color=BLUE).pack(anchor="w", pady=(10, 0))
        self.status = tk.Label(pin, text="Opens a separate Chrome/Edge window that uses all your lines. "
                               "Your normal browser stays as it is.", bg=CARD, fg=DIM, font=(F, 9),
                               wraplength=400, justify="left")
        self.status.pack(anchor="w", pady=(8, 0))

        dc = card(acts)
        dc.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        din = tk.Frame(dc, bg=CARD)
        din.pack(fill="both", expand=True, padx=16, pady=14)
        tk.Label(din, text="Fast download", bg=CARD, fg=FG, font=(F, 12, "bold")).pack(anchor="w")
        tk.Label(din, text="One file, split across every line at the same time.",
                 bg=CARD, fg=MUTED, font=(F, 9)).pack(anchor="w", pady=(2, 10))
        er = tk.Frame(din, bg=CARD)
        er.pack(fill="x")
        ebox = tk.Frame(er, bg=FIELD, highlightthickness=1, highlightbackground=BORDER, highlightcolor=BLUE)
        ebox.pack(side="left", fill="x", expand=True)
        self.url = tk.Entry(ebox, bg=FIELD, fg=DIM, insertbackground=FG, relief="flat",
                            font=(F, 10), highlightthickness=0)
        self.url.pack(fill="x", padx=8, pady=7)
        self.url.insert(0, "Paste a download link...")
        self.url.bind("<FocusIn>", self._clear_hint)
        self.url.bind("<Return>", lambda e: self.download())
        self.dl_btn = Btn(er, "Download", self.download, color=BLUE)
        self.dl_btn.pack(side="left", padx=(8, 0))
        self.bar = Bar(din, width=300, height=8, color=BLUE)
        self.bar.pack(fill="x", pady=(12, 6))
        br = tk.Frame(din, bg=CARD)
        br.pack(fill="x")
        self.dl_lbl = tk.Label(br, text="Saved to your Downloads folder.", bg=CARD, fg=DIM,
                               font=(F, 9), anchor="w", justify="left", wraplength=330)
        self.dl_lbl.pack(side="left", fill="x", expand=True)
        self.open_btn = Btn(br, "Open folder", self.open_folder, color=CARD_HI, fg=FG, small=True)

        tk.Label(wrap, text="Speeds add up only when lines are DIFFERENT internet connections "
                 "(e.g. fibre + 4G hotspot). Two Wi-Fi bands of one router share one line.",
                 bg=BG, fg=DIM, font=(F, 9), wraplength=940, justify="left").pack(anchor="w", pady=(10, 0))

        self.toast = tk.Label(root, text="", bg="#1f2a44", fg=FG, font=(F, 10, "bold"), padx=18, pady=10,
                              wraplength=820, justify="left")

        self.refresh()
        HealthChecker(self.pool, self.stats).start()
        threading.Thread(target=self._wifi_loop, daemon=True).start()
        root.protocol("WM_DELETE_WINDOW", self.close_window)
        self.tray_q = queue.Queue()
        self.tray = None
        self._tray_hint = False
        self._tip_at = 0.0
        if hasattr(ctypes, "windll"):
            try:
                self.tray = Tray(tray_icon_file(), self.tray_q)
                self.tray.start()
                self.tray.ready.wait(3)
                if not self.tray.ok:
                    self.tray = None
            except Exception:
                self.tray = None
        self.tick()

    # ----- small helpers
    def _center(self, e):
        if e.widget is not self.root:
            return
        pad = max(22, (e.width - 1280) // 2)
        if getattr(self, "_pad", None) != pad:
            self._pad = pad
            self._wrap.pack_configure(padx=pad)

    def _wheel(self, e):
        if self.lines.winfo_reqheight() > self.lcanvas.winfo_height():
            self.lcanvas.yview_scroll(int(-e.delta / 120), "units")

    def _fit_lines(self):
        h = self.lines.winfo_reqheight()
        kids = self.lines.winfo_children()
        cap = sum(k.winfo_reqheight() + 6 for k in kids[:4]) if kids else h
        self.lcanvas.config(height=min(h, cap), scrollregion=(0, 0, 0, h))
        hidden = max(0, len(kids) - 4)
        self.more_lbl.config(text=f"\u2193  {hidden} more below - scroll the list" if hidden else "")

    def _wifi_loop(self):
        while True:
            self.wifi = wifi_info()
            time.sleep(3)

    def notify(self, text, color=GREEN, seconds=4.5):
        self.toast.config(text=text, fg=color)
        self.toast.place(relx=0.5, rely=1.0, y=-18, anchor="s")
        self.toast.lift()
        if self._toast_job:
            self.root.after_cancel(self._toast_job)
        self._toast_job = self.root.after(int(seconds * 1000), self.toast.place_forget)

    def _clear_hint(self, _e):
        if self.url.cget("fg") == DIM:
            self.url.delete(0, "end")
            self.url.config(fg=FG)

    def copy_addr(self):
        self.root.clipboard_clear()
        self.root.clipboard_append("127.0.0.1:1080")
        self.notify("Copied 127.0.0.1:1080")

    def open_folder(self):
        try:
            if self.dl and self.dl.path:
                os.system(f'explorer /select,"{self.dl.path}"')
            else:
                os.startfile(os.path.join(os.path.expanduser("~"), "Downloads"))
        except Exception:
            pass

    def close_window(self):
        """X button: keep running near the clock if the tray icon works, else quit."""
        if self.tray is None:
            self.quit()
            return
        self.root.withdraw()
        if not self._tray_hint:
            self._tray_hint = True
            self.tray.balloon(APP_NAME, "Still running near the clock. Click the icon to open it; "
                                        "right-click > Exit to quit.")

    def show_window(self):
        self.root.deiconify()
        self.root.state("normal")
        self.root.lift()
        try:
            self.root.attributes("-topmost", True)
            self.root.after(300, lambda: self.root.attributes("-topmost", False))
            self.root.focus_force()
        except Exception:
            pass

    def _tray_commands(self):
        while True:
            try:
                c = self.tray_q.get_nowait()
            except queue.Empty:
                return
            if c == "show":
                self.show_window()
            elif c == "best":
                self.show_window()
                self.adjust_best()
            elif c == "autostart":
                try:
                    on = not autostart_enabled()
                    set_autostart(on)
                    self.tray.balloon(APP_NAME, "Starts with Windows (near the clock)." if on
                                      else "Won't start with Windows anymore.")
                except Exception as e:
                    self.notify(f"Could not change startup setting: {e}", RED)
            elif c == "exit":
                self.quit()
                return

    def quit(self):
        if self.tray is not None:
            self.tray.stop()
        if self.proxy:
            self.proxy.stop()
        if self.dl:
            self.dl.cancelled = True
        self.root.destroy()

    # ----- lines
    def _kind(self, i):
        if i.get("virtual"):
            return "virtual"
        return "wifi" if i.get("type") == 71 else "lan"

    def refresh(self, found=None):
        found = list_interfaces() if found is None else found
        for wdg in self.lines.winfo_children():
            wdg.destroy()
        self.rows.clear()
        self.ifaces = {i["ifindex"]: i for i in found}
        # real lines first, virtual ones last
        found = sorted(found, key=lambda i: (i.get("virtual", False), self._kind(i) != "lan"))
        if not found:
            e = card(self.lines)
            e.pack(fill="x")
            tk.Label(e, text="No connected lines found", bg=CARD, fg=FG,
                     font=(F, 11, "bold")).pack(pady=(16, 2))
            tk.Label(e, text="Connect a cable or Wi-Fi - it will appear here automatically.",
                     bg=CARD, fg=MUTED, font=(F, 9)).pack(pady=(0, 16))
        for i in found:
            self._make_row(i)
        add = tk.Frame(self.lines, bg=BG, highlightthickness=1, highlightbackground="#2f3850", cursor="hand2")
        add.pack(fill="x", pady=3)
        al = tk.Label(add, text="\uff0b   Add Wi-Fi line", bg=BG, fg=CYAN, font=(F, 10, "bold"),
                      pady=9, cursor="hand2")
        al.pack(side="left", padx=14)
        n_wifi = sum(1 for i in found if i.get("type") == 71)
        tk.Label(add, text=f"{n_wifi} of {AddWifi.MAX} Wi-Fi lines  \u00b7  one network per Wi-Fi adapter",
                 bg=BG, fg=DIM, font=(F, 9), cursor="hand2").pack(side="right", padx=14)
        for wdg in [add] + list(add.winfo_children()):
            wdg.bind("<Button-1>", lambda e: self.open_add_wifi())
            wdg.bind("<Enter>", lambda e: add.config(highlightbackground=CYAN))
            wdg.bind("<Leave>", lambda e: add.config(highlightbackground="#2f3850"))
        self._summary()

    def open_diagnose(self):
        if getattr(self, "_diag", None) and self._diag.top.winfo_exists():
            self._diag.top.lift()
            return
        self._diag = DiagnoseWindow(self)

    def open_add_wifi(self):
        if getattr(self, "_addwifi", None) and self._addwifi.top.winfo_exists():
            self._addwifi.top.lift()
            return
        self._addwifi = AddWifi(self)

    def _make_row(self, i):
        idx = i["ifindex"]
        virtual = i.get("virtual", False)
        self.stats.ensure(idx, i["name"])
        color = self.colors.setdefault(idx, DIM if virtual else
                                       LINE_COLORS[sum(1 for k in self.colors if self.colors[k] != DIM) % len(LINE_COLORS)])
        var = self.vars.get(idx)
        if var is None:
            saved_on = self.settings.get(i["name"], {}).get("on")
            var = tk.BooleanVar(value=(i["up"] and not virtual) if saved_on is None else bool(saved_on))
            var.trace_add("write", lambda *a: (self._summary(), self._changed()))
            self.vars[idx] = var
        r = card(self.lines)
        r.pack(fill="x", pady=3)
        inner = tk.Frame(r, bg=CARD)
        inner.pack(fill="x", padx=12, pady=8)
        inner.columnconfigure(3, minsize=300)
        inner.columnconfigure(4, weight=1)
        tk.Frame(inner, bg=color, width=4, height=36).grid(row=0, column=0, rowspan=2, padx=(0, 12))
        Toggle(inner, var, color if not virtual else "#64748b", CARD).grid(row=0, column=1, rowspan=2, padx=(0, 10))
        icon = Icon(inner, self._kind(i), color, CARD)
        icon.grid(row=0, column=2, rowspan=2, padx=(0, 10))
        nf = tk.Frame(inner, bg=CARD)
        nf.grid(row=0, column=3, sticky="w")
        dot = tk.Canvas(nf, width=10, height=10, bg=CARD, highlightthickness=0)
        dot.pack(side="left", padx=(0, 6))
        dot_id = dot.create_oval(1, 1, 9, 9, fill=DIM, outline="")
        nm = tk.Label(nf, text=i["name"][:28], bg=CARD, fg=FG, font=(F, 10, "bold"))
        nm.pack(side="left")
        tag = tk.Label(nf, text="", bg=CARD, fg=FG, font=(F, 7, "bold"))
        tag.pack(side="left", padx=8)
        sub = tk.Label(inner, text=i["ip"], bg=CARD, fg=MUTED, font=(F, 9), anchor="w", width=46,
                       wraplength=330, justify="left")
        sub.grid(row=1, column=3, sticky="w")
        saved = self.settings.get(i["name"], {})
        wv = self.weights.get(idx)
        if wv is None:
            wv = tk.IntVar(value=int(saved.get("weight", 5)))
            wv.trace_add("write", lambda *a: self._changed())
            self.weights[idx] = wv
        wf = tk.Frame(inner, bg=CARD)
        wf.grid(row=0, column=4, rowspan=2, sticky="ew", padx=16)
        wtop = tk.Frame(wf, bg=CARD)
        wtop.pack(fill="x", padx=10)
        tk.Label(wtop, text="Weight", bg=CARD, fg=MUTED, font=(F, 9)).pack(side="left")
        wlbl = tk.Label(wtop, text="", bg=CARD, fg=FG, font=(F, 9, "bold"))
        wlbl.pack(side="right")
        share = Slider(wf, wv, color, CARD, width=200)
        share.pack(fill="x")
        spf = tk.Frame(inner, bg=CARD)
        spf.grid(row=0, column=5, rowspan=2, sticky="e")
        d1 = tk.Frame(spf, bg=CARD)
        d1.pack(anchor="e")
        down = tk.Label(d1, text="0.0", bg=CARD, fg=DIM, font=(F, 15, "bold"), width=6, anchor="e")
        down.pack(side="left")
        tk.Label(d1, text="Mbps ↓", bg=CARD, fg=MUTED, font=(F, 9)).pack(side="left", anchor="s", pady=(0, 3))
        up = tk.Label(spf, text="↑ 0.0 Mbps", bg=CARD, fg=DIM, font=(F, 8), anchor="e")
        up.pack(anchor="e")
        bf = tk.Frame(inner, bg=CARD, width=120)
        bf.grid(row=0, column=6, rowspan=2, sticky="e", padx=(16, 0))
        badge = tk.Label(bf, text="not tested", bg=CARD_HI, fg=DIM, font=(F, 8, "bold"), padx=8, pady=2)
        badge.pack(anchor="e")
        via = tk.Label(bf, text="", bg=CARD, fg=DIM, font=(F, 8))
        via.pack(anchor="e", pady=(3, 0))
        self.rows[idx] = dict(dot=dot, dot_id=dot_id, nm=nm, tag=tag, sub=sub, share=share,
                              down=down, up=up, badge=badge, via=via, icon=icon, i=i, color=color,
                              wlbl=wlbl)

    def _summary(self):
        on = [idx for idx, v in self.vars.items() if v.get() and idx in self.ifaces]
        real = [idx for idx in self.ifaces if not self.ifaces[idx].get("virtual")]
        self.lines_sub.config(text=f"{len(on)} switched on  ·  {len(real)} real, "
                                   f"{len(self.ifaces) - len(real)} virtual")
        for w in self.legend.winfo_children():
            w.destroy()
        for idx in on:
            if idx not in self.rows:
                continue
            f = tk.Frame(self.legend, bg=CARD)
            f.pack(side="left", padx=(10, 0))
            c = tk.Canvas(f, width=10, height=10, bg=CARD, highlightthickness=0)
            c.pack(side="left", padx=(0, 4))
            c.create_oval(1, 1, 9, 9, fill=self.colors[idx], outline="")
            tk.Label(f, text=self.ifaces[idx]["name"][:16], bg=CARD, fg=MUTED, font=(F, 8)).pack(side="left")

    def pool(self):
        return [dict(self.ifaces[idx], weight=self.weights[idx].get() if idx in self.weights else 5)
                for idx, v in list(self.vars.items()) if v.get() and idx in self.ifaces]

    def _changed(self):
        """Save switches and weights (debounced)."""
        if self._save_job:
            self.root.after_cancel(self._save_job)
        self._save_job = self.root.after(800, self._save)

    def _save(self):
        self._save_job = None
        for idx, i in self.ifaces.items():
            if idx in self.vars and idx in self.weights:
                self.settings[i["name"]] = {"on": self.vars[idx].get(), "weight": self.weights[idx].get()}
        save_settings(self.settings)

    def adjust_best(self):
        """One click: drop virtual/dead lines, test each line alone and all together,
        then set weights from each line's real speed."""
        if self.opt and not self.opt.done:
            self.notify("Already adjusting - please wait a few seconds...", AMBER)
            return
        snap = self.stats.snapshot()
        for idx, i in self.ifaces.items():
            if idx not in self.vars:
                continue
            if i.get("virtual"):
                self.vars[idx].set(False)
            elif snap.get(idx, {}).get("healthy") is not False:
                self.vars[idx].set(True)
        if not self.pool():
            self.notify("No working lines found - check that your lines have internet.", RED, 7)
            return
        self._pending_opt = True
        self.best_btn.style("\u2728  Adjusting...")
        n = len(self.pool())
        self.notify(f"\u2728  Finding the best setup: testing {n} line{'s' if n != 1 else ''} one by one, "
                    "then together (about " + str(5 * n + (6 if n > 1 else 0)) + " s)...", CYAN, 6)

    def _start_optimizer(self):
        self._pending_opt = False
        lines = self.pool()
        if not lines:
            self.best_btn.style("\u2728  Adjust best")
            return
        self.tested.clear()
        self.max_total = None
        self.opt = Optimizer(lines)
        self.opt.start()

    def _finish_optimizer(self, opt):
        opt._reported = True
        self.best_btn.style("\u2728  Adjust best")
        solo = {i: m for i, m in opt.solo.items() if i in self.vars}
        good = {i: m for i, m in solo.items() if m > 0.05}
        if not good:
            self.line_errors = {i: opt.errors.get(i, "no data received") for i in solo}
            why = next(iter(opt.errors.values()), "no data received")
            self.test_lbl.config(text="Adjust best failed", fg=RED)
            self.notify(f"Could not test the lines: {why[:220]}", RED, 9)
            return
        self.line_errors = {i: opt.errors.get(i, "no data") for i, m in solo.items() if m <= 0.05}
        for i, m in solo.items():  # switch off lines that could not load anything
            if m <= 0.05:
                self.vars[i].set(False)
        self._apply_weights(good)
        self.tested = dict(good)
        best_i = max(good, key=good.get)
        best = good[best_i]
        total = sum(v for i, v in opt.together.items() if i in good) if opt.together else best
        self.max_total = total
        self.max_lines = len(good)
        pct = split_percent({i: self.weights[i].get() for i in good})
        parts = ", ".join(f"{self.ifaces[i]['name']} {pct[i]}%" for i in good if i in self.ifaces)
        self.test_lbl.config(text=f"Adjusted: {total:.1f} Mbps combined", fg=GREEN)
        if len(good) == 1:
            self.notify(f"\u2728  Only {self.ifaces[best_i]['name']} works ({best:.1f} Mbps). "
                        "Connect another line to combine.", AMBER, 9)
        elif total < best * 1.15:
            self.notify(f"\u2728  Set: {parts}. Combined {total:.1f} Mbps - about the same as "
                        f"{self.ifaces[best_i]['name']} alone ({best:.1f}). These lines seem to share ONE "
                        "internet connection; use a line from a different network to go faster.", AMBER, 12)
        else:
            self.notify(f"\u2728  Best setup: {parts}  \u00b7  {total:.1f} Mbps combined "
                        f"(+{total - best:.1f} vs {self.ifaces[best_i]['name']} alone)", GREEN, 10)

    def _live_changed(self):
        if self.live_var.get():
            if not self.pool():
                self.live_var.set(False)
                self.notify("Switch on at least one line first.", RED)
                return
            self.live_rounds, self.live_bytes, self.live_started = 0, 0, time.time()
            self.notify("Live test ON: keeps testing and re-balancing. Uses data nonstop "
                        "and slows browsing a little.", AMBER)
        else:
            self.notify("Live test OFF.", MUTED)

    def _apply_weights(self, results, smooth=False):
        res = {i: m for i, m in results.items() if i in self.weights and m > 0.05}
        if not res:
            return False
        top = max(res.values())
        for idx, m in res.items():
            target = max(1, min(10, round(10 * m / top)))
            if smooth:  # move halfway each round so weights don't jump around
                target = max(1, min(10, round((self.weights[idx].get() + target) / 2)))
            if self.weights[idx].get() != target:
                self.weights[idx].set(target)
        return True

    def auto_weights(self):
        res = {i: m for i, m in self.tested.items() if i in self.weights and m > 0}
        if not res:
            self.notify("Run a Speed test first - Auto uses each line's tested speed.", AMBER)
            return
        self._apply_weights(res)
        names = ", ".join(f"{self.ifaces[i]['name']} {self.weights[i].get()}" for i in res)
        self.notify(f"\u2696  Weights set from speed test: {names}", GREEN)

    def _rescan(self):
        found = list_interfaces()
        new = {i["ifindex"]: i for i in found}
        old = self.ifaces
        if {k: v["ip"] for k, v in new.items()} == {k: v["ip"] for k, v in old.items()}:
            return
        added = [new[k] for k in new if k not in old and not new[k].get("virtual")]
        gone = [old[k] for k in old if k not in new and not old[k].get("virtual")]
        self.refresh(found)
        if added:
            self.notify(f"✓  New line connected: {added[0]['name']}  ({added[0]['ip']})", GREEN)
        elif gone:
            self.notify(f"Line disconnected: {gone[0]['name']}", AMBER)

    # ----- speed test
    def speed_test(self, quiet=False):
        if self.opt and not self.opt.done or self._pending_opt:
            self.notify("Adjust best is testing right now...", MUTED)
            return
        if self.test and not self.test.done:
            return
        if self.live_var.get() and not quiet:
            self.notify("Live test is already testing nonstop.", MUTED)
            return
        lines = self.pool()
        if not lines:
            self.notify("Switch on at least one line first.", RED)
            return
        self.tested.clear()
        self.test = SpeedTest(lines)
        self.test.start()
        if not quiet:
                self.notify(f"Testing {len(lines)} line{'s' if len(lines) != 1 else ''} at the same time...", CYAN)

    # ----- proxy
    def toggle(self):
        if self.proxy and self.proxy.running:
            self.proxy.stop()
            self.proxy = None
            self.start_btn.style("Start", GREEN)
            self.pill.config(text="  OFF  ", bg="#3a2230", fg=RED)
            self.status.config(text="Stopped. Set your browser back to 'No proxy'.", fg=AMBER)
            return
        if not self.pool():
            self.status.config(text="Switch on at least one line first.", fg=RED)
            return
        try:
            self.proxy = Proxy(self.pool, self.stats)
            self.proxy.start()
            time.sleep(0.15)
            if not self.proxy.running:
                raise OSError("port 1080 is busy")
        except OSError as e:
            self.proxy = None
            self.status.config(text=f"Could not start: {e}", fg=RED)
            return
        self.start_btn.style("Stop", RED)
        self.pill.config(text="  ON  ", bg="#13321f", fg=GREEN)
        self.status.config(text="Running. Browser traffic now uses all switched-on lines.", fg=GREEN)

    def open_browser(self):
        """Start the proxy if needed, then open Chrome/Edge in its own window set to use it."""
        import subprocess
        if not (self.proxy and self.proxy.running):
            self.toggle()
            if not (self.proxy and self.proxy.running):
                return
        cands = [r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
                 r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
                 r"%LocalAppData%\Google\Chrome\Application\chrome.exe",
                 r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
                 r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"]
        exe = next((p for p in map(os.path.expandvars, cands) if os.path.exists(p)), None)
        if not exe:
            self.status.config(text="Chrome/Edge not found. In Firefox: Settings > Network Settings > "
                               "Manual proxy > SOCKS Host 127.0.0.1, Port 1080, SOCKS v5, tick 'Proxy DNS'.",
                               fg=AMBER)
            return
        prof = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "WANCombiner", "browser")
        try:
            subprocess.Popen([exe, "--proxy-server=socks5://127.0.0.1:1080", f"--user-data-dir={prof}",
                              "--no-first-run", "--no-default-browser-check", "https://fast.com"])
        except OSError as e:
            self.status.config(text=f"Could not open the browser: {e}", fg=RED)
            return
        name = "Chrome" if "chrome" in exe.lower() else "Edge"
        self.status.config(text=f"Combined {name} window opened. Everything in that window uses all your "
                                "lines - keep WAN Combiner open while you use it.", fg=GREEN)
        self.notify(f"\u2713  Combined {name} opened - it starts with a speed test (fast.com)", GREEN)

    # ----- download
    def download(self):
        if self.dl and self.dl.is_alive():
            self.dl.cancelled = True
            return
        url = self.url.get().strip()
        if self.url.cget("fg") == DIM or not url.lower().startswith(("http://", "https://")):
            self.dl_lbl.config(text="Paste a link that starts with http:// or https://", fg=RED)
            return
        if not self.pool():
            self.dl_lbl.config(text="Switch on at least one line first.", fg=RED)
            return
        folder = os.path.join(os.path.expanduser("~"), "Downloads")
        self.dl = Downloader(url, folder, self.pool, self.stats)
        self.dl_prev, self.dl_rate = 0, 0.0
        self.bar.set(0, BLUE)
        self.open_btn.pack_forget()
        self.dl.start()
        self.dl_btn.style("Cancel", RED)

    # ----- live refresh (every 0.5 s)
    def _measure(self, idx, snap, dt):
        """Live Mbps down/up for one adapter, from Windows' counters."""
        c = if_counters(idx)
        if c is not None:
            inn, out, link = c
            self.link[idx] = link
            pin, pout = self.cnt_prev.get(idx, (inn, out))
            self.cnt_prev[idx] = (inn, out)
            d_in = (inn - pin) % 2 ** 32
            d_out = (out - pout) % 2 ** 32
            # A counter that jumps backwards (adapter reset) looks like a huge
            # wrap-around: ignore anything faster than the link could carry.
            cap = max(link or 0, 1e9) / 8 * dt * 1.5
            if d_in > cap or d_in > 2 ** 31:
                d_in = 0
            if d_out > cap or d_out > 2 ** 31:
                d_out = 0
        else:  # counters unavailable: fall back to traffic seen by the app
            s = snap.get(idx, {})
            pr, ps = self.app_prev.get(idx, (s.get("recv", 0), s.get("sent", 0)))
            self.app_prev[idx] = (s.get("recv", 0), s.get("sent", 0))
            d_in, d_out = s.get("recv", 0) - pr, s.get("sent", 0) - ps
        for store, d in ((self.down, d_in), (self.up, d_out)):
            v = d * 8 / dt / 1e6
            v = 0.5 * store.get(idx, 0.0) + 0.5 * v
            store[idx] = v if v >= 0.01 else 0.0

    def tick(self):
        now = time.time()
        dt = max(now - self.last_tick, 0.05)
        self.last_tick = now
        if now - self.last_scan > 3:
            self.last_scan = now
            self._rescan()
        snap = self.stats.snapshot()
        for idx in self.rows:
            self._measure(idx, snap, dt)
        on = {idx for idx, v in self.vars.items() if v.get() and idx in self.rows}
        opt = self.opt
        optimizing = opt is not None and not opt.done
        if optimizing and opt.current is not None:
            self.test = opt.current
        total_down = sum(self.down.get(i, 0.0) for i in on)
        total_up = sum(self.up.get(i, 0.0) for i in on)
        t = self.test
        testing = t is not None and not t.done

        # lines that share one internet connection
        shared = {}
        by_ip, by_router = {}, {}
        for idx in on:
            ip = snap.get(idx, {}).get("pubip")
            if ip:
                by_ip.setdefault(ip, []).append(idx)
            if self.rows[idx]["i"].get("type") == 71:
                ssid = self.wifi.get(self.ifaces[idx]["name"], {}).get("ssid")
                if ssid:
                    by_router.setdefault(router_key(ssid), []).append(idx)
        for grp, kind in [(g, "SAME PUBLIC IP") for g in by_ip.values()] + [(g, "SAME ROUTER") for g in by_router.values()]:
            if len(grp) > 1:
                for idx in grp:
                    others = [self.ifaces[o]["name"] for o in grp if o != idx]
                    shared[idx] = (kind, others)

        for idx, w in self.rows.items():
            i, s = w["i"], snap.get(idx, {})
            is_on = idx in on
            h = s.get("healthy")
            kind = self._kind(i)
            # status colour
            if not is_on:
                col = DIM
            elif h is False:
                col = RED
            elif h is True:
                col = GREEN
            else:
                col = AMBER
            w["dot"].itemconfig(w["dot_id"], fill=col)
            w["nm"].config(fg=FG if is_on else MUTED)
            w["icon"].set(w["color"] if is_on else DIM)
            # tag chip
            if kind == "virtual":
                w["tag"].config(text=" VIRTUAL ", bg="#2a2f3d", fg=MUTED)
            elif is_on and h is False:
                w["tag"].config(text=" OFFLINE ", bg="#3a2230", fg=RED)
            elif idx in shared:
                w["tag"].config(text=f" {shared[idx][0]} as {', '.join(shared[idx][1])[:18]} ", bg="#1e2a44", fg="#93c5fd")
            else:
                w["tag"].config(text="", bg=CARD)
            # detail line
            parts = []
            if kind == "wifi":
                wi = self.wifi.get(i["name"], {})
                if wi.get("ssid"):
                    parts.append(wi["ssid"])
                if wi.get("signal"):
                    parts.append(f"{wi['signal']} signal")
                if wi.get("band"):
                    parts.append(wi["band"])
                elif not parts:
                    parts.append("Wi-Fi")
            elif kind == "lan":
                parts.append("Cable")
                if self.link.get(idx):
                    parts.append(f"{fmt_link(self.link[idx])} link")
            else:
                parts.append("Virtual adapter (VPN/TUN) - off by default")
            parts.append(i["ip"])
            if is_on and h is False:
                parts.append("no internet - skipped")
            elif idx in self.line_errors and idx not in self.tested:
                parts.append("test failed: " + self.line_errors[idx][:70])

            failed = idx in self.line_errors and idx not in self.tested
            w["sub"].config(text="  \u00b7  ".join(parts), fg=RED if (is_on and h is False) or failed else MUTED)
            # speeds
            dn, upv = self.down.get(idx, 0.0), self.up.get(idx, 0.0)
            w["down"].config(text=f"{dn:.1f}", fg=FG if (dn > 0.05 and is_on) else DIM)
            w["up"].config(text=f"↑ {upv:.1f} Mbps", fg=MUTED if (upv > 0.05 and is_on) else DIM)
            w["share"].set_active(is_on and h is not False)
            # speed-test badge
            if t is not None and testing and idx in t.bytes:
                m = t.mbps(idx)
                w["badge"].config(text=f"{'live' if t.live else 'testing'} {m:.1f}", bg="#1e2a5a", fg=CYAN)
            elif optimizing and idx in opt.solo:
                w["badge"].config(text=f"alone {opt.solo[idx]:.1f}", bg="#13321f", fg=GREEN)
            elif optimizing and any(l["ifindex"] == idx for l in opt.lines):
                w["badge"].config(text="waiting...", bg=CARD_HI, fg=MUTED)
            elif idx in self.tested:
                lbl = "live" if self.live_var.get() else "max"
                w["badge"].config(text=f"{lbl} {self.tested[idx]:.1f} Mbps", bg="#13321f", fg=GREEN)
            elif idx in self.line_errors or (t is not None and t.done and idx in t.bytes):
                w["badge"].config(text="test failed", bg="#3a2230", fg=RED)
            else:
                w["badge"].config(text="not tested", bg=CARD_HI, fg=DIM)
            act = max(s.get("active", 0), 0)
            w["via"].config(text=f"{act} via app" if act else "")

        # traffic split from weights (offline lines get nothing)
        live = [i for i in self.rows if i in on and snap.get(i, {}).get("healthy") is not False]
        pct = split_percent({i: self.weights[i].get() for i in live})
        for idx, w in self.rows.items():
            wv = self.weights[idx].get()
            if idx in pct:
                w["wlbl"].config(text=f"{wv}  \u00b7  {pct[idx]}% of traffic", fg=FG)
            elif idx in on:
                w["wlbl"].config(text=f"{wv}  \u00b7  skipped (offline)", fg=RED)
            else:
                w["wlbl"].config(text=f"{wv}  \u00b7  off", fg=DIM)
        order = [i for i in self.rows if i in pct]
        self.split.set([(pct[i], self.colors[i]) for i in order])
        key = tuple((i, pct[i]) for i in order)
        if key != self._legend_key:
            self._legend_key = key
            for c in self.split_legend.winfo_children():
                c.destroy()
            if not order:
                tk.Label(self.split_legend, text="Switch on at least one line.", bg=CARD,
                         fg=DIM, font=(F, 9)).pack(side="left")
            for i in order:
                tk.Label(self.split_legend, text="\u25cf", bg=CARD, fg=self.colors[i],
                         font=(F, 10)).pack(side="left")
                tk.Label(self.split_legend, text=f"{self.ifaces[i]['name']}  ", bg=CARD, fg=MUTED,
                         font=(F, 9)).pack(side="left")
                tk.Label(self.split_legend, text=f"{pct[i]}%", bg=CARD, fg=FG,
                         font=(F, 9, "bold")).pack(side="left", padx=(0, 18))

        # header
        self.total_num.config(text=f"{total_down:.1f}", fg=GREEN if total_down > 1 else MUTED)
        online = sum(1 for i in on if snap.get(i, {}).get("healthy") is not False)
        state = "using now" if total_down > 1 else "using now  ·  idle"
        self.total_sub.config(text=f"{state}  ·  ↑ {total_up:.1f} Mbps  ·  "
                                   f"{online} line{'s' if online != 1 else ''} online")
        cap = self.max_total if self.max_total is not None else sum(self.tested.get(i, 0.0) for i in on)
        if optimizing or self._pending_opt:
            self.max_num.config(text="...", fg=MUTED)
            self.max_sub.config(text="max speed  ·  finding the best setup")
        elif cap > 0.05:
            n = self.max_lines or len([i for i in on if i in self.tested])
            self.max_num.config(text=f"{cap:.1f}", fg=CYAN)
            self.max_sub.config(text=f"max speed  ·  {n} line{'s' if n != 1 else ''} combined")
        else:
            self.max_num.config(text="--", fg=MUTED)
            self.max_sub.config(text="max speed  ·  press ✨ Adjust best")
        self.graph.push({i: self.down.get(i, 0.0) for i in on}, self.colors)
        cap = [i for i in self.ifaces.values() if captures_traffic(i)]
        if cap:
            names = ", ".join(i["name"] for i in cap)
            self.warn_lbl.config(text=f"\u26a0  {names} (a VPN/TUN app) is taking over ALL internet traffic. While it runs, "
                                      "every line goes through it, so lines can't be combined and speed tests fail. "
                                      f"Quit the {cap[0]['name']} app (or turn off its TUN / system-proxy mode), "
                                      "then press \u2728 Adjust best.")
            if not self._warn_shown:
                self.warn.pack(fill="x", pady=(12, 0), before=self.graph_card)
                self._warn_shown = True
        elif self._warn_shown:
            self.warn.pack_forget()
            self._warn_shown = False

        # Adjust best progress
        if optimizing:
            self.best_btn.style(f"\u2728  Adjusting... {opt.n}/{len(opt.lines)}" if opt.step != "all lines together"
                                else "\u2728  Adjusting... together")
            cur = opt.current
            now_mbps = cur.total() if cur is not None and not cur.done else 0.0
            self.test_lbl.config(text=f"Testing {opt.step}  \u00b7  {now_mbps:.1f} Mbps", fg=CYAN)
            if t is not None:
                t._reported = True
        elif opt is not None and not opt._reported:
            if t is not None:
                t._reported = True
            self._finish_optimizer(opt)

        # speed test / live test state
        if optimizing:
            pass
        elif testing:
            left = max(0, int(t.seconds - t.elapsed() + 0.99))
            if t.live:
                self.test_btn.style("\u26a1  Live...")
                rate = self.live_bytes / max(1.0, now - self.live_started) * 3600
                self.test_lbl.config(fg=CYAN, text=f"\u25cf LIVE  \u00b7  {t.total():.1f} Mbps combined  \u00b7  "
                                                   f"round {self.live_rounds + 1}  \u00b7  {human(self.live_bytes)} used"
                                                   + (f" (~{human(rate)}/hour)" if self.live_rounds else ""))
            else:
                self.test_btn.style(f"\u26a1  Testing... {left}s")
                self.test_lbl.config(text=f"combined so far: {t.total():.1f} Mbps", fg=CYAN)
        elif t is not None and not t._reported:
            t._reported = True
            used = sum(t.bytes.values())
            self.test_bytes += used
            results = {i: t.mbps(i) for i in t.bytes}
            for i, m in results.items():
                if m > 0.05:
                    self.tested[i] = m
                    self.line_errors.pop(i, None)
                else:
                    self.tested.pop(i, None)
                    self.line_errors[i] = t.errors.get(i, "no data received")
            tot = sum(results.values())
            self.max_total = tot if tot > 0.05 else None
            self.max_lines = sum(1 for m in results.values() if m > 0.05)
            if t.live:
                self.live_rounds += 1
                self.live_bytes += used
                self._apply_weights(results, smooth=True)
            else:
                self.test_lbl.config(text=f"Last test: {tot:.1f} Mbps combined" if tot > 0.05
                                     else "Last test failed", fg=GREEN if tot > 0.05 else RED)
                if self._optimize:
                    self._optimize = False
                    for i, m in results.items():  # drop lines that could not load anything
                        if m <= 0.05 and i in self.vars:
                            self.vars[i].set(False)
                    if self._apply_weights(results):
                        good = [i for i in results if results[i] > 0.05]
                        pct = split_percent({i: self.weights[i].get() for i in good})
                        parts = ", ".join(f"{self.ifaces[i]['name']} {pct[i]}%" for i in good if i in self.ifaces)
                        self.notify(f"\u2728  Best setup: {parts}  \u00b7  {tot:.1f} Mbps combined", GREEN)
                    else:
                        why = next(iter(t.errors.values()), "no data received")
                        self.notify(f"Could not test the lines: {why[:220]}", RED)
                elif tot > 0:
                    best = max(results, key=results.get)
                    self.notify(f"\u2713  Combined: {tot:.1f} Mbps  \u00b7  fastest line: "
                                f"{self.ifaces.get(best, {}).get('name', '?')} ({results[best]:.1f})", GREEN)
                else:
                    why = next(iter(t.errors.values()), "no data received")
                    self.notify(f"Speed test failed: {why[:220]}", RED)
        if self._pending_opt and not testing and not optimizing:
            self._start_optimizer()
        elif not testing and not optimizing and not (self.opt is not None and not self.opt.done):
            if self.live_var.get():
                lines = self.pool()
                if lines:
                    self.test = SpeedTest(lines, seconds=6, conns=2, live=True)
                    self.test.start()
                else:
                    self.live_var.set(False)
            else:
                self.test_btn.style("\u26a1  Speed test")
                if self.test_lbl.cget("fg") == CYAN:
                    self.test_lbl.config(text=f"Live test stopped  \u00b7  {human(self.live_bytes)} used", fg=MUTED)

        self._tick_download(dt)
        if self.tray is not None:
            self._tray_commands()
            if now - self._tip_at > 2:
                self._tip_at = now
                mx = f"  \u00b7  max {self.max_total:.0f}" if self.max_total else ""
                self.tray.set_tip(f"{APP_NAME}\n\u2193 {total_down:.1f} Mbps now{mx}\n"
                                  f"{online} line{'s' if online != 1 else ''} online"
                                  + ("  \u00b7  browsing ON" if self.proxy and self.proxy.running else ""))
        try:
            if self.root.winfo_exists():
                self.root.after(500, self.tick)
        except Exception:
            pass

    def _tick_download(self, dt):
        d = self.dl
        if not d:
            return
        with d.lock:
            done, tot = d.done, d.total
        self.dl_rate = 0.55 * self.dl_rate + 0.45 * ((done - self.dl_prev) / dt)
        self.dl_prev = done
        name = os.path.basename(d.path) if d.path else ""
        if d.failed:
            self.bar.set(self.bar.v, RED)
            self.dl_lbl.config(text=f"Failed: {d.error}", fg=RED)
            self.dl_btn.style("Download", BLUE)
        elif d.cancelled and not d.is_alive():
            self.dl_lbl.config(text="Cancelled.", fg=AMBER)
            self.dl_btn.style("Download", BLUE)
        elif d.state == "Done":
            self.bar.set(1, GREEN)
            self.dl_lbl.config(text=f"✓  {name}  ·  {human(done)}", fg=GREEN)
            self.dl_btn.style("Download", BLUE)
            if not self.open_btn.winfo_ismapped():
                self.open_btn.pack(side="right")
        else:
            pct = done / tot if tot else 0
            self.bar.set(pct)
            size = f"{human(done)} / {human(tot)}" if tot else human(done)
            self.dl_lbl.config(fg=FG, text=f"{name}  ·  {pct*100:.0f}%  ·  {size}  ·  "
                                           f"{self.dl_rate*8/1e6:.1f} Mbps")


def show_error(text):
    try:
        log = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "wan_combiner_error.txt")
        with open(log, "w", encoding="utf-8") as f:
            f.write(text)
    except Exception:
        pass
    try:
        ctypes.windll.user32.MessageBoxW(None, text[-1800:], "WAN Combiner - error", 0x10)
    except Exception:
        print(text)


def main():
    import traceback
    if tk is None:
        show_error("tkinter is missing. Reinstall Python from python.org (it includes tkinter).")
        sys.exit(1)
    try:
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
        try:  # own taskbar identity, so Windows shows our logo instead of Python's
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("WANCombiner.App")
        except Exception:
            pass
        root = tk.Tk()
        for base in (getattr(sys, "_MEIPASS", ""), os.path.dirname(os.path.abspath(sys.argv[0]))):
            ico = os.path.join(base, "wan_combiner.ico") if base else ""
            if ico and os.path.exists(ico):
                try:
                    root.iconbitmap(default=ico)
                    break
                except Exception:
                    pass
        root.report_callback_exception = lambda *a: show_error("".join(traceback.format_exception(*a)))
        app = App(root)
        if "--tray" in sys.argv and app.tray is not None:
            root.withdraw()
        root.mainloop()
    except Exception:
        show_error(traceback.format_exc())


# App logo (PNG, base64) - window icon and header mark.
LOGO_40 = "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"
TRAY_ICO = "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"
LOGO_64 = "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"


if __name__ == "__main__":
    main()
