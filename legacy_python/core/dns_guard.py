"""Lightweight pure-stdlib local Smart DNS proxy for PCDN blocking and selective IPv6 filtering."""

from __future__ import annotations

import atexit
import collections
import concurrent.futures
import ctypes
import fnmatch
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import threading
import time
from datetime import datetime
from typing import Any

from core.backup_manager import BackupManager

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _disable_udp_connreset(sock: socket.socket) -> None:
    """Prevent Windows WSAECONNRESET (10054) from killing UDP server recvfrom() loops."""
    if os.name != "nt":
        return
    try:
        sio_udp_connreset = 0x9800000C
        val = ctypes.c_int(0)
        out = ctypes.c_ulong(0)
        ctypes.windll.ws2_32.WSAIoctl(
            sock.fileno(),
            sio_udp_connreset,
            ctypes.byref(val),
            ctypes.sizeof(val),
            None,
            0,
            ctypes.byref(out),
            None,
            None,
        )
    except Exception:
        pass

DEFAULT_PCDN_SUFFIXES: tuple[str, ...] = (
    "mcdn.bilivideo.cn",
    "mcdn.bilivideo.com",
    "szbdyd.com",
    "pcdn.bilivideo.cn",
    "pcdn.bilivideo.com",
    "p2p.douyucdn.cn",
    "pull-hs-f5-hot.flive.douyincdn.com",
)

DEFAULT_PCDN_PATTERNS: tuple[str, ...] = (
    "*pcdn*.biliapi.net",
    "*pcdn*.bilivideo.cn",
    "*pcdn*.bilivideo.com",
    "*pcdn*.douyincdn.com",
    "*pcdn*.bytefcdn.com",
    "*.v1d.szbdyd.com",
)

# Official video CDN suffixes where AAAA (IPv6) & HTTPS (QTYPE 65) can be suppressed
# to prevent late-evening cross-province IPv6 routing or edge PCDN fallback.
VIDEO_IPV6_FILTER_SUFFIXES: tuple[str, ...] = (
    "bilivideo.com",
    "bilivideo.cn",
    "hdslb.com",
    "douyinvod.com",
    "douyincdn.com",
    "douyin.com",
    "douyinpic.com",
    "bytevcloudapi.com",
    "bytefcdn.com",
    "byteimg.com",
    "zjcdn.com",
    "zjbyte.net",
    "amemv.com",
    "ixigua.com",
    "queniusy.com",
    "bytedns1.com",
    "cdnhwc2.com",
    "toutiaovod.com",
    "bdurl.net",
    "snssdk.com",
    "volces.com",
)

OFFICIAL_CDN_WHITELIST_PREFIXES: tuple[str, ...] = (
    "upos-sz-mirror",
    "upos-hz-mirror",
    "upos-tf-mirror",
    "www.bilibili.com",
    "api.bilibili.com",
    "www.douyin.com",
)


def _decode_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 domain name (supporting compression pointers) starting at offset."""
    labels: list[str] = []
    jumped = False
    end_offset = offset
    visited: set[int] = set()
    length = len(packet)

    while offset < length:
        if offset in visited:
            raise ValueError("DNS name compression loop")
        visited.add(offset)
        size = packet[offset]
        if size == 0:
            if not jumped:
                end_offset = offset + 1
            break
        if (size & 0xC0) == 0xC0:
            if offset + 1 >= length:
                raise ValueError("Truncated DNS pointer")
            ptr = ((size & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                end_offset = offset + 2
            offset = ptr
            jumped = True
            continue
        if size > 63 or offset + 1 + size > length:
            raise ValueError("Invalid DNS label length")
        label = packet[offset + 1 : offset + 1 + size].decode("ascii", errors="replace")
        labels.append(label)
        offset += 1 + size
        if not jumped:
            end_offset = offset

    return ".".join(labels).lower().strip("."), end_offset


def parse_dns_question(packet: bytes) -> tuple[int, str, int, int, int]:
    """Parse DNS header + first question.

    Returns (txid, qname, qtype, qclass, question_end_offset).
    """
    if len(packet) < 12:
        raise ValueError("DNS packet shorter than 12 bytes")
    txid, _flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        raise ValueError("DNS packet contains no questions")
    qname, qend = _decode_dns_name(packet, 12)
    if qend + 4 > len(packet):
        raise ValueError("Truncated DNS question tail")
    qtype, qclass = struct.unpack("!HH", packet[qend : qend + 4])
    return txid, qname, qtype, qclass, qend + 4


def _build_minimal_header_response(query: bytes, qend: int, rcode: int) -> bytes:
    """Construct a standard DNS response preserving only the first question section."""
    txid, req_flags, _qd, _an, _ns, _ar = struct.unpack("!HHHHHH", query[:12])
    rd = req_flags & 0x0100
    # QR=1 (0x8000), AA=1 (0x0400), RA=1 (0x0080), preserve RD, set RCODE
    resp_flags = 0x8480 | rd | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0)
    return header + query[12:qend]


def build_nxdomain_response(query: bytes, qend: int | None = None) -> bytes:
    """Build an instant RCODE=3 (NXDOMAIN) response for a blocked PCDN query."""
    if qend is None:
        _, _, _, _, qend = parse_dns_question(query)
    return _build_minimal_header_response(query, qend, rcode=3)


def build_empty_noerror_response(query: bytes, qend: int | None = None) -> bytes:
    """Build an instant RCODE=0 (NOERROR, ANCOUNT=0) response for filtered AAAA queries."""
    if qend is None:
        _, _, _, _, qend = parse_dns_question(query)
    return _build_minimal_header_response(query, qend, rcode=0)


def build_dns_query(domain: str, qtype: int = 1, txid: int | None = None) -> bytes:
    """Encode a simple RFC 1035 DNS query packet (useful for self-tests and probes)."""
    if txid is None:
        txid = int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in domain.strip(".").split(".")
        if part
    )
    return header + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def is_pcdn_domain(qname: str, custom_rules: list[str] | None = None) -> bool:
    """Return True if qname matches any known or custom PCDN/MCDN rule."""
    host = qname.strip(".").lower()
    if not host:
        return False

    for prefix in OFFICIAL_CDN_WHITELIST_PREFIXES:
        if host.startswith(prefix):
            return False

    for suffix in DEFAULT_PCDN_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return True

    for pattern in DEFAULT_PCDN_PATTERNS:
        if fnmatch.fnmatchcase(host, pattern):
            return True

    # Dynamic IP-encoded bilivideo/pcdn nodes such as xy111x222x33x44xy.mcdn...
    if re.search(r"(^|\.)(xy\d+x|p2p|pcdn)[a-z0-9-]*\.(bilivideo|biliapi|douyincdn)\.", host):
        return True

    if custom_rules:
        for rule in custom_rules:
            r = rule.strip().lower()
            if not r or r.startswith("#"):
                continue
            if "*" in r or "?" in r:
                if fnmatch.fnmatchcase(host, r):
                    return True
            elif host == r or host.endswith("." + r):
                return True

    return False


def should_filter_aaaa(qname: str) -> bool:
    """Return True if qname belongs to Bilibili/Douyin video CDN domains for AAAA suppression."""
    host = qname.strip(".").lower()
    if not host:
        return False
    return any(host == suffix or host.endswith("." + suffix) for suffix in VIDEO_IPV6_FILTER_SUFFIXES)


class SmartDnsServer:
    """Local UDP DNS proxy implementing wildcard PCDN blocking, selective AAAA filtering, and LRU caching."""

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        upstreams: list[str] | None = None,
        filter_video_ipv6: bool = True,
        custom_rules: list[str] | None = None,
        cache_capacity: int = 1024,
        enable_ipv6_listener: bool = True,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstreams = upstreams or ["223.5.5.5", "119.29.29.29"]
        self.filter_video_ipv6 = filter_video_ipv6
        self.custom_rules: list[str] = list(custom_rules or [])
        self.cache_capacity = cache_capacity
        self.enable_ipv6_listener = enable_ipv6_listener

        self._sock: socket.socket | None = None
        self._sock6: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._thread6: threading.Thread | None = None
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None
        self._stop_event = threading.Event()
        self._lock = threading.RLock()

        # cache key -> (expires_at_monotonic, raw_response_without_txid)
        self._cache: collections.OrderedDict[tuple[str, int, int], tuple[float, bytes]] = (
            collections.OrderedDict()
        )
        self._stats = {
            "total_queries": 0,
            "pcdn_blocked": 0,
            "aaaa_filtered": 0,
            "cache_hits": 0,
            "upstream_errors": 0,
        }
        self._recent_events: collections.deque[dict[str, str]] = collections.deque(maxlen=60)
        self.bound_port: int | None = None
        self.bound_port6: int | None = None

    def start(self) -> int:
        """Bind UDP sockets (IPv4 + optional IPv6 [::1]) and launch listener threads. Returns IPv4 bound port."""
        with self._lock:
            if self._sock is not None:
                return self.bound_port or self.listen_port
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
            except OSError:
                pass
            _disable_udp_connreset(sock)
            sock.bind((self.listen_host, self.listen_port))
            sock.settimeout(0.4)
            self._sock = sock
            self.bound_port = sock.getsockname()[1]
            self._stop_event.clear()
            self._executor = concurrent.futures.ThreadPoolExecutor(
                max_workers=32, thread_name_prefix="DnsWorker"
            )
            self._thread = threading.Thread(
                target=self._serve_loop,
                args=(sock,),
                name="SmartDnsServerV4",
                daemon=True,
            )
            self._thread.start()

            if self.enable_ipv6_listener and self.listen_host == "127.0.0.1":
                try:
                    sock6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    sock6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        sock6.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
                    except OSError:
                        pass
                    if hasattr(socket, "IPV6_V6ONLY"):
                        sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    _disable_udp_connreset(sock6)
                    sock6.bind(("::1", self.listen_port))
                    sock6.settimeout(0.4)
                    self._sock6 = sock6
                    self.bound_port6 = sock6.getsockname()[1]
                    self._thread6 = threading.Thread(
                        target=self._serve_loop,
                        args=(sock6,),
                        name="SmartDnsServerV6",
                        daemon=True,
                    )
                    self._thread6.start()
                except OSError:
                    self._sock6 = None
                    self.bound_port6 = None

            return self.bound_port

    def stop(self) -> None:
        """Stop IPv4 and IPv6 DNS listeners cleanly."""
        self._stop_event.set()
        with self._lock:
            sock = self._sock
            sock6 = self._sock6
            executor = self._executor
            self._sock = None
            self._sock6 = None
            self._executor = None
            self.bound_port = None
            self.bound_port6 = None
        for s in (sock, sock6):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        for th in (self._thread, self._thread6):
            if th is not None and th.is_alive():
                th.join(timeout=2.0)
        self._thread = None
        self._thread6 = None
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)

    def is_running(self) -> bool:
        return bool(
            self._sock is not None
            and not self._stop_event.is_set()
            and self._thread is not None
            and self._thread.is_alive()
        )

    def set_options(
        self,
        filter_video_ipv6: bool | None = None,
        custom_rules: list[str] | None = None,
    ) -> None:
        with self._lock:
            if filter_video_ipv6 is not None:
                self.filter_video_ipv6 = bool(filter_video_ipv6)
            if custom_rules is not None:
                self.custom_rules = list(custom_rules)
            self._cache.clear()

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            listen_str = f"{self.listen_host}:{self.bound_port or self.listen_port}"
            if self._sock6 is not None:
                listen_str += f" + [::1]:{self.bound_port6 or self.listen_port}"
            return {
                "running": self.is_running(),
                "listen": listen_str,
                "ipv6_listening": bool(
                    self._sock6 is not None
                    and self._thread6 is not None
                    and self._thread6.is_alive()
                ),
                "filter_video_ipv6": self.filter_video_ipv6,
                "upstreams": list(self.upstreams),
                "custom_rules": list(self.custom_rules),
                "stats": dict(self._stats),
                "recent_events": list(self._recent_events),
            }

    def _record_event(self, qname: str, qtype: int, action: str, detail: str) -> None:
        qtype_label = {1: "A", 28: "AAAA", 5: "CNAME", 65: "HTTPS"}.get(qtype, str(qtype))
        with self._lock:
            self._recent_events.appendleft(
                {
                    "time": datetime.now().strftime("%H:%M:%S"),
                    "domain": qname,
                    "qtype": qtype_label,
                    "action": action,
                    "detail": detail,
                }
            )

    def _serve_loop(self, sock: socket.socket) -> None:
        while not self._stop_event.is_set():
            try:
                packet, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue
            except OSError as exc:
                if self._stop_event.is_set() or getattr(exc, "winerror", None) in (10004, 10038):
                    break
                continue
            executor = self._executor
            if executor is not None:
                try:
                    executor.submit(self._handle_packet, sock, packet, addr)
                except RuntimeError:
                    break

    def _handle_packet(self, sock: socket.socket, packet: bytes, addr: tuple[str, int]) -> None:
        try:
            txid, qname, qtype, qclass, qend = parse_dns_question(packet)
        except ValueError:
            return

        with self._lock:
            self._stats["total_queries"] += 1
            filter_v6 = self.filter_video_ipv6
            custom = list(self.custom_rules)

        if is_pcdn_domain(qname, custom):
            resp = build_nxdomain_response(packet, qend)
            with self._lock:
                self._stats["pcdn_blocked"] += 1
            self._record_event(qname, qtype, "BLOCKED_PCDN", "NXDOMAIN (<1ms)")
            self._safe_send(sock, resp, addr)
            return

        # QTYPE 28 = AAAA, QTYPE 65 = HTTPS (carries ipv6hint/h3 that WebView2 uses to bypass AAAA filtering)
        if filter_v6 and qtype in (28, 65) and should_filter_aaaa(qname):
            resp = build_empty_noerror_response(packet, qend)
            with self._lock:
                self._stats["aaaa_filtered"] += 1
            self._record_event(qname, qtype, "FILTERED_IPV6", "强制视频走IPv4商业CDN")
            self._safe_send(sock, resp, addr)
            return

        cache_key = (qname, qtype, qclass)
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(cache_key)
            if cached is not None:
                exp, body_without_txid = cached
                if exp > now:
                    self._cache.move_to_end(cache_key)
                    self._stats["cache_hits"] += 1
                    resp = struct.pack("!H", txid) + body_without_txid
                    self._safe_send(sock, resp, addr)
                    return
                del self._cache[cache_key]

        upstream_resp = self._forward_race(packet)
        if upstream_resp is None or len(upstream_resp) < 12:
            with self._lock:
                self._stats["upstream_errors"] += 1
            self._record_event(qname, qtype, "UPSTREAM_ERR", "上游超时")
            # Return SERVFAIL (RCODE=2)
            resp = _build_minimal_header_response(packet, qend, rcode=2)
            self._safe_send(sock, resp, addr)
            return

        with self._lock:
            if len(self._cache) >= self.cache_capacity:
                self._cache.popitem(last=False)
            self._cache[cache_key] = (now + 45.0, upstream_resp[2:])
        if any(tag in qname for tag in ("bilibili", "bilivideo", "douyin", "hdslb")):
            self._record_event(qname, qtype, "ALLOWED", "已放行至商业CDN")
        self._safe_send(sock, upstream_resp, addr)

    @staticmethod
    def _safe_send(sock: socket.socket, data: bytes, addr: tuple[str, int]) -> None:
        try:
            sock.sendto(data, addr)
        except OSError:
            pass

    def _forward_race(self, query: bytes) -> bytes | None:
        """Query upstreams concurrently and return the first valid DNS response."""
        result_box: list[bytes] = []
        done = threading.Event()

        def _query_one(ip: str) -> None:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.8)
            try:
                s.sendto(query, (ip, 53))
                data, _ = s.recvfrom(4096)
                if len(data) >= 12 and not done.is_set():
                    result_box.append(data)
                    done.set()
            except OSError:
                pass
            finally:
                s.close()

        threads: list[threading.Thread] = []
        for up in self.upstreams[:3]:
            t = threading.Thread(target=_query_one, args=(up,), daemon=True)
            t.start()
            threads.append(t)

        done.wait(timeout=2.0)
        return result_box[0] if result_box else None


def _run_ps(script: str, timeout: int = 12) -> subprocess.CompletedProcess[str]:
    wrapped = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + script
    return subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapped],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )


class SystemDnsBinder:
    """Safely binds a Windows network interface DNS to local SmartDnsServer and guarantees restoration."""

    BACKUP_KEY = "system_dns_config"

    def __init__(self, backup_mgr: BackupManager) -> None:
        self.backup_mgr = backup_mgr
        self.server: SmartDnsServer | None = None
        self._active_alias: str | None = None
        self._lock = threading.RLock()
        atexit.register(self.emergency_restore)

    @staticmethod
    def _detect_primary_interface() -> dict[str, Any]:
        ps = """
        $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
        if (-not $route) { exit 1 }
        $alias = $route.InterfaceAlias
        $v4 = @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
        $v6 = @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses
        $dhcp = (Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
        @{
            alias = $alias
            v4_servers = @($v4)
            v6_servers = @($v6)
            dhcp = [string]$dhcp
        } | ConvertTo-Json -Compress
        """
        proc = _run_ps(ps)
        if proc.returncode != 0 or not proc.stdout.strip():
            raise RuntimeError("未能检测到活动的默认网络适配器")
        return json.loads(proc.stdout.strip())

    def _self_test_local_dns(self, test_ipv6: bool = False) -> bool:
        """Verify local 127.0.0.1:53 (and optionally [::1]:53) responds properly before switching Windows DNS."""
        query = build_dns_query("probe.mcdn.bilivideo.cn", qtype=1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        try:
            s.sendto(query, ("127.0.0.1", 53))
            resp, _ = s.recvfrom(1024)
            if len(resp) < 12:
                return False
            _, flags, _, _, _, _ = struct.unpack("!HHHHHH", resp[:12])
            if (flags & 0x0F) != 3:
                return False
        except OSError:
            return False
        finally:
            s.close()

        if test_ipv6:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            s6.settimeout(1.5)
            try:
                s6.sendto(query, ("::1", 53))
                resp6, _ = s6.recvfrom(1024)
                if len(resp6) < 12:
                    return False
                _, flags6, _, _, _, _ = struct.unpack("!HHHHHH", resp6[:12])
                if (flags6 & 0x0F) != 3:
                    return False
            except OSError:
                return False
            finally:
                s6.close()

        return True

    def enable(
        self,
        filter_video_ipv6: bool = True,
        custom_rules: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            if self.server is not None and self.server.is_running():
                self.server.set_options(filter_video_ipv6=filter_video_ipv6, custom_rules=custom_rules)
                return {"ok": True, "message": "Smart DNS 守护已在运行，配置已热更新", "status": self.get_status()}

            info = self._detect_primary_interface()
            alias = info["alias"]

            # Snapshot original DNS servers (only if not already pointing to loopback)
            v4_orig = [s for s in (info.get("v4_servers") or []) if s != "127.0.0.1"]
            v6_orig = [s for s in (info.get("v6_servers") or []) if s != "::1"]
            upstreams = [ip for ip in v4_orig if self._is_valid_ipv4(ip) and not ip.startswith("127.")]
            for fallback in ("223.5.5.5", "119.29.29.29"):
                if fallback not in upstreams:
                    upstreams.append(fallback)

            self.backup_mgr.save_original(
                self.BACKUP_KEY,
                {
                    "alias": alias,
                    "v4_servers": info.get("v4_servers") or [],
                    "v6_servers": info.get("v6_servers") or [],
                    "dhcp": info.get("dhcp", "Enabled"),
                },
            )

            srv = SmartDnsServer(
                listen_host="127.0.0.1",
                listen_port=53,
                upstreams=upstreams,
                filter_video_ipv6=filter_video_ipv6,
                custom_rules=custom_rules,
                enable_ipv6_listener=True,
            )
            try:
                srv.start()
            except OSError as exc:
                raise RuntimeError(
                    f"无法绑定本地 53 端口（可能已有其他 DNS 服务占用，或缺少管理员权限）: {exc}"
                ) from exc

            has_v6 = srv._sock6 is not None
            if not self._self_test_local_dns(test_ipv6=has_v6):
                srv.stop()
                raise RuntimeError("本地 Smart DNS 自检未通过，已中止切换系统 DNS 以防止断网")

            safe_alias = alias.replace("'", "''")
            # Bind BOTH IPv4 (127.0.0.1) and IPv6 (::1) so Windows 11 cannot bypass via router fe80::* DNS
            server_list = "@('127.0.0.1', '::1')" if has_v6 else "@('127.0.0.1')"
            ps_set = f"""
            Set-DnsClientServerAddress -InterfaceAlias '{safe_alias}' -ServerAddresses {server_list} -ErrorAction Stop
            ipconfig /flushdns | Out-Null
            """
            proc = _run_ps(ps_set)
            if proc.returncode != 0:
                srv.stop()
                raise RuntimeError(f"设置网卡 DNS 失败（请确认已使用管理员权限运行）: {proc.stderr.strip()}")

            self.server = srv
            self._active_alias = alias
            mode_label = "IPv4+IPv6 双栈" if has_v6 else "IPv4"
            self.backup_mgr.log(
                "INFO",
                "DNS_GUARD_ENABLE",
                f"接口 {alias} 已启用 Smart DNS（{mode_label}，视频IPv6过滤={filter_video_ipv6}）",
            )
            return {"ok": True, "message": f"已在 {alias} 启用 {mode_label} PCDN 拦截守护", "status": self.get_status()}

    def disable(self) -> dict[str, Any]:
        with self._lock:
            orig = self.backup_mgr.get_original(self.BACKUP_KEY)
            restored_msg = "已停止 Smart DNS"
            if isinstance(orig, dict) and orig.get("alias"):
                alias = orig["alias"].replace("'", "''")
                v4 = [s for s in (orig.get("v4_servers") or []) if s != "127.0.0.1"]
                v6 = [s for s in (orig.get("v6_servers") or []) if s != "::1"]
                dhcp = orig.get("dhcp", "Enabled")
                cmds = []
                if dhcp == "Enabled":
                    # ResetServerAddresses restores both IPv4 DHCP DNS and IPv6 router RDNSS cleanly
                    cmds.append(f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ResetServerAddresses -ErrorAction SilentlyContinue")
                else:
                    static_all = v4 + v6
                    if static_all:
                        addrs = ",".join(f"'{x}'" for x in static_all)
                        cmds.append(f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ServerAddresses @({addrs}) -ErrorAction SilentlyContinue")
                    else:
                        cmds.append(f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ResetServerAddresses -ErrorAction SilentlyContinue")
                cmds.append("ipconfig /flushdns | Out-Null")
                _run_ps("; ".join(cmds))
                self.backup_mgr.clear_backup(self.BACKUP_KEY)
                restored_msg = f"已停止 Smart DNS 并还原 {orig['alias']} 原始 IPv4/IPv6 DNS"
            elif self._active_alias:
                safe_alias = self._active_alias.replace("'", "''")
                _run_ps(
                    f"Set-DnsClientServerAddress -InterfaceAlias '{safe_alias}' -ResetServerAddresses -ErrorAction SilentlyContinue; ipconfig /flushdns | Out-Null"
                )

            if self.server is not None:
                self.server.stop()
                self.server = None
            self._active_alias = None
            self.backup_mgr.log("INFO", "DNS_GUARD_DISABLE", restored_msg)
            return {"ok": True, "message": restored_msg, "status": self.get_status()}

    def emergency_restore(self) -> None:
        """Called by atexit / shutdown handlers to ensure system DNS is never left pointing to a dead port."""
        try:
            if self.server is not None or self.backup_mgr.has_backup(self.BACKUP_KEY):
                self.disable()
        except Exception:
            pass

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            if self.server is not None:
                data = self.server.get_status()
                data["interface_alias"] = self._active_alias
                return data
            return {
                "running": False,
                "listen": "127.0.0.1:53",
                "filter_video_ipv6": True,
                "upstreams": ["223.5.5.5", "119.29.29.29"],
                "custom_rules": [],
                "interface_alias": None,
                "stats": {
                    "total_queries": 0,
                    "pcdn_blocked": 0,
                    "aaaa_filtered": 0,
                    "cache_hits": 0,
                    "upstream_errors": 0,
                },
                "recent_events": [],
            }

    @staticmethod
    def _is_valid_ipv4(value: str) -> bool:
        try:
            return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
        except ValueError:
            return False
