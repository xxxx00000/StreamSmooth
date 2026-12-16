"""Lightweight pure-stdlib local Smart DNS proxy for PCDN blocking and selective IPv6 filtering."""

from __future__ import annotations

import atexit
import collections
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

# Official video CDN suffixes where AAAA (IPv6) can optionally be suppressed
# to prevent late-evening cross-province IPv6 routing or edge PCDN fallback.
VIDEO_IPV6_FILTER_SUFFIXES: tuple[str, ...] = (
    "bilivideo.com",
    "bilivideo.cn",
    "hdslb.com",
    "douyinvod.com",
    "douyincdn.com",
    "bytevcloudapi.com",
    "zjcdn.com",
    "amemv.com",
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
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstreams = upstreams or ["223.5.5.5", "119.29.29.29"]
        self.filter_video_ipv6 = filter_video_ipv6
        self.custom_rules: list[str] = list(custom_rules or [])
        self.cache_capacity = cache_capacity

        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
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

    def start(self) -> int:
        """Bind UDP socket and launch background listener thread. Returns bound port."""
        with self._lock:
            if self._sock is not None:
                return self.bound_port or self.listen_port
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.listen_host, self.listen_port))
            sock.settimeout(0.4)
            self._sock = sock
            self.bound_port = sock.getsockname()[1]
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._serve_loop, name="SmartDnsServer", daemon=True)
            self._thread.start()
            return self.bound_port

    def stop(self) -> None:
        """Stop the DNS listener cleanly."""
        self._stop_event.set()
        with self._lock:
            sock = self._sock
            self._sock = None
            self.bound_port = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

    def is_running(self) -> bool:
        return self._sock is not None and not self._stop_event.is_set()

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
            return {
                "running": self.is_running(),
                "listen": f"{self.listen_host}:{self.bound_port or self.listen_port}",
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

    def _serve_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                packet, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_packet,
                args=(sock, packet, addr),
                daemon=True,
            ).start()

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

        # QTYPE 28 = AAAA; QTYPE 65 = HTTPS (can carry ipv6hint, keep forwarding or let AAAA be filtered)
        if filter_v6 and qtype == 28 and should_filter_aaaa(qname):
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

    def _self_test_local_dns(self) -> bool:
        """Verify local 127.0.0.1:53 responds properly before switching Windows DNS."""
        query = build_dns_query("probe.mcdn.bilivideo.cn", qtype=1)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        try:
            s.sendto(query, ("127.0.0.1", 53))
            resp, _ = s.recvfrom(1024)
            if len(resp) < 12:
                return False
            _, flags, _, _, _, _ = struct.unpack("!HHHHHH", resp[:12])
            return (flags & 0x0F) == 3  # NXDOMAIN
        except OSError:
            return False
        finally:
            s.close()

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

            # Snapshot original DNS servers (only if not already pointing exclusively to 127.0.0.1)
            v4_orig = [s for s in (info.get("v4_servers") or []) if s != "127.0.0.1"]
            v6_orig = list(info.get("v6_servers") or [])
            upstreams = [ip for ip in v4_orig if self._is_valid_ipv4(ip) and not ip.startswith("127.")]
            for fallback in ("223.5.5.5", "119.29.29.29"):
                if fallback not in upstreams:
                    upstreams.append(fallback)

            self.backup_mgr.save_original(
                self.BACKUP_KEY,
                {
                    "alias": alias,
                    "v4_servers": info.get("v4_servers") or [],
                    "v6_servers": v6_orig,
                    "dhcp": info.get("dhcp", "Enabled"),
                },
            )

            srv = SmartDnsServer(
                listen_host="127.0.0.1",
                listen_port=53,
                upstreams=upstreams,
                filter_video_ipv6=filter_video_ipv6,
                custom_rules=custom_rules,
            )
            try:
                srv.start()
            except OSError as exc:
                raise RuntimeError(
                    f"无法绑定本地 53 端口（可能已有其他 DNS 服务占用，或缺少管理员权限）: {exc}"
                ) from exc

            if not self._self_test_local_dns():
                srv.stop()
                raise RuntimeError("本地 Smart DNS 自检未通过，已中止切换系统 DNS 以防止断网")

            safe_alias = alias.replace("'", "''")
            # Point IPv4 DNS to 127.0.0.1 and clear IPv6 DNS (to ::1 or reset? Clearing IPv6 DNS prevents Windows
            # from bypassing 127.0.0.1 via router SLAAC/RDNSS fe80::x)
            ps_set = f"""
            Set-DnsClientServerAddress -InterfaceAlias '{safe_alias}' -ServerAddresses ('127.0.0.1') -ErrorAction Stop
            ipconfig /flushdns | Out-Null
            """
            proc = _run_ps(ps_set)
            if proc.returncode != 0:
                srv.stop()
                raise RuntimeError(f"设置网卡 DNS 失败（请确认已使用管理员权限运行）: {proc.stderr.strip()}")

            self.server = srv
            self._active_alias = alias
            self.backup_mgr.log("INFO", "DNS_GUARD_ENABLE", f"接口 {alias} 已启用 Smart DNS (IPv6视频过滤={filter_video_ipv6})")
            return {"ok": True, "message": f"已在 {alias} 启用 PCDN 泛域名拦截守护", "status": self.get_status()}

    def disable(self) -> dict[str, Any]:
        with self._lock:
            orig = self.backup_mgr.get_original(self.BACKUP_KEY)
            restored_msg = "已停止 Smart DNS"
            if isinstance(orig, dict) and orig.get("alias"):
                alias = orig["alias"].replace("'", "''")
                v4 = [s for s in (orig.get("v4_servers") or []) if s != "127.0.0.1"]
                v6 = list(orig.get("v6_servers") or [])
                dhcp = orig.get("dhcp", "Enabled")
                cmds = []
                if dhcp == "Enabled" and not v6:
                    cmds.append(f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ResetServerAddresses -ErrorAction SilentlyContinue")
                else:
                    if v4:
                        addrs = ",".join(f"'{x}'" for x in v4)
                        cmds.append(f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ServerAddresses @({addrs}) -ErrorAction SilentlyContinue")
                    else:
                        cmds.append(f"Set-DnsClientServerAddress -InterfaceAlias '{alias}' -ResetServerAddresses -ErrorAction SilentlyContinue")
                cmds.append("ipconfig /flushdns | Out-Null")
                _run_ps("; ".join(cmds))
                self.backup_mgr.clear_backup(self.BACKUP_KEY)
                restored_msg = f"已停止 Smart DNS 并还原 {orig['alias']} 原始 DNS"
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
