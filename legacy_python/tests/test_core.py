"""Unit tests for StreamSmooth core modules and UI standards (non-destructive)."""

from __future__ import annotations

import re
import socket
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.autostart import build_launch_command, get_autostart_status
from core.backup_manager import BackupManager
from core.diagnostics import DiagnosticsEngine
from core.dns_guard import (
    SmartDnsServer,
    build_dns_query,
    build_empty_noerror_response,
    build_nxdomain_response,
    is_pcdn_domain,
    parse_dns_question,
    should_filter_aaaa,
)
from core.net_optimizer import generate_clash_pcdn_rules, select_video_client_paths
from core.settings_manager import DEFAULT_SETTINGS, SettingsManager


class TestBackupManager(unittest.TestCase):
    def test_first_write_wins_and_log_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bm = BackupManager(base_dir=tmp)
            self.assertTrue(bm.save_original("mpo", None))
            self.assertFalse(bm.save_original("mpo", 5))
            self.assertIsNone(bm.get_original("mpo"))

            self.assertTrue(bm.save_original("dns", ["192.168.5.1"]))
            bm2 = BackupManager(base_dir=tmp)
            self.assertEqual(bm2.get_original("dns"), ["192.168.5.1"])

            bm2.log("info", "TEST_ACTION", "details")
            logs = bm2.get_logs(10)
            self.assertEqual(len(logs), 1)
            self.assertEqual(logs[0]["action"], "TEST_ACTION")

            bm2.clear_backup("dns")
            self.assertFalse(bm2.has_backup("dns"))
            self.assertTrue(bm2.has_backup("mpo"))
            bm2.clear_backup()
            self.assertEqual(bm2.get_all_backups(), {})


class TestSettingsAndAutostart(unittest.TestCase):
    def test_settings_persistence_and_theme_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sm = SettingsManager(base_dir=tmp)
            initial = sm.load()
            self.assertEqual(initial["theme"], DEFAULT_SETTINGS["theme"])
            self.assertEqual(initial["theme"], "system")
            self.assertTrue(initial["start_minimized"])

            updated = sm.update({"theme": "light", "auto_disable_wlan_scan_on_boot": True})
            self.assertEqual(updated["theme"], "light")
            self.assertTrue(updated["auto_disable_wlan_scan_on_boot"])

            reloaded = SettingsManager(base_dir=tmp).load()
            self.assertEqual(reloaded["theme"], "light")
            self.assertTrue(reloaded["auto_disable_wlan_scan_on_boot"])

            invalid = sm.update({"theme": "neon_purple"})
            self.assertEqual(invalid["theme"], "system")

            reset = sm.reset()
            self.assertEqual(reset["theme"], "system")

    def test_autostart_command_and_non_destructive_status(self) -> None:
        exe, args = build_launch_command(minimized=True, autostart_flag=True)
        self.assertTrue(exe)
        self.assertIn("--minimized", args)
        self.assertIn("--autostart", args)

        st = get_autostart_status()
        self.assertIn(st["mode"], ("task_scheduler_admin", "registry_user", "disabled"))
        self.assertIsInstance(st["enabled"], bool)


class TestAppAssetsAndUiCraft(unittest.TestCase):
    def test_liquid_glass_icons_valid(self) -> None:
        ico_path = PROJECT_ROOT / "assets" / "app_icon.ico"
        png_path = PROJECT_ROOT / "assets" / "app_icon.png"
        self.assertTrue(ico_path.exists())
        self.assertTrue(png_path.exists())

        ico_bytes = ico_path.read_bytes()
        reserved, typ, count = struct.unpack("<HHH", ico_bytes[:6])
        self.assertEqual(reserved, 0)
        self.assertEqual(typ, 1)
        self.assertEqual(count, 6)

        png_bytes = png_path.read_bytes()
        self.assertEqual(png_bytes[:8], b"\x89PNG\r\n\x1a\n")

    def test_ui_dual_theme_tokens_and_zero_emoji(self) -> None:
        html = (PROJECT_ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        # Anti-FOUC synchronous head initialization
        self.assertIn("document.documentElement.dataset.theme", html)
        self.assertIn('localStorage.getItem("app-theme")', html)
        # Neutral Studio light & dark tokens
        self.assertIn('[data-theme="light"]', html)
        self.assertIn('[data-theme="dark"]', html)
        self.assertIn("--bg-canvas: #f7f7f8;", html)
        self.assertIn("--bg-canvas: #0d0d0f;", html)
        self.assertIn("font-variant-numeric: tabular-nums;", html)
        # Zero Emoji anywhere in UI source
        emoji_match = re.search(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]", html)
        self.assertIsNone(emoji_match, f"Unexpected emoji in UI: {emoji_match}")


class TestDnsGuard(unittest.TestCase):
    def test_pcdn_domain_matching(self) -> None:
        self.assertTrue(is_pcdn_domain("xy111x111x111x111xy.mcdn.bilivideo.cn"))
        self.assertTrue(is_pcdn_domain("cn-zjhz-cu-01-02.mcdn.bilivideo.com"))
        self.assertTrue(is_pcdn_domain("abc.v1d.szbdyd.com"))
        self.assertTrue(is_pcdn_domain("edge-pcdn-01.biliapi.net"))
        self.assertTrue(is_pcdn_domain("p2p.douyucdn.cn"))
        self.assertTrue(is_pcdn_domain("custom-node.example.net", custom_rules=["*.example.net"]))

        self.assertFalse(is_pcdn_domain("upos-sz-mirrorcos.bilivideo.com"))
        self.assertFalse(is_pcdn_domain("upos-sz-mirrorali.bilivideo.com"))
        self.assertFalse(is_pcdn_domain("www.bilibili.com"))
        self.assertFalse(is_pcdn_domain("api.bilibili.com"))
        self.assertFalse(is_pcdn_domain("www.douyin.com"))

    def test_selective_aaaa_filtering(self) -> None:
        self.assertTrue(should_filter_aaaa("upos-sz-mirrorcos.bilivideo.com"))
        self.assertTrue(should_filter_aaaa("v3-web.douyinvod.com"))
        self.assertTrue(should_filter_aaaa("v3-web.douyinvod.com.queniusy.com"))
        self.assertTrue(should_filter_aaaa("v5.toutiaovod.com"))
        self.assertTrue(should_filter_aaaa("p3.douyinpic.com"))
        self.assertTrue(should_filter_aaaa("sf1.bytefcdn.com"))
        self.assertTrue(should_filter_aaaa("pull.zjbyte.net"))
        self.assertTrue(should_filter_aaaa("log.snssdk.com"))
        self.assertTrue(should_filter_aaaa("i0.hdslb.com"))
        self.assertFalse(should_filter_aaaa("www.github.com"))
        self.assertFalse(should_filter_aaaa("www.google.com"))

    def test_packet_encode_decode_and_synthesis(self) -> None:
        q = build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", qtype=1, txid=0xABCD)
        txid, qname, qtype, qclass, qend = parse_dns_question(q)
        self.assertEqual(txid, 0xABCD)
        self.assertEqual(qname, "xy111x111x111x111xy.mcdn.bilivideo.cn")
        self.assertEqual(qtype, 1)
        self.assertEqual(qclass, 1)

        nx = build_nxdomain_response(q, qend)
        r_txid, r_flags, r_qd, r_an, _, _ = struct.unpack("!HHHHHH", nx[:12])
        self.assertEqual(r_txid, 0xABCD)
        self.assertEqual(r_flags & 0x0F, 3)
        self.assertEqual(r_qd, 1)
        self.assertEqual(r_an, 0)

        empty_v6 = build_empty_noerror_response(q, qend)
        _, e_flags, _, e_an, _, _ = struct.unpack("!HHHHHH", empty_v6[:12])
        self.assertEqual(e_flags & 0x0F, 0)
        self.assertEqual(e_an, 0)

    def test_live_local_udp_server_blocking_and_aaaa_filter(self) -> None:
        srv = SmartDnsServer(listen_host="127.0.0.1", listen_port=0, filter_video_ipv6=True)
        port = srv.start()
        port6 = srv.bound_port6
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1.5)
            try:
                t0 = time.perf_counter()
                sock.sendto(
                    build_dns_query("xy123x45x67x89xy.mcdn.bilivideo.cn", qtype=1, txid=0x1122),
                    ("127.0.0.1", port),
                )
                resp, _ = sock.recvfrom(1024)
                elapsed_ms = (time.perf_counter() - t0) * 1000
                txid, flags, _, _, _, _ = struct.unpack("!HHHHHH", resp[:12])
                self.assertEqual(txid, 0x1122)
                self.assertEqual(flags & 0x0F, 3)
                self.assertLess(elapsed_ms, 50.0)

                sock.sendto(
                    build_dns_query("upos-sz-mirrorcos.bilivideo.com", qtype=28, txid=0x3344),
                    ("127.0.0.1", port),
                )
                resp2, _ = sock.recvfrom(1024)
                txid2, flags2, _, an2, _, _ = struct.unpack("!HHHHHH", resp2[:12])
                self.assertEqual(txid2, 0x3344)
                self.assertEqual(flags2 & 0x0F, 0)
                self.assertEqual(an2, 0)

                sock.sendto(
                    build_dns_query("v3-web.douyinvod.com", qtype=65, txid=0x5566),
                    ("127.0.0.1", port),
                )
                resp3, _ = sock.recvfrom(1024)
                txid3, flags3, _, an3, _, _ = struct.unpack("!HHHHHH", resp3[:12])
                self.assertEqual(txid3, 0x5566)
                self.assertEqual(flags3 & 0x0F, 0)
                self.assertEqual(an3, 0)
            finally:
                sock.close()

            expected_aaaa_filtered = 2
            if port6:
                sock6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                sock6.settimeout(1.5)
                try:
                    sock6.sendto(
                        build_dns_query("v3-web.douyinvod.com.queniusy.com", qtype=28, txid=0x7788),
                        ("::1", port6),
                    )
                    resp6, _ = sock6.recvfrom(1024)
                    txid6, flags6, _, an6, _, _ = struct.unpack("!HHHHHH", resp6[:12])
                    self.assertEqual(txid6, 0x7788)
                    self.assertEqual(flags6 & 0x0F, 0)
                    self.assertEqual(an6, 0)
                    expected_aaaa_filtered += 1
                finally:
                    sock6.close()

            status = srv.get_status()
            self.assertTrue(status["running"])
            self.assertEqual(status["stats"]["pcdn_blocked"], 1)
            self.assertEqual(status["stats"]["aaaa_filtered"], expected_aaaa_filtered)
        finally:
            srv.stop()

    def test_udp_connreset_survival_and_real_upstream_forwarding(self) -> None:
        srv = SmartDnsServer(listen_host="127.0.0.1", listen_port=0, filter_video_ipv6=True)
        port = srv.start()
        port6 = srv.bound_port6
        try:
            # Trigger Windows WSAECONNRESET (10054) by closing client UDP sockets immediately after send
            for idx in range(5):
                c4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                c4.sendto(build_dns_query("www.douyin.com", qtype=1, txid=0x2000 + idx), ("127.0.0.1", port))
                c4.close()
                if port6:
                    c6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                    c6.sendto(build_dns_query("v3-web.douyinvod.com", qtype=1, txid=0x3000 + idx), ("::1", port6))
                    c6.close()

            time.sleep(0.15)
            self.assertTrue(srv.is_running())
            if port6:
                self.assertTrue(srv.get_status()["ipv6_listening"])

            # Verify fresh PCDN, AAAA/HTTPS filter, and real upstream A-record forwarding still work
            s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s4.settimeout(2.5)
            try:
                s4.sendto(build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", qtype=1, txid=0x4001), ("127.0.0.1", port))
                r_pcdn, _ = s4.recvfrom(4096)
                _, f_pcdn, _, _, _, _ = struct.unpack("!HHHHHH", r_pcdn[:12])
                self.assertEqual(f_pcdn & 0x0F, 3)

                for dom, tx in (("v3-web.douyinvod.com", 0x4002), ("www.douyin.com", 0x4003)):
                    s4.sendto(build_dns_query(dom, qtype=1, txid=tx), ("127.0.0.1", port))
                    r_up, _ = s4.recvfrom(4096)
                    r_tx, r_fl, _, r_an, _, _ = struct.unpack("!HHHHHH", r_up[:12])
                    self.assertEqual(r_tx, tx)
                    self.assertEqual(r_fl & 0x0F, 0)
                    self.assertGreaterEqual(r_an, 1)
            finally:
                s4.close()

            if port6:
                s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                s6.settimeout(2.5)
                try:
                    s6.sendto(build_dns_query("v3-web.douyinvod.com", qtype=1, txid=0x4004), ("::1", port6))
                    r6, _ = s6.recvfrom(4096)
                    r6_tx, r6_fl, _, r6_an, _, _ = struct.unpack("!HHHHHH", r6[:12])
                    self.assertEqual(r6_tx, 0x4004)
                    self.assertEqual(r6_fl & 0x0F, 0)
                    self.assertGreaterEqual(r6_an, 1)
                finally:
                    s6.close()
        finally:
            srv.stop()


class TestDiagnosticsAndRules(unittest.TestCase):
    def test_non_destructive_full_audit(self) -> None:
        audit = DiagnosticsEngine().run_full_audit()
        self.assertIn("health_score", audit)
        self.assertGreaterEqual(audit["health_score"], 0)
        self.assertLessEqual(audit["health_score"], 100)
        self.assertGreaterEqual(len(audit["gpu"]["gpus"]), 1)
        app_names = [a["name"] for a in audit["gpu"]["video_apps"]]
        self.assertGreaterEqual(len(app_names), 1)
        self.assertTrue(any("WebView2" in n for n in app_names))
        self.assertTrue(audit["issues"])
        self.assertIsInstance(audit["network"].get("video_ipv6_fw_blocked"), bool)

    def test_select_video_client_paths_excludes_general_browsers(self) -> None:
        sample = [
            {"name": "MyDouyin 客户端", "path": r"C:\Apps\MyDouyin.exe"},
            {"name": "Edge WebView2", "path": r"C:\Apps\msedgewebview2.exe"},
            {"name": "Google Chrome", "path": r"C:\Apps\chrome.exe"},
            {"name": "Microsoft Edge", "path": r"C:\Apps\msedge.exe"},
            {"name": "哔哩哔哩", "path": r"C:\Apps\bilibili.exe"},
        ]
        picked = select_video_client_paths(sample)
        self.assertIn(r"C:\Apps\MyDouyin.exe", picked)
        self.assertIn(r"C:\Apps\msedgewebview2.exe", picked)
        self.assertIn(r"C:\Apps\bilibili.exe", picked)
        self.assertNotIn(r"C:\Apps\chrome.exe", picked)
        self.assertNotIn(r"C:\Apps\msedge.exe", picked)

    def test_chinese_utf8_netsh_parsers(self) -> None:
        tcp_sample = (
            "TCP 全局参数\n"
            "接收方缩放状态          : enabled\n"
            "接收窗口自动调节级别    : normal\n"
            "接收段合并状态          : disabled\n"
            "节奏配置文件            : always\n"
        )
        tcp_parsed = DiagnosticsEngine._parse_tcp_global(tcp_sample)
        self.assertEqual(tcp_parsed["rss"], "enabled")
        self.assertEqual(tcp_parsed["autotuning"], "normal")
        self.assertEqual(tcp_parsed["rsc"], "disabled")
        self.assertEqual(tcp_parsed["pacing"], "always")

        wlan_sample = (
            "    波段                   : 5 GHz\n"
            "    通道                   : 52\n"
            "    信号                   : 80%\n"
            "    接收速率(Mbps)         : 2402\n"
            "    传输速率 (Mbps)        : 2402\n"
        )
        wlan_parsed = DiagnosticsEngine._parse_wlan_interfaces(wlan_sample)
        self.assertEqual(wlan_parsed["band"], "5 GHz")
        self.assertEqual(wlan_parsed["channel"], 52)
        self.assertEqual(wlan_parsed["signal"], "80%")
        self.assertEqual(wlan_parsed["rx_mbps"], "2402")
        self.assertEqual(wlan_parsed["tx_mbps"], "2402")

        live_net = DiagnosticsEngine().get_network_status()
        self.assertIn("rsc", live_net["tcp"])
        self.assertIn("pacing", live_net["tcp"])
        self.assertIn("band", live_net["wlan"])
        self.assertIn("channel", live_net["wlan"])

    def test_clash_rules_generation(self) -> None:
        rules = generate_clash_pcdn_rules()
        self.assertIn("DOMAIN-SUFFIX,mcdn.bilivideo.cn,REJECT", rules)
        self.assertIn("DOMAIN-SUFFIX,szbdyd.com,REJECT", rules)
        self.assertIn("DOMAIN-SUFFIX,bilivideo.com,DIRECT", rules)


if __name__ == "__main__":
    unittest.main()
