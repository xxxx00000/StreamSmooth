//! Deep Smart DNS module: exposes a compact `DnsGuard` interface backed by `HostPort` & `SnapshotStore`.

pub mod packet;
pub mod policy;
pub mod server;

pub use packet::build_dns_query;
pub use server::{DnsStats, DnsStatus, SmartDnsServer};

use crate::platform::{ps_escape, HostPort};
use crate::store::SnapshotStore;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DNS_BACKUP_KEY: &str = "system_dns_config";

fn is_loopback_dns_ip(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed == "127.0.0.1" || trimmed == "::1"
}

fn has_loopback_dns(v4: &[String], v6: &[String]) -> bool {
    v4.iter().any(|s| s.trim() == "127.0.0.1") || v6.iter().any(|s| s.trim() == "::1")
}

fn extract_dns_servers(info: &Value) -> (String, Vec<String>, Vec<String>, String) {
    let alias = info
        .get("alias")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let v4 = info
        .get("v4_servers")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let v6 = info
        .get("v6_servers")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let dhcp = info
        .get("dhcp")
        .and_then(|v| v.as_str())
        .unwrap_or("Enabled")
        .to_string();
    (alias, v4, v6, dhcp)
}

#[derive(Default)]
struct GuardInner {
    server: Option<SmartDnsServer>,
    active_alias: Option<String>,
}

pub struct DnsGuard {
    host: Arc<dyn HostPort>,
    snapshots: Arc<SnapshotStore>,
    inner: Mutex<GuardInner>,
}

impl DnsGuard {
    pub fn new(host: Arc<dyn HostPort>, snapshots: Arc<SnapshotStore>) -> Self {
        Self {
            host,
            snapshots,
            inner: Mutex::new(GuardInner::default()),
        }
    }

    fn detect_primary_interface(&self) -> Result<Value, String> {
        let ps = r#"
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
"#;
        self.host
            .run_ps_json(ps)
            .ok_or_else(|| "未能检测到活动的默认网络适配器".to_string())
    }

    fn self_test_local_dns(test_ipv6: bool) -> bool {
        let query = build_dns_query("probe.mcdn.bilivideo.cn", 1, 0x3131);
        let check_v4 = (|| {
            let s = UdpSocket::bind("127.0.0.1:0").ok()?;
            s.set_read_timeout(Some(Duration::from_millis(1500))).ok()?;
            s.send_to(&query, "127.0.0.1:53").ok()?;
            let mut buf = [0u8; 1024];
            let (n, _) = s.recv_from(&mut buf).ok()?;
            if n < 12 {
                return None;
            }
            let flags = u16::from_be_bytes([buf[2], buf[3]]);
            Some((flags & 0x0F) == 3)
        })()
        .unwrap_or(false);
        if !check_v4 {
            return false;
        }
        if test_ipv6 {
            let check_v6 = (|| {
                let s = UdpSocket::bind("[::1]:0").ok()?;
                s.set_read_timeout(Some(Duration::from_millis(1500))).ok()?;
                s.send_to(&query, "[::1]:53").ok()?;
                let mut buf = [0u8; 1024];
                let (n, _) = s.recv_from(&mut buf).ok()?;
                if n < 12 {
                    return None;
                }
                let flags = u16::from_be_bytes([buf[2], buf[3]]);
                Some((flags & 0x0F) == 3)
            })()
            .unwrap_or(false);
            if !check_v6 {
                return false;
            }
        }
        true
    }

    fn status_from_inner(inner: &GuardInner) -> DnsStatus {
        if let Some(ref srv) = inner.server {
            srv.get_status(inner.active_alias.clone())
        } else {
            DnsStatus {
                running: false,
                listen: "127.0.0.1:53".to_string(),
                ipv6_listening: false,
                filter_video_ipv6: true,
                upstreams: vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()],
                custom_rules: Vec::new(),
                interface_alias: None,
                stats: DnsStats {
                    total_queries: 0,
                    pcdn_blocked: 0,
                    aaaa_filtered: 0,
                    cache_hits: 0,
                    upstream_errors: 0,
                },
                recent_events: Vec::new(),
            }
        }
    }

    pub fn get_status(&self) -> DnsStatus {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::status_from_inner(&inner)
    }

    pub fn set_options(&self, filter_video_ipv6: bool, custom_rules: Vec<String>) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref srv) = inner.server {
            srv.set_options(filter_video_ipv6, custom_rules);
            true
        } else {
            false
        }
    }

    pub fn enable(&self, filter_video_ipv6: bool, custom_rules: Vec<String>) -> Value {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref srv) = inner.server {
            if srv.is_running() {
                srv.set_options(filter_video_ipv6, custom_rules);
                return json!({
                    "ok": true,
                    "message": "Smart DNS 守护已在运行，配置已热更新",
                    "status": Self::status_from_inner(&inner),
                });
            }
        }

        let info = match self.detect_primary_interface() {
            Ok(v) => v,
            Err(e) => {
                return json!({
                    "ok": false,
                    "message": e,
                    "status": Self::status_from_inner(&inner),
                })
            }
        };
        let (alias, v4_servers, v6_servers, dhcp_raw) = extract_dns_servers(&info);
        if alias.is_empty() {
            return json!({
                "ok": false,
                "message": "未能检测到活动的默认网络适配器",
                "status": Self::status_from_inner(&inner),
            });
        }

        let clean_v4: Vec<String> = v4_servers
            .iter()
            .filter(|s| !is_loopback_dns_ip(s))
            .cloned()
            .collect();
        let clean_v6: Vec<String> = v6_servers
            .iter()
            .filter(|s| !is_loopback_dns_ip(s))
            .cloned()
            .collect();
        let already_on_loopback = v4_servers.iter().any(|s| s.trim() == "127.0.0.1");
        let is_admin = self.host.is_admin();

        if !is_admin && !already_on_loopback {
            return json!({
                "ok": false,
                "message": "开启系统级 Smart DNS 守护需要管理员权限，请点击顶部「提权重启」",
                "status": Self::status_from_inner(&inner),
            });
        }

        let dhcp = if clean_v4.is_empty() && clean_v6.is_empty() {
            "Enabled".to_string()
        } else {
            dhcp_raw
        };

        // EDNS-capable public DNS first; private LAN router kept strictly as fallback / LAN resolver
        let mut upstreams: Vec<String> =
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()];
        let mut lan_dns: Vec<String> = Vec::new();
        for ip in &clean_v4 {
            let Ok(addr) = ip.parse::<Ipv4Addr>() else {
                continue;
            };
            if addr.is_loopback() {
                continue;
            }
            if policy::is_private_lan_ipv4(ip) {
                if !lan_dns.iter().any(|x| x == ip) {
                    lan_dns.push(ip.clone());
                }
            } else if !upstreams.iter().any(|x| x == ip) {
                upstreams.push(ip.clone());
            }
        }
        upstreams.extend(lan_dns);

        if is_admin {
            self.snapshots.save_original(
                DNS_BACKUP_KEY,
                json!({
                    "alias": alias,
                    "v4_servers": clean_v4,
                    "v6_servers": clean_v6,
                    "dhcp": dhcp,
                }),
            );
        }

        let srv = match SmartDnsServer::start(
            "127.0.0.1",
            53,
            upstreams,
            filter_video_ipv6,
            custom_rules,
            true,
        ) {
            Ok(s) => s,
            Err(e) => {
                return json!({
                    "ok": false,
                    "message": format!("无法绑定本地 53 端口（可能已有其他 DNS 服务占用，或缺少管理员权限）: {}", e),
                    "status": Self::status_from_inner(&inner),
                })
            }
        };

        let has_v6 = srv.bound_port6.is_some();
        if !Self::self_test_local_dns(has_v6) {
            drop(srv);
            return json!({
                "ok": false,
                "message": "本地 Smart DNS 自检未通过，已中止切换系统 DNS 以防止断网",
                "status": Self::status_from_inner(&inner),
            });
        }

        if is_admin {
            let name_arg = format!("name={}", alias);
            let (rc_v4, _, _) = self.host.run_cmd(
                "netsh",
                &[
                    "interface",
                    "ipv4",
                    "set",
                    "dnsservers",
                    &name_arg,
                    "static",
                    "127.0.0.1",
                    "primary",
                    "validate=no",
                ],
            );
            if rc_v4 == 0 {
                if has_v6 {
                    let _ = self.host.run_cmd(
                        "netsh",
                        &[
                            "interface",
                            "ipv6",
                            "set",
                            "dnsservers",
                            &name_arg,
                            "static",
                            "::1",
                            "primary",
                            "validate=no",
                        ],
                    );
                }
            } else {
                let safe_alias = ps_escape(&alias);
                let server_list = if has_v6 {
                    "@('127.0.0.1', '::1')"
                } else {
                    "@('127.0.0.1')"
                };
                let ps_set = format!(
                    "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses {} -ErrorAction Stop",
                    safe_alias, server_list
                );
                let (rc, _out, err) = self.host.run_ps(&ps_set);
                if rc != 0 {
                    drop(srv);
                    return json!({
                        "ok": false,
                        "message": format!("设置网卡 DNS 失败（请确认已使用管理员权限运行）: {}", err),
                        "status": Self::status_from_inner(&inner),
                    });
                }
            }
        }
        let _ = self.host.run_cmd("ipconfig", &["/flushdns"]);

        inner.server = Some(srv);
        inner.active_alias = Some(alias.clone());
        let mode_label = if has_v6 { "IPv4+IPv6 双栈" } else { "IPv4" };
        let detail = if !is_admin && already_on_loopback {
            format!(
                "接口 {} 已处于回环 DNS，标准权限已自动接管监听 53 端口（{}，视频IPv6过滤={}）",
                alias, mode_label, filter_video_ipv6
            )
        } else {
            format!(
                "接口 {} 已启用 Smart DNS（{}，视频IPv6过滤={}）",
                alias, mode_label, filter_video_ipv6
            )
        };
        self.snapshots.log("INFO", "DNS_GUARD_ENABLE", &detail);
        json!({
            "ok": true,
            "message": if !is_admin && already_on_loopback {
                format!("已自动接管 {} 的 {} 53 端口，恢复域名解析", alias, mode_label)
            } else {
                format!("已在 {} 启用 {} PCDN 拦截守护", alias, mode_label)
            },
            "status": Self::status_from_inner(&inner),
        })
    }

    pub fn disable(&self) -> Value {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut srv) = inner.server.take() {
            srv.stop();
        }
        let iface_loopback = self
            .detect_primary_interface()
            .ok()
            .map(|info| {
                let (_, v4, v6, _) = extract_dns_servers(&info);
                has_loopback_dns(&v4, &v6)
            })
            .unwrap_or(false);
        let needs_restore = self.snapshots.has_backup(DNS_BACKUP_KEY)
            || inner.active_alias.is_some()
            || iface_loopback;

        if needs_restore && !self.host.is_admin() {
            inner.active_alias = None;
            return json!({
                "ok": false,
                "message": "已停止本地 DNS 服务；网卡仍指向 127.0.0.1，请点击「提权重启」以还原系统 DNS",
                "status": Self::status_from_inner(&inner),
            });
        }

        let restored_msg = if needs_restore {
            self.restore_dns_unlocked(&inner)
        } else {
            "Smart DNS 未运行".to_string()
        };
        inner.active_alias = None;
        self.snapshots
            .log("INFO", "DNS_GUARD_DISABLE", &restored_msg);
        json!({
            "ok": true,
            "message": restored_msg,
            "status": Self::status_from_inner(&inner),
        })
    }

    fn restore_dns_unlocked(&self, inner: &GuardInner) -> String {
        let (alias_raw, v4, v6, dhcp) =
            if let Some(Value::Object(orig)) = self.snapshots.get_original(DNS_BACKUP_KEY) {
                let alias = orig
                    .get("alias")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let v4: Vec<String> = orig
                    .get("v4_servers")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .filter(|s| !is_loopback_dns_ip(s))
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let v6: Vec<String> = orig
                    .get("v6_servers")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .filter(|s| !is_loopback_dns_ip(s))
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let dhcp = orig
                    .get("dhcp")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled")
                    .to_string();
                (alias, v4, v6, dhcp)
            } else if let Some(ref a) = inner.active_alias {
                (a.clone(), Vec::new(), Vec::new(), "Enabled".to_string())
            } else if let Ok(info) = self.detect_primary_interface() {
                let (a, cur_v4, cur_v6, _) = extract_dns_servers(&info);
                if has_loopback_dns(&cur_v4, &cur_v6) {
                    (a, Vec::new(), Vec::new(), "Enabled".to_string())
                } else {
                    (String::new(), Vec::new(), Vec::new(), "Enabled".to_string())
                }
            } else {
                (String::new(), Vec::new(), Vec::new(), "Enabled".to_string())
            };

        if alias_raw.is_empty() {
            return "已停止 Smart DNS".to_string();
        }

        let name_arg = format!("name={}", alias_raw);
        let safe_alias = ps_escape(&alias_raw);
        if dhcp == "Enabled" || (v4.is_empty() && v6.is_empty()) {
            let _ = self.host.run_cmd(
                "netsh",
                &["interface", "ipv4", "set", "dnsservers", &name_arg, "source=dhcp"],
            );
            let _ = self.host.run_cmd(
                "netsh",
                &["interface", "ipv6", "set", "dnsservers", &name_arg, "source=dhcp"],
            );
            let still_loopback = self
                .detect_primary_interface()
                .ok()
                .map(|info| {
                    let (_, cv4, cv6, _) = extract_dns_servers(&info);
                    has_loopback_dns(&cv4, &cv6)
                })
                .unwrap_or(false);
            if still_loopback {
                let _ = self.host.run_ps(&format!(
                    "Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses -ErrorAction SilentlyContinue",
                    safe_alias
                ));
            }
        } else {
            let mut all = v4;
            all.extend(v6);
            let list = all
                .iter()
                .map(|x| format!("'{}'", ps_escape(x)))
                .collect::<Vec<_>>()
                .join(",");
            let _ = self.host.run_ps(&format!(
                "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses @({}) -ErrorAction SilentlyContinue",
                safe_alias, list
            ));
        }

        let _ = self.host.run_cmd("ipconfig", &["/flushdns"]);
        self.snapshots.clear_backup(Some(DNS_BACKUP_KEY));
        format!("已停止 Smart DNS 并还原 {} 原始 IPv4/IPv6 DNS", alias_raw)
    }

    pub fn startup_recover_or_enable(
        &self,
        auto_dns_on_boot: bool,
        filter_video_ipv6: bool,
        custom_rules: Vec<String>,
    ) {
        let orphan_loopback = if !self.get_status().running {
            self.detect_primary_interface()
                .ok()
                .map(|info| {
                    let (_, v4, v6, _) = extract_dns_servers(&info);
                    has_loopback_dns(&v4, &v6)
                })
                .unwrap_or(false)
        } else {
            false
        };

        if orphan_loopback {
            if auto_dns_on_boot || !self.host.is_admin() {
                let res = self.enable(filter_video_ipv6, custom_rules);
                let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                self.snapshots.log(
                    if ok { "INFO" } else { "WARN" },
                    "DNS_ORPHAN_RESCUE",
                    res.get("message").and_then(|v| v.as_str()).unwrap_or(""),
                );
            } else {
                let res = self.disable();
                self.snapshots.log(
                    "INFO",
                    "DNS_ORPHAN_RESET",
                    res.get("message").and_then(|v| v.as_str()).unwrap_or(""),
                );
            }
        } else if auto_dns_on_boot && self.host.is_admin() {
            let _ = self.enable(filter_video_ipv6, custom_rules);
        }
    }

    pub fn emergency_restore(&self) {
        if !self.host.is_admin() {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut srv) = inner.server.take() {
                srv.stop();
            }
            inner.active_alias = None;
            return;
        }
        let has_loopback = self
            .detect_primary_interface()
            .ok()
            .map(|info| {
                let (_, v4, v6, _) = extract_dns_servers(&info);
                has_loopback_dns(&v4, &v6)
            })
            .unwrap_or(false);
        let needs_restore = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.server.is_some() || self.snapshots.has_backup(DNS_BACKUP_KEY) || has_loopback
        };
        if needs_restore {
            let _ = self.disable();
        }
    }
}

impl Drop for DnsGuard {
    fn drop(&mut self) {
        self.emergency_restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::packet::{
        build_empty_noerror_response, build_nxdomain_response, parse_dns_question,
    };
    use crate::dns::policy::{
        is_local_lan_domain, is_pcdn_domain, is_private_lan_ipv4, partition_upstreams,
        should_filter_aaaa,
    };
    use std::thread;

    #[test]
    fn pcdn_wildcard_whitelist_and_aaaa_filter() {
        let custom = vec!["*.example.net".to_string()];
        assert!(is_pcdn_domain("xy111x111x111x111xy.mcdn.bilivideo.cn", &custom));
        assert!(is_pcdn_domain("cn-zjhz-cu-01-02.mcdn.bilivideo.com", &custom));
        assert!(is_pcdn_domain("abc.v1d.szbdyd.com", &custom));
        assert!(is_pcdn_domain("edge-pcdn-01.biliapi.net", &custom));
        assert!(is_pcdn_domain("p2p.douyucdn.cn", &custom));
        assert!(is_pcdn_domain("custom-node.example.net", &custom));
        assert!(is_pcdn_domain("xy99x88x77x66.bilivideo.com", &custom));

        assert!(!is_pcdn_domain("upos-sz-mirrorcos.bilivideo.com", &custom));
        assert!(!is_pcdn_domain("www.bilibili.com", &custom));
        assert!(!is_pcdn_domain("www.douyin.com", &custom));

        assert!(should_filter_aaaa("upos-sz-mirrorcos.bilivideo.com"));
        assert!(should_filter_aaaa("v11-weba.douyinvod.com"));
        assert!(should_filter_aaaa("v3-web.douyinvod.com.queniusy.com"));
        assert!(should_filter_aaaa("p3.douyinpic.com"));
        assert!(should_filter_aaaa("i0.hdslb.com"));
        assert!(!should_filter_aaaa("www.github.com"));
    }

    #[test]
    fn packet_codec_and_upstream_partition() {
        let q = build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", 1, 0xABCD);
        let parsed = parse_dns_question(&q).unwrap();
        assert_eq!(parsed.txid, 0xABCD);
        assert_eq!(parsed.qname, "xy111x111x111x111xy.mcdn.bilivideo.cn");

        let nx = build_nxdomain_response(&q, parsed.qend);
        assert_eq!(u16::from_be_bytes([nx[2], nx[3]]) & 0x0F, 3);
        let empty = build_empty_noerror_response(&q, parsed.qend);
        assert_eq!(u16::from_be_bytes([empty[2], empty[3]]) & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([empty[6], empty[7]]), 0);

        let (public, lan) = partition_upstreams(&[
            "192.168.5.1".to_string(),
            "223.5.5.5".to_string(),
            "119.29.29.29".to_string(),
        ]);
        assert_eq!(public, vec!["223.5.5.5", "119.29.29.29"]);
        assert_eq!(lan, vec!["192.168.5.1"]);
        assert!(is_private_lan_ipv4("192.168.5.1"));
        assert!(!is_private_lan_ipv4("223.5.5.5"));
        assert!(!is_local_lan_domain("v11-weba.douyinvod.com"));
        assert!(is_local_lan_domain("nas.local"));
        assert!(is_local_lan_domain("workstation"));
    }

    #[test]
    fn loopback_udp_connreset_survival_and_blocking() {
        let mut srv = SmartDnsServer::start("127.0.0.1", 0, vec![], true, vec![], true).unwrap();
        let port = srv.bound_port;
        let port6 = srv.bound_port6;

        for idx in 0..5u16 {
            if let Ok(c4) = UdpSocket::bind("127.0.0.1:0") {
                let q = build_dns_query("www.douyin.com", 1, 0x2000 + idx);
                let _ = c4.send_to(&q, ("127.0.0.1", port));
            }
            if let Some(p6) = port6 {
                if let Ok(c6) = UdpSocket::bind("[::1]:0") {
                    let q = build_dns_query("v3-web.douyinvod.com", 1, 0x3000 + idx);
                    let _ = c6.send_to(&q, ("::1", p6));
                }
            }
        }
        thread::sleep(Duration::from_millis(120));
        assert!(srv.is_running());

        let s4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        s4.set_read_timeout(Some(Duration::from_millis(2000)))
            .unwrap();
        let mut buf = [0u8; 4096];

        let q_pcdn = build_dns_query("xy111x111x111x111xy.mcdn.bilivideo.cn", 1, 0x4001);
        s4.send_to(&q_pcdn, ("127.0.0.1", port)).unwrap();
        s4.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F, 3);

        let q_aaaa = build_dns_query("upos-sz-mirrorcos.bilivideo.com", 28, 0x4002);
        s4.send_to(&q_aaaa, ("127.0.0.1", port)).unwrap();
        s4.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);

        let q_https = build_dns_query("v3-web.douyinvod.com", 65, 0x4003);
        s4.send_to(&q_https, ("127.0.0.1", port)).unwrap();
        s4.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);

        if let Some(p6) = port6 {
            let s6 = UdpSocket::bind("[::1]:0").unwrap();
            s6.set_read_timeout(Some(Duration::from_millis(2000)))
                .unwrap();
            let q6 = build_dns_query("v3-web.douyinvod.com.queniusy.com", 28, 0x4004);
            s6.send_to(&q6, ("::1", p6)).unwrap();
            s6.recv_from(&mut buf).unwrap();
            assert_eq!(u16::from_be_bytes([buf[2], buf[3]]) & 0x0F, 0);
            assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);
        }
        srv.stop();
    }

    #[test]
    fn non_admin_emergency_restore_preserves_dns_backup() {
        let tmp = std::env::temp_dir().join(format!("ss_v3_dns_nonadmin_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let host = Arc::new(crate::platform::fake_host::FakeHost::new(false));
        let snapshots = Arc::new(SnapshotStore::new(Some(&tmp)));
        snapshots.save_original(
            DNS_BACKUP_KEY,
            json!({
                "alias": "WLAN",
                "v4_servers": ["192.168.5.1"],
                "v6_servers": [],
                "dhcp": "Enabled",
            }),
        );
        let guard = DnsGuard::new(host, snapshots.clone());
        guard.emergency_restore();
        assert!(snapshots.has_backup(DNS_BACKUP_KEY));
        let res = guard.disable();
        assert_eq!(res["ok"], json!(false));
        assert!(snapshots.has_backup(DNS_BACKUP_KEY));
        drop(guard);
        assert!(snapshots.has_backup(DNS_BACKUP_KEY));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
