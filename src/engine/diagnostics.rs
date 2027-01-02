//! Read-only Windows 11 diagnostics engine + pure parsers, injected with `&dyn HostPort`.

use crate::platform::{expand_env_vars, HostPort, RegHive};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

const KNOWN_APP_CANDIDATES: &[(&str, &str)] = &[
    ("CentBrowser / Chrome", "%LOCALAPPDATA%\\CentBrowser\\Application\\chrome.exe"),
    ("Google Chrome", "%PROGRAMFILES%\\Google\\Chrome\\Application\\chrome.exe"),
    ("Google Chrome (x86)", "%PROGRAMFILES(X86)%\\Google\\Chrome\\Application\\chrome.exe"),
    ("Google Chrome (User)", "%LOCALAPPDATA%\\Google\\Chrome\\Application\\chrome.exe"),
    ("Microsoft Edge", "%PROGRAMFILES(X86)%\\Microsoft\\Edge\\Application\\msedge.exe"),
    ("Microsoft Edge (x64)", "%PROGRAMFILES%\\Microsoft\\Edge\\Application\\msedge.exe"),
    ("MyDouyin 客户端", "%LOCALAPPDATA%\\Programs\\MyDouyin\\MyDouyin.exe"),
    ("抖音电脑版", "%LOCALAPPDATA%\\Douyin\\Douyin.exe"),
    ("哔哩哔哩客户端", "%LOCALAPPDATA%\\Programs\\bilibili\\哔哩哔哩.exe"),
    ("哔哩哔哩客户端", "%PROGRAMFILES%\\bilibili\\哔哩哔哩.exe"),
];

pub fn parse_version_tuple(name: &str) -> Vec<u32> {
    let parts: Vec<u32> = name
        .trim()
        .split('.')
        .filter_map(|p| p.parse::<u32>().ok())
        .collect();
    if parts.is_empty() {
        vec![0]
    } else {
        parts
    }
}

pub fn find_newest_webview2_path(host: &dyn HostPort) -> Option<String> {
    let mut best: Option<(Vec<u32>, String)> = None;
    for root_raw in [
        "%PROGRAMFILES(X86)%\\Microsoft\\EdgeWebView\\Application",
        "%PROGRAMFILES%\\Microsoft\\EdgeWebView\\Application",
    ] {
        let root = expand_env_vars(host, root_raw);
        for dir_name in host.read_dir_entries(&root) {
            if !dir_name
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            {
                continue;
            }
            let exe = format!("{}\\{}\\msedgewebview2.exe", root, dir_name);
            if host.path_exists(&exe) {
                let ver = parse_version_tuple(&dir_name);
                let replace = match &best {
                    None => true,
                    Some((bv, _)) => ver > *bv,
                };
                if replace {
                    best = Some((ver, exe));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

fn split_kv_colon(line: &str) -> Option<(&str, &str)> {
    let idx_ascii = line.find(':');
    let idx_full = line.find('：');
    match (idx_ascii, idx_full) {
        (Some(a), Some(f)) => {
            if a < f {
                Some((&line[..a], &line[a + 1..]))
            } else {
                Some((&line[..f], &line[f + '：'.len_utf8()..]))
            }
        }
        (Some(a), None) => Some((&line[..a], &line[a + 1..])),
        (None, Some(f)) => Some((&line[..f], &line[f + '：'.len_utf8()..])),
        (None, None) => None,
    }
}

pub fn parse_wlan_connected_state(raw: &str) -> (Option<String>, bool) {
    let mut iface: Option<String> = None;
    let mut connected = false;
    for line in raw.lines() {
        let Some((k, v)) = split_kv_colon(line) else {
            continue;
        };
        let kl = k.trim().to_lowercase();
        let val = v.trim();
        let vl = val.to_lowercase();
        if (kl == "name" || kl == "名称") && iface.is_none() && !val.is_empty() {
            iface = Some(val.to_string());
        } else if kl == "state" || kl == "状态" {
            if vl == "connected" || vl == "已连接" {
                connected = true;
            } else if vl.contains("disconnected") || vl.contains("已断开") {
                connected = false;
            }
        }
    }
    (iface, connected)
}

pub fn parse_wlan_interfaces(raw: &str) -> Map<String, Value> {
    let mut info = Map::new();
    for line in raw.lines() {
        let Some((k, v)) = split_kv_colon(line) else {
            continue;
        };
        let kl = k.trim().to_lowercase();
        let val = v.trim();
        if kl == "ssid" {
            info.insert("ssid".into(), json!(val));
        } else if kl == "radio type" || kl == "无线电类型" {
            info.insert("radio".into(), json!(val));
        } else if kl == "band" || kl == "频带" || kl == "波段" {
            info.insert("band".into(), json!(val));
        } else if kl == "channel" || kl == "信道" || kl == "通道" {
            if let Ok(ch) = val.parse::<i64>() {
                info.insert("channel".into(), json!(ch));
            } else {
                info.insert("channel".into(), json!(val));
            }
        } else if kl == "signal" || kl == "信号" {
            info.insert("signal".into(), json!(val));
        } else if kl == "rssi" {
            info.insert("rssi".into(), json!(val));
        } else if kl.starts_with("receive rate") || kl.starts_with("接收速率") {
            info.insert("rx_mbps".into(), json!(val));
        } else if kl.starts_with("transmit rate") || kl.starts_with("传输速率") {
            info.insert("tx_mbps".into(), json!(val));
        }
    }
    info
}

pub fn parse_tcp_global(raw: &str) -> Map<String, Value> {
    let mut parsed = Map::new();
    for line in raw.lines() {
        let Some((k, v)) = split_kv_colon(line) else {
            continue;
        };
        let kl = k.trim().to_lowercase();
        let val = v.trim().to_lowercase();
        if kl.contains("receive segment coalescing") || kl.contains("接收段合并") {
            parsed.insert("rsc".into(), json!(val));
        } else if kl.contains("pacing profile") || kl.contains("节奏") || kl.contains("起搏") {
            parsed.insert("pacing".into(), json!(val));
        } else if kl.contains("auto-tuning") || kl.contains("自动调节") || kl.contains("自动调谐")
        {
            parsed.insert("autotuning".into(), json!(val));
        } else if kl.contains("receive-side scaling") || kl.contains("接收方缩放") {
            parsed.insert("rss".into(), json!(val));
        }
    }
    parsed
}

fn parse_hex_after_0x(line: &str) -> Option<u32> {
    let pos = line.find("0x").or_else(|| line.find("0X"))?;
    let hex_str: String = line[pos + 2..]
        .chars()
        .take_while(|c| c.is_ascii_hexdigit())
        .collect();
    if hex_str.is_empty() {
        None
    } else {
        u32::from_str_radix(&hex_str, 16).ok()
    }
}

pub fn parse_ping_output(raw: &str) -> (Vec<i64>, Option<i64>) {
    let mut times = Vec::new();
    let low = raw.to_lowercase();
    let bytes = low.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' || bytes[i] == b'<' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let dstart = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > dstart {
                let mut k = j;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if low[k..].starts_with("ms") {
                    if let Ok(ms) = low[dstart..j].parse::<i64>() {
                        times.push(ms);
                    }
                    i = k + 2;
                    continue;
                }
            }
        }
        i += 1;
    }

    let mut loss_pct = None;
    for chunk in raw.split('%') {
        let digits: String = chunk
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if let Ok(p) = digits.parse::<i64>() {
            if (0..=100).contains(&p) {
                loss_pct = Some(p);
                if raw.contains("loss") || raw.contains("丢失") {
                    break;
                }
            }
        }
    }
    (times, loss_pct)
}

pub fn is_wlan_connected_with_gateway(host: &dyn HostPort) -> Option<(String, String)> {
    let (_, wlan_raw, _) = host.run_cmd("netsh", &["wlan", "show", "interfaces"]);
    let (iface_opt, connected) = parse_wlan_connected_state(&wlan_raw);
    if !connected {
        return None;
    }
    let iface = iface_opt?;
    let ps = r#"
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
if ($r -and $r.NextHop) { @{ gateway = [string]$r.NextHop } | ConvertTo-Json -Compress }
"#;
    let gw = host
        .run_ps_json(ps)
        .and_then(|v| v.get("gateway").and_then(|x| x.as_str()).map(String::from))
        .unwrap_or_default();
    if gw.is_empty() {
        None
    } else {
        Some((iface, gw))
    }
}

pub fn has_default_ipv4_route(host: &dyn HostPort) -> bool {
    let ps = r#"
$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
if ($r -and $r.NextHop) { @{ ok = $true } | ConvertTo-Json -Compress }
"#;
    host.run_ps_json(ps)
        .and_then(|v| v.get("ok").and_then(|x| x.as_bool()))
        .unwrap_or(false)
}

pub fn friendly_app_label(exe_path: &str, fallback: Option<&str>) -> String {
    let low = exe_path.to_lowercase();
    if low.contains("centbrowser") {
        "CentBrowser (百分浏览器)".to_string()
    } else if low.contains("msedgewebview2.exe") {
        "Edge WebView2 (MyDouyin 渲染内核)".to_string()
    } else if low.contains("msedge.exe") {
        "Microsoft Edge".to_string()
    } else if low.contains("mydouyin") {
        "MyDouyin 客户端".to_string()
    } else if low.contains("douyin") {
        "抖音电脑版".to_string()
    } else if low.contains("bilibili") || low.contains("哔哩哔哩") {
        "哔哩哔哩客户端".to_string()
    } else if low.contains("chrome.exe") {
        "Google Chrome".to_string()
    } else {
        fallback.map(String::from).unwrap_or_else(|| {
            Path::new(exe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(exe_path)
                .to_string()
        })
    }
}

pub fn detect_video_apps(host: &dyn HostPort) -> Vec<Value> {
    let mut discovered: BTreeMap<String, Value> = BTreeMap::new();
    let gpu_prefs: BTreeMap<String, String> = host
        .reg_enum_string_values(
            RegHive::Hkcu,
            "Software\\Microsoft\\DirectX\\UserGpuPreferences",
        )
        .into_iter()
        .map(|(k, v)| (k.to_lowercase(), v))
        .collect();

    let ps = r#"
Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='msedge.exe' OR Name='msedgewebview2.exe' OR Name='MyDouyin.exe' OR Name='Douyin.exe' OR Name='firefox.exe' OR Name='bilibili.exe'" -ErrorAction SilentlyContinue |
Where-Object { $_.ExecutablePath } |
Select-Object Name, ExecutablePath -Unique |
ConvertTo-Json -Compress
"#;
    if let Some(val) = host.run_ps_json(ps) {
        let items = match val {
            Value::Array(a) => a,
            Value::Object(_) => vec![val],
            _ => Vec::new(),
        };
        for item in items {
            if let Some(exe) = item.get("ExecutablePath").and_then(|v| v.as_str()) {
                let exe = exe.trim();
                if !exe.is_empty() && host.path_exists(exe) {
                    let key = exe.to_lowercase();
                    let pref = gpu_prefs
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(|| "auto".into());
                    let dgpu_bound = pref.contains("GpuPreference=2");
                    discovered.insert(
                        key,
                        json!({
                            "name": friendly_app_label(exe, None),
                            "path": exe,
                            "running": true,
                            "gpu_pref": pref,
                            "dgpu_bound": dgpu_bound,
                        }),
                    );
                }
            }
        }
    }

    for (label, raw) in KNOWN_APP_CANDIDATES {
        let expanded = expand_env_vars(host, raw);
        if host.path_exists(&expanded) {
            let key = expanded.to_lowercase();
            if !discovered.contains_key(&key) {
                let pref = gpu_prefs
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| "auto".into());
                let dgpu_bound = pref.contains("GpuPreference=2");
                discovered.insert(
                    key,
                    json!({
                        "name": friendly_app_label(&expanded, Some(label)),
                        "path": expanded,
                        "running": false,
                        "gpu_pref": pref,
                        "dgpu_bound": dgpu_bound,
                    }),
                );
            }
        }
    }

    if let Some(s) = find_newest_webview2_path(host) {
        let key = s.to_lowercase();
        if !discovered.contains_key(&key) {
            let pref = gpu_prefs
                .get(&key)
                .cloned()
                .unwrap_or_else(|| "auto".into());
            let dgpu_bound = pref.contains("GpuPreference=2");
            discovered.insert(
                key,
                json!({
                    "name": friendly_app_label(&s, None),
                    "path": s,
                    "running": false,
                    "gpu_pref": pref,
                    "dgpu_bound": dgpu_bound,
                }),
            );
        }
    }

    let mut list: Vec<Value> = discovered.into_values().collect();
    list.sort_by(|a, b| {
        let ra = a.get("running").and_then(|v| v.as_bool()).unwrap_or(false);
        let rb = b.get("running").and_then(|v| v.as_bool()).unwrap_or(false);
        let na = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let nb = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
        (!ra).cmp(&(!rb)).then_with(|| na.cmp(nb))
    });
    list
}

pub fn get_gpu_and_display_status(host: &dyn HostPort, video_apps: Option<Vec<Value>>) -> Value {
    let ps = r#"
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$gpus = @(Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, CurrentRefreshRate, CurrentHorizontalResolution, CurrentVerticalResolution)
@{
  os_caption = $os.Caption
  os_build = $os.BuildNumber
  ram_gb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
  free_ram_gb = [math]::Round($os.FreePhysicalMemory / 1MB, 1)
  cpu_name = ($cpu.Name).Trim()
  gpus = $gpus
} | ConvertTo-Json -Depth 4 -Compress
"#;
    let sys_info = host.run_ps_json(ps).unwrap_or_else(|| json!({}));
    let overlay_mode = host.reg_read_dword(
        RegHive::Hklm,
        "SOFTWARE\\Microsoft\\Windows\\Dwm",
        "OverlayTestMode",
    );
    let hags_mode = host.reg_read_dword(
        RegHive::Hklm,
        "SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers",
        "HwSchMode",
    );
    let apps = video_apps.unwrap_or_else(|| detect_video_apps(host));
    let gpus: Vec<Value> = match sys_info.get("gpus") {
        Some(Value::Array(a)) => a.clone(),
        Some(v @ Value::Object(_)) => vec![v.clone()],
        _ => Vec::new(),
    };
    let has_virtual_or_igpu = gpus.iter().any(|g| {
        let name = g
            .get("Name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();
        name.contains("radeon(tm) graphics")
            || name.contains("uhd graphics")
            || name.contains("gameviewer")
            || name.contains("virtual")
    });
    let primary_refresh = gpus
        .iter()
        .filter_map(|g| g.get("CurrentRefreshRate").and_then(|v| v.as_u64()))
        .max()
        .unwrap_or(60);
    let unbound: Vec<Value> = apps
        .iter()
        .filter(|a| !a.get("dgpu_bound").and_then(|v| v.as_bool()).unwrap_or(false))
        .cloned()
        .collect();

    json!({
        "os_caption": sys_info.get("os_caption").cloned().unwrap_or(json!("Windows 11")),
        "os_build": sys_info.get("os_build").cloned().unwrap_or(json!("")),
        "cpu_name": sys_info.get("cpu_name").cloned().unwrap_or(json!("Unknown CPU")),
        "ram_gb": sys_info.get("ram_gb").cloned().unwrap_or(json!(0)),
        "free_ram_gb": sys_info.get("free_ram_gb").cloned().unwrap_or(json!(0)),
        "gpus": gpus,
        "primary_refresh_hz": primary_refresh,
        "multi_gpu_detected": gpus.len() > 1 || has_virtual_or_igpu,
        "mpo_disabled": overlay_mode == Some(5),
        "overlay_test_mode": overlay_mode,
        "hags_enabled": hags_mode == Some(2),
        "video_apps": apps,
        "unbound_video_apps": unbound,
    })
}

pub fn get_network_status(host: &dyn HostPort) -> Value {
    let ps = r#"
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
$alias = if ($route) { $route.InterfaceAlias } else { '' }
$adapter = if ($alias) { Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue } else { $null }
$v4dns = if ($alias) { @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses } else { @() }
$v6dns = if ($alias) { @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses } else { @() }
$v6ip = if ($alias) { @(Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -notlike 'fe80*' }).IPAddress } else { @() }
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
$clash = Get-Process -Name 'Clash Verge','clash-verge','mihomo','FlClash','FlClashCore' -ErrorAction SilentlyContinue | Select-Object -First 1
$clashInstalled = (Test-Path "$env:ProgramFiles\Clash Verge\clash-verge.exe") -or (Test-Path "$env:LOCALAPPDATA\Programs\Clash Verge\clash-verge.exe") -or (Test-Path "$env:ProgramFiles\FlClash\FlClash.exe")
$fwRules = @(Get-NetFirewallRule -DisplayName 'StreamSmooth IPv6 Block - *' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' })
$fwProgs = @($fwRules | ForEach-Object { ($_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program } | Where-Object { $_ })
@{
  alias = $alias
  gateway = if ($route) { $route.NextHop } else { '' }
  description = if ($adapter) { $adapter.InterfaceDescription } else { '' }
  link_speed = if ($adapter) { $adapter.LinkSpeed } else { '' }
  driver_version = if ($adapter) { $adapter.DriverVersion } else { '' }
  v4_dns = @($v4dns)
  v6_dns = @($v6dns)
  has_global_ipv6 = ($v6ip.Count -gt 0)
  proxy_enabled = [bool]($inet.ProxyEnable)
  proxy_server = [string]($inet.ProxyServer)
  clash_running = ($null -ne $clash)
  clash_installed = [bool]$clashInstalled
  video_ipv6_fw_count = $fwRules.Count
  video_ipv6_fw_blocked = ($fwRules.Count -gt 0)
  video_ipv6_fw_programs = @($fwProgs)
} | ConvertTo-Json -Depth 3 -Compress
"#;
    let mut net_map = match host.run_ps_json(ps) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };

    let (_, wlan_raw, _) = host.run_cmd("netsh", &["wlan", "show", "interfaces"]);
    let wlan_info = parse_wlan_interfaces(&wlan_raw);

    let (_, tcp_raw, _) = host.run_cmd("netsh", &["int", "tcp", "show", "global"]);
    let tcp_info = parse_tcp_global(&tcp_raw);

    let (_, autoconfig_raw, _) = host.run_cmd("netsh", &["wlan", "show", "autoconfig"]);
    let autoconfig_enabled =
        autoconfig_raw.to_lowercase().contains("enabled") || autoconfig_raw.contains("启用");

    let chrome_quic = host.reg_read_dword(
        RegHive::Hklm,
        "SOFTWARE\\Policies\\Google\\Chrome",
        "QuicAllowed",
    );
    let edge_quic = host.reg_read_dword(
        RegHive::Hklm,
        "SOFTWARE\\Policies\\Microsoft\\Edge",
        "QuicAllowed",
    );

    let (_, pwr_raw, _) = host.run_cmd(
        "powercfg",
        &[
            "/query",
            "SCHEME_CURRENT",
            "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1",
            "12bbebe6-58d6-4636-95bb-3217ef867c1a",
        ],
    );
    let mut wifi_pwr_ac: Option<u32> = None;
    for line in pwr_raw.lines() {
        if line.contains("交流") || line.contains("AC Power") {
            if let Some(val) = parse_hex_after_0x(line) {
                wifi_pwr_ac = Some(val);
                break;
            }
        }
    }

    let desc = net_map
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_uppercase();
    let is_mt7922 = desc.contains("MT7922") || desc.contains("RZ616") || desc.contains("MEDIATEK");
    let channel = wlan_info.get("channel").and_then(|v| v.as_i64());
    let is_dfs = matches!(channel, Some(ch) if (52..=144).contains(&ch));

    let fw_blocked = net_map
        .get("video_ipv6_fw_blocked")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let fw_progs: Vec<String> = net_map
        .get("video_ipv6_fw_programs")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let newest_wv2 = find_newest_webview2_path(host);
    let fw_stale = fw_blocked
        && (fw_progs.iter().any(|p| !host.path_exists(p))
            || newest_wv2.as_ref().map_or(false, |nw| {
                !fw_progs.iter().any(|p| p.eq_ignore_ascii_case(nw))
            }));

    net_map.insert("wlan".into(), Value::Object(wlan_info));
    net_map.insert("is_mt7922".into(), json!(is_mt7922));
    net_map.insert("is_dfs_channel".into(), json!(is_dfs));
    net_map.insert("wlan_autoconfig_enabled".into(), json!(autoconfig_enabled));
    net_map.insert("wifi_ac_power_index".into(), json!(wifi_pwr_ac));
    net_map.insert("tcp".into(), Value::Object(tcp_info));
    net_map.insert("chrome_quic_disabled".into(), json!(chrome_quic == Some(0)));
    net_map.insert("edge_quic_disabled".into(), json!(edge_quic == Some(0)));
    net_map.insert("video_ipv6_fw_stale".into(), json!(fw_stale));
    net_map.insert("webview2_path".into(), json!(newest_wv2));
    Value::Object(net_map)
}

pub fn run_latency_and_cdn_probe(host: &dyn HostPort, gateway: &str) -> Value {
    let mut gw_stats = json!({
        "gateway": gateway,
        "min_ms": Value::Null,
        "max_ms": Value::Null,
        "avg_ms": Value::Null,
        "loss_pct": Value::Null,
    });
    if !gateway.is_empty() {
        let (_, ping_out, _) = host.run_cmd("ping", &["-n", "5", "-w", "1000", gateway]);
        let (times, loss) = parse_ping_output(&ping_out);
        if !times.is_empty() {
            let min = *times.iter().min().unwrap();
            let max = *times.iter().max().unwrap();
            let avg = (times.iter().sum::<i64>() as f64 / times.len() as f64 * 10.0).round() / 10.0;
            gw_stats["min_ms"] = json!(min);
            gw_stats["max_ms"] = json!(max);
            gw_stats["avg_ms"] = json!(avg);
        }
        if let Some(l) = loss {
            gw_stats["loss_pct"] = json!(l);
        }
    }

    let targets = [
        ("B站主站", "www.bilibili.com"),
        ("B站腾讯云CDN", "upos-sz-mirrorcos.bilivideo.com"),
        ("B站阿里云CDN", "upos-sz-mirrorali.bilivideo.com"),
        ("抖音主站", "www.douyin.com"),
        ("B站MCDN(PCDN)", "xy111x111x111x111xy.mcdn.bilivideo.cn"),
    ];
    let mut probes = Vec::with_capacity(targets.len());
    for (label, host_name) in targets {
        let t0 = Instant::now();
        let mut resolved_ips: Vec<String> = Vec::new();
        let mut ipv6_first = false;
        let mut tcp_ms: Option<f64> = None;
        let mut status = "ok";

        match (host_name, 443u16).to_socket_addrs() {
            Ok(iter) => {
                let dns_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
                let addrs: Vec<_> = iter.collect();
                for addr in &addrs {
                    let ip_str = addr.ip().to_string();
                    if !resolved_ips.contains(&ip_str) {
                        resolved_ips.push(ip_str);
                    }
                }
                if let Some(first) = resolved_ips.first() {
                    ipv6_first = first.contains(':');
                }
                if !host_name.contains("mcdn.") {
                    if let Some(addr0) = addrs.first() {
                        let t1 = Instant::now();
                        match TcpStream::connect_timeout(addr0, Duration::from_secs(2)) {
                            Ok(_) => {
                                tcp_ms = Some(
                                    (t1.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0,
                                );
                            }
                            Err(_) => {
                                status = "tcp_timeout";
                            }
                        }
                    }
                }
                probes.push(json!({
                    "label": label,
                    "host": host_name,
                    "dns_ms": dns_ms,
                    "tcp_ms": tcp_ms,
                    "ipv6_first": ipv6_first,
                    "ips": resolved_ips.into_iter().take(3).collect::<Vec<_>>(),
                    "status": status,
                }));
            }
            Err(_) => {
                let dns_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
                let st = if host_name.contains("mcdn.") && dns_ms < 100.0 {
                    "blocked_fast"
                } else {
                    "dns_error"
                };
                probes.push(json!({
                    "label": label,
                    "host": host_name,
                    "dns_ms": dns_ms,
                    "tcp_ms": Value::Null,
                    "ipv6_first": false,
                    "ips": [],
                    "status": st,
                }));
            }
        }
    }

    json!({
        "gateway_ping": gw_stats,
        "cdn_probes": probes,
    })
}

pub fn get_top_network_processes(host: &dyn HostPort) -> Value {
    let ps = r#"
$conns = Get-NetTCPConnection -ErrorAction SilentlyContinue | Group-Object OwningProcess -AsHashTable
Get-Process | Where-Object { $_.WorkingSet64 -gt 80MB -or ($conns.ContainsKey($_.Id) -and $conns[$_.Id].Count -ge 15) } |
ForEach-Object {
  $cnt = if ($conns.ContainsKey($_.Id)) { $conns[$_.Id].Count } else { 0 }
  [PSCustomObject]@{
    name = $_.ProcessName
    pid = $_.Id
    mem_mb = [math]::Round($_.WorkingSet64 / 1MB, 1)
    tcp_conns = $cnt
  }
} | Sort-Object tcp_conns, mem_mb -Descending | Select-Object -First 12 | ConvertTo-Json -Compress
"#;
    match host.run_ps_json(ps) {
        Some(Value::Array(a)) => Value::Array(a),
        Some(v @ Value::Object(_)) => json!([v]),
        _ => json!([]),
    }
}

/// Pure scoring & issue-card synthesis from collected diagnostic snapshots.
pub fn compute_audit_score(
    is_admin_flag: bool,
    gpu: Value,
    net: Value,
    probe: Value,
    top_processes: Value,
) -> Value {
    let mut issues: Vec<Value> = Vec::new();
    let mut score: i32 = 100;

    let v4_dns: Vec<&str> = net
        .get("v4_dns")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let v6_dns: Vec<&str> = net
        .get("v6_dns")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let dns_guard_active = v4_dns == vec!["127.0.0.1"];
    let has_global_v6 = net
        .get("has_global_ipv6")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let ipv6_bypassing =
        dns_guard_active && has_global_v6 && v6_dns.iter().any(|a| *a != "::1");

    if !dns_guard_active {
        score -= 22;
        issues.push(json!({
            "severity": "high",
            "title": "未开启 PCDN 泛域名拦截（hosts 无法阻断动态节点）",
            "detail": "B站 *.mcdn.bilivideo.cn 与抖音 PCDN 节点使用动态随机前缀，导致晚高峰拉流卡顿、无限转圈。",
            "action_id": "enable_dns_guard",
            "action_label": "前往开启 Smart DNS",
        }));
    } else if ipv6_bypassing {
        score -= 16;
        issues.push(json!({
            "severity": "high",
            "title": "IPv6 DNS 仍在绕过本地 Smart DNS",
            "detail": "检测到网卡 IPv6 DNS 仍指向路由器（如 fe80::*），导致 MyDouyin 与浏览器绕过 127.0.0.1；请关闭后重新开启 Smart DNS 以接管 [::1]:53。",
            "action_id": "enable_dns_guard",
            "action_label": "重启守护",
        }));
    }

    if !dns_guard_active {
        if let Some(hit) = probe
            .get("cdn_probes")
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                arr.iter().find(|p| {
                    p.get("ipv6_first").and_then(|v| v.as_bool()).unwrap_or(false)
                        && !p
                            .get("host")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .contains("mcdn")
                })
            })
        {
            let h = hit.get("host").and_then(|v| v.as_str()).unwrap_or("");
            score -= 12;
            issues.push(json!({
                "severity": "high",
                "title": "视频 CDN 优先走 IPv6，易命中跨省绕路或边缘节点",
                "detail": format!("检测到 {} 优先解析为 IPv6；开启 Smart DNS「仅视频过滤 IPv6」可强制走更稳的 IPv4 商业 CDN。", h),
                "action_id": "enable_dns_guard",
                "action_label": "一键智能分流",
            }));
        }
    }

    let chrome_q = net
        .get("chrome_quic_disabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let edge_q = net
        .get("edge_quic_disabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !(chrome_q && edge_q) {
        score -= 14;
        issues.push(json!({
            "severity": "high",
            "title": "浏览器默认启用 QUIC / HTTP3 (UDP 443)",
            "detail": "国内宽带对持续大流量 UDP 常有 QoS 限速或路由器 NAT 抖动，禁用 QUIC 回退 TCP HTTP/2 更稳定。",
            "action_id": "disable_quic",
            "action_label": "禁用浏览器 QUIC",
        }));
    }

    if net
        .get("video_ipv6_fw_stale")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        score -= 8;
        issues.push(json!({
            "severity": "high",
            "title": "Edge WebView2 已自动升级，IPv6 防火墙拦截规则路径已过期",
            "detail": "旧规则仍绑定已删除的旧版本 msedgewebview2.exe；请在「网络与显卡」重新开关一次或点击同步自动更新路径。",
            "action_id": "sync_webview2",
            "action_label": "立即同步规则",
        }));
    }

    let multi_gpu = gpu
        .get("multi_gpu_detected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if let Some(unbound) = gpu.get("unbound_video_apps").and_then(|v| v.as_array()) {
        if multi_gpu && !unbound.is_empty() {
            score -= 14;
            let names: Vec<&str> = unbound
                .iter()
                .take(3)
                .filter_map(|a| a.get("name").and_then(|v| v.as_str()))
                .collect();
            issues.push(json!({
                "severity": "high",
                "title": format!("多显卡共存下，{} 未绑定独立显卡", names.join("、")),
                "detail": "本机存在独显、核显或虚拟显卡，未强制绑定独显易导致跨卡帧拷贝与高刷掉帧。",
                "action_id": "bind_dgpu",
                "action_label": "强制绑定独显",
            }));
        }
    }

    if !gpu
        .get("mpo_disabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        score -= 12;
        let hz = gpu
            .get("primary_refresh_hz")
            .and_then(|v| v.as_u64())
            .unwrap_or(60);
        issues.push(json!({
            "severity": "medium",
            "title": format!("Windows 11 MPO 多平面叠加处于开启状态 ({} Hz)", hz),
            "detail": "高刷屏刷弹幕与瀑布流时 MPO 易触发微卡顿与掉帧（关闭需重启生效）。",
            "action_id": "disable_mpo",
            "action_label": "优化显卡 MPO",
        }));
    }

    if net
        .get("is_mt7922")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        && net
            .get("wlan_autoconfig_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        score -= 10;
        issues.push(json!({
            "severity": "medium",
            "title": "MediaTek MT7922 (RZ616) Wi-Fi 后台周期扫频开启",
            "detail": "MT7922 周期性扫描周边信道会引发 1~3 秒规律性跳 Ping 与短视频切换卡顿。",
            "action_id": "wifi_tuning",
            "action_label": "优化 Wi-Fi 扫频",
        }));
    }

    if net
        .get("is_dfs_channel")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        score -= 6;
        let ch = net
            .get("wlan")
            .and_then(|w| w.get("channel"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        issues.push(json!({
            "severity": "medium",
            "title": format!("当前 Wi-Fi 位于 5 GHz DFS 雷达信道（信道 {}）", ch),
            "detail": "DFS 信道受雷达避让影响偶发降频或瞬断；建议在路由器后台固定为 36~48 或 149~165 信道。",
            "action_id": "wifi_tuning",
            "action_label": "查看 Wi-Fi 优化",
        }));
    }

    let rsc = net
        .get("tcp")
        .and_then(|t| t.get("rsc"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if rsc.contains("enabled") || rsc.contains("启用") {
        score -= 6;
        issues.push(json!({
            "severity": "medium",
            "title": "TCP 接收段合并 (RSC) 开启",
            "detail": "部分无线网卡开启 RSC 会加剧包合并延迟抖动，关闭后配合 Pacing 可使流媒体缓冲更平滑。",
            "action_id": "tcp_tuning",
            "action_label": "TCP 低抖动调优",
        }));
    }

    if issues.is_empty() {
        issues.push(json!({
            "severity": "ok",
            "title": "全部关键音视频与网络通道均已处于最佳优化状态",
            "detail": "PCDN 拦截、QUIC 策略、防火墙规则、多显卡绑定与 Wi-Fi 低抖动设置均已就绪。",
            "action_id": "",
            "action_label": "",
        }));
    }

    json!({
        "is_admin": is_admin_flag,
        "health_score": score.clamp(0, 100),
        "dns_guard_active": dns_guard_active,
        "gpu": gpu,
        "network": net,
        "probe": probe,
        "top_processes": top_processes,
        "issues": issues,
    })
}

pub fn run_full_audit(host: &dyn HostPort) -> Value {
    let apps = detect_video_apps(host);
    let gpu = get_gpu_and_display_status(host, Some(apps));
    let net = get_network_status(host);
    let gateway = net.get("gateway").and_then(|v| v.as_str()).unwrap_or("");
    let probe = run_latency_and_cdn_probe(host, gateway);
    let procs = get_top_network_processes(host);
    compute_audit_score(host.is_admin(), gpu, net, probe, procs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake_host::FakeHost;

    #[test]
    fn parses_chinese_utf8_netsh_and_ping_outputs() {
        let tcp_sample = "TCP 全局参数\n\
接收方缩放状态          : enabled\n\
接收窗口自动调节级别    : normal\n\
接收段合并状态          : disabled\n\
节奏配置文件            : always\n";
        let tcp = parse_tcp_global(tcp_sample);
        assert_eq!(tcp.get("rss").and_then(|v| v.as_str()), Some("enabled"));
        assert_eq!(tcp.get("rsc").and_then(|v| v.as_str()), Some("disabled"));
        assert_eq!(tcp.get("pacing").and_then(|v| v.as_str()), Some("always"));

        let wlan_sample = "    名称                   ： WLAN\n\
    状态                   ： 已连接\n\
    波段                   ： 5 GHz\n\
    通道                   : 153\n\
    信号                   : 80%\n\
    接收速率(Mbps)         : 1201\n\
    传输速率 (Mbps)        : 1201\n";
        let wlan = parse_wlan_interfaces(wlan_sample);
        assert_eq!(wlan.get("band").and_then(|v| v.as_str()), Some("5 GHz"));
        assert_eq!(wlan.get("channel").and_then(|v| v.as_i64()), Some(153));
        assert_eq!(
            parse_wlan_connected_state(wlan_sample),
            (Some("WLAN".to_string()), true)
        );

        let (times, loss) =
            parse_ping_output("Reply from 192.168.5.1: bytes=32 time=3ms TTL=64\nReply time=5ms\nLost = 0 (0% loss)");
        assert_eq!(times, vec![3, 5]);
        assert_eq!(loss, Some(0));
    }

    #[test]
    fn detects_stale_webview2_firewall_and_stays_read_only() {
        let host = FakeHost::new(true);
        let root = "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application";
        host.set_dir(root, &["159.0.4402.78", "159.0.4402.100"]);
        host.add_file(&format!("{}\\159.0.4402.78\\msedgewebview2.exe", root));
        host.add_file(&format!("{}\\159.0.4402.100\\msedgewebview2.exe", root));

        assert_eq!(
            find_newest_webview2_path(&host),
            Some(format!("{}\\159.0.4402.100\\msedgewebview2.exe", root))
        );

        host.set_ps_default(
            "Get-NetFirewallRule",
            0,
            &json!({
                "alias": "WLAN",
                "gateway": "",
                "description": "MT7922",
                "v4_dns": ["127.0.0.1"],
                "v6_dns": ["::1"],
                "has_global_ipv6": true,
                "video_ipv6_fw_count": 1,
                "video_ipv6_fw_blocked": true,
                "video_ipv6_fw_programs": [format!("{}\\159.0.4402.55\\msedgewebview2.exe", root)]
            })
            .to_string(),
            "",
        );
        host.set_cmd_default("netsh wlan show autoconfig", 0, "Auto configuration logic is enabled", "");
        host.set_cmd_default("netsh int tcp show global", 0, "Receive Segment Coalescing State : disabled", "");
        host.reg_write_dword(RegHive::Hklm, "SOFTWARE\\Policies\\Google\\Chrome", "QuicAllowed", 0).unwrap();
        host.reg_write_dword(RegHive::Hklm, "SOFTWARE\\Policies\\Microsoft\\Edge", "QuicAllowed", 0).unwrap();
        host.reg_write_dword(RegHive::Hklm, "SOFTWARE\\Microsoft\\Windows\\Dwm", "OverlayTestMode", 5).unwrap();

        let audit = run_full_audit(&host);
        assert_eq!(
            audit
                .get("network")
                .and_then(|n| n.get("video_ipv6_fw_stale"))
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        let has_stale_issue = audit
            .get("issues")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().any(|i| i.get("action_id").and_then(|x| x.as_str()) == Some("sync_webview2")))
            .unwrap_or(false);
        assert!(has_stale_issue);
        // Audit must never run mutating commands
        assert!(!host.recorded_cmds().iter().any(|c| c.contains(" set ")));
    }
}
