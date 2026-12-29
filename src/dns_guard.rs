//! Pure-Rust local dual-stack Smart DNS proxy for PCDN blocking, selective AAAA/HTTPS filtering,
//! LRU caching, Windows WSAECONNRESET survival, and safe Windows adapter DNS binding.

use crate::backup::BackupManager;
use crate::util::{glob_match_ci, now_hms, ps_escape, run_ps, run_ps_json};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, IPPROTO_IPV6, IPV6_V6ONLY, SIO_UDP_CONNRESET, SOL_SOCKET, SO_RCVBUF,
};

pub const DEFAULT_PCDN_SUFFIXES: &[&str] = &[
    "mcdn.bilivideo.cn",
    "mcdn.bilivideo.com",
    "szbdyd.com",
    "pcdn.bilivideo.cn",
    "pcdn.bilivideo.com",
    "p2p.douyucdn.cn",
    "pull-hs-f5-hot.flive.douyincdn.com",
];

pub const DEFAULT_PCDN_PATTERNS: &[&str] = &[
    "*pcdn*.biliapi.net",
    "*pcdn*.bilivideo.cn",
    "*pcdn*.bilivideo.com",
    "*pcdn*.douyincdn.com",
    "*pcdn*.bytefcdn.com",
    "*.v1d.szbdyd.com",
];

pub const VIDEO_IPV6_FILTER_SUFFIXES: &[&str] = &[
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
];

pub const OFFICIAL_CDN_WHITELIST_PREFIXES: &[&str] = &[
    "upos-sz-mirror",
    "upos-hz-mirror",
    "upos-tf-mirror",
    "www.bilibili.com",
    "api.bilibili.com",
    "www.douyin.com",
];

const CACHE_CAPACITY: usize = 1024;
const CACHE_TTL: Duration = Duration::from_secs(45);
const WORKER_COUNT: usize = 16;
const WORKER_QUEUE_CAP: usize = 256;
const MAX_RECENT_EVENTS: usize = 60;

/// Disable Windows `WSAECONNRESET` (10054) on UDP sockets so client early-close never kills recv_from.
fn configure_udp_socket(sock: &UdpSocket, ipv6_only: bool) {
    let raw = sock.as_raw_socket() as usize;
    unsafe {
        let rcvbuf: i32 = 262_144;
        let _ = setsockopt(
            raw,
            SOL_SOCKET,
            SO_RCVBUF,
            (&rcvbuf as *const i32).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        );
        if ipv6_only {
            let one: i32 = 1;
            let _ = setsockopt(
                raw,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&one as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as i32,
            );
        }
        extern "system" {
            fn WSAIoctl(
                s: usize,
                dw_io_control_code: u32,
                lpv_in_buffer: *const core::ffi::c_void,
                cb_in_buffer: u32,
                lpv_out_buffer: *mut core::ffi::c_void,
                cb_out_buffer: u32,
                lpcb_bytes_returned: *mut u32,
                lp_overlapped: *mut core::ffi::c_void,
                lp_completion_routine: *const core::ffi::c_void,
            ) -> i32;
        }
        let mut false_val: i32 = 0;
        let mut bytes_returned: u32 = 0;
        let _ = WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&mut false_val as *mut i32).cast(),
            std::mem::size_of::<i32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
    }
}

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub txid: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub qend: usize,
}

fn decode_dns_name(packet: &[u8], mut offset: usize) -> Result<(String, usize), &'static str> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_offset = offset;
    let mut visited = HashSet::new();
    let len = packet.len();

    while offset < len {
        if !visited.insert(offset) {
            return Err("DNS name compression loop");
        }
        let size = packet[offset] as usize;
        if size == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        if (size & 0xC0) == 0xC0 {
            if offset + 1 >= len {
                return Err("Truncated DNS pointer");
            }
            let ptr = ((size & 0x3F) << 8) | (packet[offset + 1] as usize);
            if !jumped {
                end_offset = offset + 2;
            }
            offset = ptr;
            jumped = true;
            continue;
        }
        if size > 63 || offset + 1 + size > len {
            return Err("Invalid DNS label length");
        }
        let label = String::from_utf8_lossy(&packet[offset + 1..offset + 1 + size]).into_owned();
        labels.push(label);
        offset += 1 + size;
        if !jumped {
            end_offset = offset;
        }
    }

    let joined = labels.join(".").to_lowercase();
    Ok((joined.trim_matches('.').to_string(), end_offset))
}

pub fn parse_dns_question(packet: &[u8]) -> Result<DnsQuestion, &'static str> {
    if packet.len() < 12 {
        return Err("DNS packet shorter than 12 bytes");
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount < 1 {
        return Err("DNS packet contains no questions");
    }
    let (qname, qend) = decode_dns_name(packet, 12)?;
    if qend + 4 > packet.len() {
        return Err("Truncated DNS question tail");
    }
    let qtype = u16::from_be_bytes([packet[qend], packet[qend + 1]]);
    let qclass = u16::from_be_bytes([packet[qend + 2], packet[qend + 3]]);
    Ok(DnsQuestion {
        txid,
        qname,
        qtype,
        qclass,
        qend: qend + 4,
    })
}

fn build_minimal_header_response(query: &[u8], qend: usize, rcode: u16) -> Vec<u8> {
    let txid = u16::from_be_bytes([query[0], query[1]]);
    let req_flags = u16::from_be_bytes([query[2], query[3]]);
    let rd = req_flags & 0x0100;
    let resp_flags = 0x8480 | rd | (rcode & 0x0F);
    let mut out = Vec::with_capacity(qend);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    out.extend_from_slice(&query[12..qend]);
    out
}

pub fn build_nxdomain_response(query: &[u8], qend: usize) -> Vec<u8> {
    build_minimal_header_response(query, qend, 3)
}

pub fn build_empty_noerror_response(query: &[u8], qend: usize) -> Vec<u8> {
    build_minimal_header_response(query, qend, 0)
}

pub fn build_dns_query(domain: &str, qtype: u16, txid: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + 18);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for part in domain.trim_matches('.').split('.') {
        if !part.is_empty() {
            out.push(part.len() as u8);
            out.extend_from_slice(part.as_bytes());
        }
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

/// Exact zero-dependency equivalent of `(^|\.)(xy\d+x|p2p|pcdn)[a-z0-9-]*\.(bilivideo|biliapi|douyincdn)\.`
fn matches_dynamic_pcdn(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 3 {
        return false;
    }
    for i in 0..(labels.len() - 2) {
        let next = labels[i + 1];
        if !matches!(next, "bilivideo" | "biliapi" | "douyincdn") {
            continue;
        }
        let cur = labels[i].as_bytes();
        let rest = if let Some(after_xy) = cur.strip_prefix(b"xy") {
            let digits = after_xy.iter().take_while(|b| b.is_ascii_digit()).count();
            if digits >= 1 && after_xy.get(digits) == Some(&b'x') {
                Some(&after_xy[digits + 1..])
            } else {
                None
            }
        } else if let Some(after_p2p) = cur.strip_prefix(b"p2p") {
            Some(after_p2p)
        } else if let Some(after_pcdn) = cur.strip_prefix(b"pcdn") {
            Some(after_pcdn)
        } else {
            None
        };
        if let Some(tail) = rest {
            if tail
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            {
                return true;
            }
        }
    }
    false
}

pub fn is_pcdn_domain(qname: &str, custom_rules: &[String]) -> bool {
    let host = qname.trim_matches('.').to_lowercase();
    if host.is_empty() {
        return false;
    }
    for prefix in OFFICIAL_CDN_WHITELIST_PREFIXES {
        if host.starts_with(prefix) {
            return false;
        }
    }
    for suffix in DEFAULT_PCDN_SUFFIXES {
        if host == *suffix || host.ends_with(&format!(".{}", suffix)) {
            return true;
        }
    }
    for pattern in DEFAULT_PCDN_PATTERNS {
        if glob_match_ci(&host, pattern) {
            return true;
        }
    }
    if matches_dynamic_pcdn(&host) {
        return true;
    }
    for rule in custom_rules {
        let r = rule.trim().to_lowercase();
        if r.is_empty() || r.starts_with('#') {
            continue;
        }
        if r.contains('*') || r.contains('?') {
            if glob_match_ci(&host, &r) {
                return true;
            }
        } else if host == r || host.ends_with(&format!(".{}", r)) {
            return true;
        }
    }
    false
}

pub fn should_filter_aaaa(qname: &str) -> bool {
    let host = qname.trim_matches('.').to_lowercase();
    if host.is_empty() {
        return false;
    }
    VIDEO_IPV6_FILTER_SUFFIXES
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{}", s)))
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsEvent {
    pub time: String,
    pub domain: String,
    pub qtype: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsStats {
    pub total_queries: u64,
    pub pcdn_blocked: u64,
    pub aaaa_filtered: u64,
    pub cache_hits: u64,
    pub upstream_errors: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsStatus {
    pub running: bool,
    pub listen: String,
    pub ipv6_listening: bool,
    pub filter_video_ipv6: bool,
    pub upstreams: Vec<String>,
    pub custom_rules: Vec<String>,
    pub interface_alias: Option<String>,
    pub stats: DnsStats,
    pub recent_events: Vec<DnsEvent>,
}

struct LruCache {
    map: HashMap<(String, u16, u16), (Instant, Vec<u8>)>,
    order: VecDeque<(String, u16, u16)>,
}

impl LruCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&mut self, key: &(String, u16, u16), now: Instant) -> Option<Vec<u8>> {
        if let Some((exp, body)) = self.map.get(key) {
            if *exp > now {
                let cloned = body.clone();
                self.order.retain(|k| k != key);
                self.order.push_back(key.clone());
                return Some(cloned);
            }
        }
        self.map.remove(key);
        self.order.retain(|k| k != key);
        None
    }

    fn insert(&mut self, key: (String, u16, u16), exp: Instant, body: Vec<u8>) {
        if !self.map.contains_key(&key) && self.map.len() >= CACHE_CAPACITY {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            }
        }
        self.order.retain(|k| k != &key);
        self.order.push_back(key.clone());
        self.map.insert(key, (exp, body));
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }
}

struct DnsOptions {
    filter_video_ipv6: bool,
    custom_rules: Vec<String>,
    upstreams: Vec<String>,
}

struct SharedState {
    stop: AtomicBool,
    total_queries: AtomicU64,
    pcdn_blocked: AtomicU64,
    aaaa_filtered: AtomicU64,
    cache_hits: AtomicU64,
    upstream_errors: AtomicU64,
    opts: RwLock<DnsOptions>,
    cache: Mutex<LruCache>,
    events: Mutex<VecDeque<DnsEvent>>,
}

impl SharedState {
    fn record_event(&self, qname: &str, qtype: u16, action: &str, detail: &str) {
        let qtype_label = match qtype {
            1 => "A".to_string(),
            28 => "AAAA".to_string(),
            5 => "CNAME".to_string(),
            65 => "HTTPS".to_string(),
            other => other.to_string(),
        };
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        events.push_front(DnsEvent {
            time: now_hms(),
            domain: qname.to_string(),
            qtype: qtype_label,
            action: action.to_string(),
            detail: detail.to_string(),
        });
        while events.len() > MAX_RECENT_EVENTS {
            events.pop_back();
        }
    }
}

struct DnsJob {
    sock: Arc<UdpSocket>,
    packet: Vec<u8>,
    addr: SocketAddr,
}

/// Return true for RFC1918 private, link-local, or loopback IPv4 addresses (e.g. LAN routers like 192.168.5.1).
pub fn is_private_lan_ipv4(ip: &str) -> bool {
    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
        return false;
    };
    addr.is_private() || addr.is_link_local() || addr.is_loopback()
}

/// Return true for single-label hostnames or local/router domains that should query the LAN router first.
pub fn is_local_lan_domain(qname: &str) -> bool {
    let host = qname.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() {
        return false;
    }
    if !host.contains('.') {
        return true;
    }
    const LAN_SUFFIXES: &[&str] = &[
        "local",
        "lan",
        "home",
        "home.arpa",
        "internal",
        "localdomain",
        "miwifi.com",
        "tplogin.cn",
        "melogin.cn",
        "falogin.cn",
        "tendawifi.com",
        "router.asus.com",
    ];
    LAN_SUFFIXES
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{}", s)))
}

/// Partition valid non-loopback IPv4 DNS servers into `(public_upstreams, lan_upstreams)`.
/// Always ensures `223.5.5.5` and `119.29.29.29` are included in `public_upstreams`.
pub fn partition_upstreams(raw: &[String]) -> (Vec<String>, Vec<String>) {
    let mut public = Vec::new();
    let mut lan = Vec::new();
    for ip in raw {
        let Ok(addr) = ip.parse::<Ipv4Addr>() else {
            continue;
        };
        if addr.is_loopback() {
            continue;
        }
        if addr.is_private() || addr.is_link_local() {
            if !lan.iter().any(|x: &String| x == ip) {
                lan.push(ip.clone());
            }
        } else if !public.iter().any(|x: &String| x == ip) {
            public.push(ip.clone());
        }
    }
    for fb in ["223.5.5.5", "119.29.29.29"] {
        if !public.iter().any(|x| x == fb) {
            public.push(fb.to_string());
        }
    }
    (public, lan)
}

fn race_upstream_group(query: &[u8], targets: &[String], timeout_ms: u64) -> Option<Vec<u8>> {
    let batch: Vec<String> = targets.iter().take(3).cloned().collect();
    if batch.is_empty() {
        return None;
    }
    let count = batch.len();
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let done = Arc::new(AtomicBool::new(false));
    for up in batch {
        let q = query.to_vec();
        let tx = tx.clone();
        let done = done.clone();
        thread::spawn(move || {
            let Ok(ip) = up.parse::<Ipv4Addr>() else {
                return;
            };
            let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) else {
                return;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
            let _ = sock.set_write_timeout(Some(Duration::from_millis(800)));
            let dest = SocketAddr::V4(SocketAddrV4::new(ip, 53));
            if sock.send_to(&q, dest).is_err() {
                return;
            }
            let mut buf = [0u8; 4096];
            if let Ok((n, _)) = sock.recv_from(&mut buf) {
                if n >= 12 && !done.load(Ordering::Acquire) {
                    let rcode = u16::from_be_bytes([buf[2], buf[3]]) & 0x0F;
                    if rcode == 0 || rcode == 3 {
                        done.store(true, Ordering::Release);
                    }
                    let _ = tx.send(buf[..n].to_vec());
                }
            }
        });
    }
    drop(tx);

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut fallback: Option<Vec<u8>> = None;
    for _ in 0..count {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match rx.recv_timeout(rem) {
            Ok(resp) if resp.len() >= 12 => {
                let rcode = u16::from_be_bytes([resp[2], resp[3]]) & 0x0F;
                if rcode == 0 || rcode == 3 {
                    return Some(resp);
                }
                if fallback.is_none() {
                    fallback = Some(resp);
                }
            }
            _ => break,
        }
    }
    fallback
}

fn forward_race(query: &[u8], qname: &str, upstreams: &[String]) -> Option<Vec<u8>> {
    let (public, lan) = partition_upstreams(upstreams);
    if is_local_lan_domain(qname) && !lan.is_empty() {
        if let Some(resp) = race_upstream_group(query, &lan, 800) {
            return Some(resp);
        }
        return race_upstream_group(query, &public, 1500);
    }
    // Public & video CDN domains: race public EDNS-capable DNS first so the 3ms LAN router
    // cannot hijack resolution with a single congested ISP node IP.
    if let Some(resp) = race_upstream_group(query, &public, 1600) {
        return Some(resp);
    }
    if !lan.is_empty() {
        return race_upstream_group(query, &lan, 1000);
    }
    None
}

fn handle_job(state: &SharedState, job: DnsJob) {
    let Ok(q) = parse_dns_question(&job.packet) else {
        return;
    };
    state.total_queries.fetch_add(1, Ordering::Relaxed);

    let (filter_v6, custom, upstreams) = {
        let opts = state.opts.read().unwrap_or_else(|e| e.into_inner());
        (
            opts.filter_video_ipv6,
            opts.custom_rules.clone(),
            opts.upstreams.clone(),
        )
    };

    if is_pcdn_domain(&q.qname, &custom) {
        let resp = build_nxdomain_response(&job.packet, q.qend);
        state.pcdn_blocked.fetch_add(1, Ordering::Relaxed);
        state.record_event(&q.qname, q.qtype, "BLOCKED_PCDN", "NXDOMAIN (<1ms)");
        let _ = job.sock.send_to(&resp, job.addr);
        return;
    }

    // QTYPE 28 = AAAA, QTYPE 65 = HTTPS (prevents WebView2 ipv6hint/h3 bypass)
    if filter_v6 && (q.qtype == 28 || q.qtype == 65) && should_filter_aaaa(&q.qname) {
        let resp = build_empty_noerror_response(&job.packet, q.qend);
        state.aaaa_filtered.fetch_add(1, Ordering::Relaxed);
        state.record_event(
            &q.qname,
            q.qtype,
            "FILTERED_IPV6",
            "强制视频走IPv4商业CDN",
        );
        let _ = job.sock.send_to(&resp, job.addr);
        return;
    }

    let key = (q.qname.clone(), q.qtype, q.qclass);
    let now = Instant::now();
    if let Some(body) = state
        .cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key, now)
    {
        state.cache_hits.fetch_add(1, Ordering::Relaxed);
        let mut resp = Vec::with_capacity(2 + body.len());
        resp.extend_from_slice(&q.txid.to_be_bytes());
        resp.extend_from_slice(&body);
        let _ = job.sock.send_to(&resp, job.addr);
        return;
    }

    match forward_race(&job.packet, &q.qname, &upstreams) {
        Some(upstream_resp) if upstream_resp.len() >= 12 => {
            state
                .cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(key, now + CACHE_TTL, upstream_resp[2..].to_vec());
            if q.qname.contains("bilibili")
                || q.qname.contains("bilivideo")
                || q.qname.contains("douyin")
                || q.qname.contains("hdslb")
            {
                state.record_event(&q.qname, q.qtype, "ALLOWED", "已放行至商业CDN");
            }
            let _ = job.sock.send_to(&upstream_resp, job.addr);
        }
        _ => {
            state.upstream_errors.fetch_add(1, Ordering::Relaxed);
            state.record_event(&q.qname, q.qtype, "UPSTREAM_ERR", "上游超时");
            let resp = build_minimal_header_response(&job.packet, q.qend, 2);
            let _ = job.sock.send_to(&resp, job.addr);
        }
    }
}

pub struct SmartDnsServer {
    state: Arc<SharedState>,
    listen_host: String,
    pub bound_port: u16,
    pub bound_port6: Option<u16>,
    ipv6_alive: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    job_tx: Option<mpsc::SyncSender<DnsJob>>,
}

impl SmartDnsServer {
    pub fn start(
        listen_host: &str,
        listen_port: u16,
        upstreams: Vec<String>,
        filter_video_ipv6: bool,
        custom_rules: Vec<String>,
        enable_ipv6_listener: bool,
    ) -> Result<Self, String> {
        let up = if upstreams.is_empty() {
            vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()]
        } else {
            upstreams
        };
        let state = Arc::new(SharedState {
            stop: AtomicBool::new(false),
            total_queries: AtomicU64::new(0),
            pcdn_blocked: AtomicU64::new(0),
            aaaa_filtered: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
            opts: RwLock::new(DnsOptions {
                filter_video_ipv6,
                custom_rules,
                upstreams: up,
            }),
            cache: Mutex::new(LruCache::new()),
            events: Mutex::new(VecDeque::new()),
        });

        let sock4 = UdpSocket::bind(format!("{}:{}", listen_host, listen_port))
            .map_err(|e| format!("无法绑定本地 {} 端口: {}", listen_port, e))?;
        configure_udp_socket(&sock4, false);
        let _ = sock4.set_read_timeout(Some(Duration::from_millis(350)));
        let bound_port = sock4
            .local_addr()
            .map_err(|e| e.to_string())?
            .port();
        let sock4 = Arc::new(sock4);

        let (job_tx, job_rx) = mpsc::sync_channel::<DnsJob>(WORKER_QUEUE_CAP);
        let rx = Arc::new(Mutex::new(job_rx));
        let mut threads = Vec::with_capacity(WORKER_COUNT + 2);
        for _ in 0..WORKER_COUNT {
            let rx = rx.clone();
            let st = state.clone();
            threads.push(thread::spawn(move || loop {
                if st.stop.load(Ordering::Relaxed) {
                    break;
                }
                let next = {
                    let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                    guard.recv_timeout(Duration::from_millis(250))
                };
                match next {
                    Ok(job) => handle_job(&st, job),
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }));
        }

        // IPv4 listener loop
        {
            let sock = sock4.clone();
            let st = state.clone();
            let tx = job_tx.clone();
            threads.push(thread::spawn(move || serve_loop(sock, st, tx, None)));
        }

        // Optional IPv6 [::1] listener loop
        let ipv6_alive = Arc::new(AtomicBool::new(false));
        let mut bound_port6 = None;
        if enable_ipv6_listener && listen_host == "127.0.0.1" {
            let addr6 = SocketAddrV6::new(std::net::Ipv6Addr::LOCALHOST, listen_port, 0, 0);
            if let Ok(sock6) = UdpSocket::bind(addr6) {
                configure_udp_socket(&sock6, true);
                let _ = sock6.set_read_timeout(Some(Duration::from_millis(350)));
                if let Ok(local) = sock6.local_addr() {
                    bound_port6 = Some(local.port());
                    ipv6_alive.store(true, Ordering::Relaxed);
                    let sock6 = Arc::new(sock6);
                    let st = state.clone();
                    let tx = job_tx.clone();
                    let alive = ipv6_alive.clone();
                    threads.push(thread::spawn(move || serve_loop(sock6, st, tx, Some(alive))));
                }
            }
        }

        Ok(Self {
            state,
            listen_host: listen_host.to_string(),
            bound_port,
            bound_port6,
            ipv6_alive,
            threads,
            job_tx: Some(job_tx),
        })
    }

    #[allow(dead_code)]
    pub fn is_running(&self) -> bool {
        !self.state.stop.load(Ordering::Relaxed)
    }

    pub fn set_options(&self, filter_video_ipv6: bool, custom_rules: Vec<String>) {
        {
            let mut opts = self.state.opts.write().unwrap_or_else(|e| e.into_inner());
            opts.filter_video_ipv6 = filter_video_ipv6;
            opts.custom_rules = custom_rules;
        }
        self.state
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn get_status(&self, interface_alias: Option<String>) -> DnsStatus {
        let listen = match self.bound_port6 {
            Some(p6) => format!("{}:{} + [::1]:{}", self.listen_host, self.bound_port, p6),
            None => format!("{}:{}", self.listen_host, self.bound_port),
        };
        let opts = self.state.opts.read().unwrap_or_else(|e| e.into_inner());
        let events = self
            .state
            .events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect();
        DnsStatus {
            running: self.is_running(),
            listen,
            ipv6_listening: self.ipv6_alive.load(Ordering::Relaxed),
            filter_video_ipv6: opts.filter_video_ipv6,
            upstreams: opts.upstreams.clone(),
            custom_rules: opts.custom_rules.clone(),
            interface_alias,
            stats: DnsStats {
                total_queries: self.state.total_queries.load(Ordering::Relaxed),
                pcdn_blocked: self.state.pcdn_blocked.load(Ordering::Relaxed),
                aaaa_filtered: self.state.aaaa_filtered.load(Ordering::Relaxed),
                cache_hits: self.state.cache_hits.load(Ordering::Relaxed),
                upstream_errors: self.state.upstream_errors.load(Ordering::Relaxed),
            },
            recent_events: events,
        }
    }

    pub fn stop(&mut self) {
        self.state.stop.store(true, Ordering::SeqCst);
        self.job_tx.take();
        for th in self.threads.drain(..) {
            let _ = th.join();
        }
        self.ipv6_alive.store(false, Ordering::Relaxed);
    }
}

impl Drop for SmartDnsServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve_loop(
    sock: Arc<UdpSocket>,
    state: Arc<SharedState>,
    tx: mpsc::SyncSender<DnsJob>,
    alive_flag: Option<Arc<AtomicBool>>,
) {
    let mut buf = [0u8; 4096];
    while !state.stop.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, addr)) if n > 0 => {
                let job = DnsJob {
                    sock: sock.clone(),
                    packet: buf[..n].to_vec(),
                    addr,
                };
                let _ = tx.try_send(job);
            }
            Ok(_) => continue,
            Err(e) => {
                use std::io::ErrorKind;
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock
                        | ErrorKind::TimedOut
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                ) {
                    continue;
                }
                if state.stop.load(Ordering::Relaxed) {
                    break;
                }
                // Guard against raw Windows WSAECONNRESET (10054) / WSAEMSGSIZE (10040)
                if matches!(e.raw_os_error(), Some(10054) | Some(10040)) {
                    continue;
                }
                if matches!(e.raw_os_error(), Some(10004) | Some(10038)) {
                    break;
                }
                continue;
            }
        }
    }
    if let Some(f) = alive_flag {
        f.store(false, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct BinderInner {
    server: Option<SmartDnsServer>,
    active_alias: Option<String>,
}

pub struct SystemDnsBinder {
    backup_mgr: Arc<BackupManager>,
    inner: Mutex<BinderInner>,
}

const DNS_BACKUP_KEY: &str = "system_dns_config";

impl SystemDnsBinder {
    pub fn new(backup_mgr: Arc<BackupManager>) -> Self {
        Self {
            backup_mgr,
            inner: Mutex::new(BinderInner::default()),
        }
    }

    fn detect_primary_interface() -> Result<Value, String> {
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
        run_ps_json(ps).ok_or_else(|| "未能检测到活动的默认网络适配器".to_string())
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

    fn status_from_inner(inner: &BinderInner) -> DnsStatus {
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

    #[allow(dead_code)]
    pub fn is_running(&self) -> bool {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.server.as_ref().map(|s| s.is_running()).unwrap_or(false)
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

        let info = match Self::detect_primary_interface() {
            Ok(v) => v,
            Err(e) => {
                return json!({
                    "ok": false,
                    "message": e,
                    "status": Self::status_from_inner(&inner),
                })
            }
        };
        let alias = info
            .get("alias")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if alias.is_empty() {
            return json!({
                "ok": false,
                "message": "未能检测到活动的默认网络适配器",
                "status": Self::status_from_inner(&inner),
            });
        }

        let v4_servers: Vec<String> = info
            .get("v4_servers")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let v6_servers: Vec<String> = info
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

        // Put EDNS-capable public DNS first; keep private LAN router DNS strictly as fallback / LAN-domain resolver.
        let mut upstreams: Vec<String> = vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()];
        let mut lan_dns: Vec<String> = Vec::new();
        for ip in &v4_servers {
            let Ok(addr) = ip.parse::<Ipv4Addr>() else {
                continue;
            };
            if addr.is_loopback() {
                continue;
            }
            if is_private_lan_ipv4(ip) {
                if !lan_dns.iter().any(|x| x == ip) {
                    lan_dns.push(ip.clone());
                }
            } else if !upstreams.iter().any(|x| x == ip) {
                upstreams.push(ip.clone());
            }
        }
        upstreams.extend(lan_dns);

        self.backup_mgr.save_original(
            DNS_BACKUP_KEY,
            json!({
                "alias": alias,
                "v4_servers": v4_servers,
                "v6_servers": v6_servers,
                "dhcp": dhcp,
            }),
        );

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

        let safe_alias = ps_escape(&alias);
        let server_list = if has_v6 {
            "@('127.0.0.1', '::1')"
        } else {
            "@('127.0.0.1')"
        };
        let ps_set = format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses {} -ErrorAction Stop; ipconfig /flushdns | Out-Null",
            safe_alias, server_list
        );
        let (rc, _out, err) = run_ps(&ps_set);
        if rc != 0 {
            drop(srv);
            return json!({
                "ok": false,
                "message": format!("设置网卡 DNS 失败（请确认已使用管理员权限运行）: {}", err),
                "status": Self::status_from_inner(&inner),
            });
        }

        inner.server = Some(srv);
        inner.active_alias = Some(alias.clone());
        let mode_label = if has_v6 { "IPv4+IPv6 双栈" } else { "IPv4" };
        self.backup_mgr.log(
            "INFO",
            "DNS_GUARD_ENABLE",
            &format!(
                "接口 {} 已启用 Smart DNS（{}，视频IPv6过滤={}）",
                alias, mode_label, filter_video_ipv6
            ),
        );
        json!({
            "ok": true,
            "message": format!("已在 {} 启用 {} PCDN 拦截守护", alias, mode_label),
            "status": Self::status_from_inner(&inner),
        })
    }

    pub fn disable(&self) -> Value {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let restored_msg = self.restore_dns_unlocked(&inner);
        if let Some(mut srv) = inner.server.take() {
            srv.stop();
        }
        inner.active_alias = None;
        self.backup_mgr.log("INFO", "DNS_GUARD_DISABLE", &restored_msg);
        json!({
            "ok": true,
            "message": restored_msg,
            "status": Self::status_from_inner(&inner),
        })
    }

    fn restore_dns_unlocked(&self, inner: &BinderInner) -> String {
        if let Some(Value::Object(orig)) = self.backup_mgr.get_original(DNS_BACKUP_KEY) {
            if let Some(alias_raw) = orig.get("alias").and_then(|v| v.as_str()) {
                let alias = ps_escape(alias_raw);
                let v4: Vec<String> = orig
                    .get("v4_servers")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .filter(|s| *s != "127.0.0.1")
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
                            .filter(|s| *s != "::1")
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let dhcp = orig
                    .get("dhcp")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Enabled");
                let mut cmds = Vec::new();
                if dhcp == "Enabled" {
                    cmds.push(format!(
                        "Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses -ErrorAction SilentlyContinue",
                        alias
                    ));
                } else {
                    let mut all = v4;
                    all.extend(v6);
                    if !all.is_empty() {
                        let list = all
                            .iter()
                            .map(|x| format!("'{}'", ps_escape(x)))
                            .collect::<Vec<_>>()
                            .join(",");
                        cmds.push(format!(
                            "Set-DnsClientServerAddress -InterfaceAlias '{}' -ServerAddresses @({}) -ErrorAction SilentlyContinue",
                            alias, list
                        ));
                    } else {
                        cmds.push(format!(
                            "Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses -ErrorAction SilentlyContinue",
                            alias
                        ));
                    }
                }
                cmds.push("ipconfig /flushdns | Out-Null".to_string());
                let _ = run_ps(&cmds.join("; "));
                self.backup_mgr.clear_backup(Some(DNS_BACKUP_KEY));
                return format!("已停止 Smart DNS 并还原 {} 原始 IPv4/IPv6 DNS", alias_raw);
            }
        }
        if let Some(ref alias_raw) = inner.active_alias {
            let safe_alias = ps_escape(alias_raw);
            let _ = run_ps(&format!(
                "Set-DnsClientServerAddress -InterfaceAlias '{}' -ResetServerAddresses -ErrorAction SilentlyContinue; ipconfig /flushdns | Out-Null",
                safe_alias
            ));
        }
        "已停止 Smart DNS".to_string()
    }

    /// Guarantee DNS restoration on shutdown or panic unwind.
    pub fn emergency_restore(&self) {
        let needs_restore = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.server.is_some() || self.backup_mgr.has_backup(DNS_BACKUP_KEY)
        };
        if needs_restore {
            let _ = self.disable();
        }
    }
}

impl Drop for SystemDnsBinder {
    fn drop(&mut self) {
        self.emergency_restore();
    }
}
