//! Dual-stack UDP Smart DNS server with `SIO_UDP_CONNRESET` disabled, 16-worker bounded pool,
//! 1024-entry LRU cache (45s TTL), and two-tier EDNS-first upstream racing.

use crate::dns::packet::{
    build_empty_noerror_response, build_nxdomain_response, build_servfail_response,
    parse_dns_question,
};
use crate::dns::policy::{
    is_local_lan_domain, is_pcdn_domain, partition_upstreams, should_filter_aaaa,
};
use crate::platform::now_hms;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, IPPROTO_IPV6, IPV6_V6ONLY, SIO_UDP_CONNRESET, SOL_SOCKET, SO_RCVBUF,
};

const CACHE_CAPACITY: usize = 1024;
const CACHE_TTL: Duration = Duration::from_secs(45);
const WORKER_COUNT: usize = 16;
const WORKER_QUEUE_CAP: usize = 256;
const MAX_RECENT_EVENTS: usize = 60;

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
            let resp = build_servfail_response(&job.packet, q.qend);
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
        let bound_port = sock4.local_addr().map_err(|e| e.to_string())?.port();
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

        {
            let sock = sock4.clone();
            let st = state.clone();
            let tx = job_tx.clone();
            threads.push(thread::spawn(move || serve_loop(sock, st, tx, None)));
        }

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
                    threads.push(thread::spawn(move || {
                        serve_loop(sock6, st, tx, Some(alive))
                    }));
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
