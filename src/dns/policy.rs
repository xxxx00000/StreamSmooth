//! Pure DNS routing & filtering policy: PCDN rules, whitelist, AAAA/HTTPS suppression,
//! and EDNS-first upstream partitioning (zero I/O).

use crate::platform::glob_match_ci;
use std::net::Ipv4Addr;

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

pub fn is_private_lan_ipv4(ip: &str) -> bool {
    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
        return false;
    };
    addr.is_private() || addr.is_link_local() || addr.is_loopback()
}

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

/// Partition valid non-loopback IPv4 resolvers into `(public_upstreams, lan_upstreams)`.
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
