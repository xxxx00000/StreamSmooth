//! Pure-std loopback HTTP server serving embedded modular UI assets and token-gated `/api/*` RPC.

use crate::engine::AppService;
use crate::platform::tray::APP_ICON_BYTES;
use crate::platform::{generate_token, CREATE_NO_WINDOW};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const DEFAULT_UI_PORT: u16 = 17853;

const UI_HTML: &str = include_str!("../../ui/index.html");
const CSS_BASE: &str = include_str!("../../ui/styles/base.css");
const CSS_SHELL: &str = include_str!("../../ui/styles/shell.css");
const CSS_STYLE_APPLE: &str = include_str!("../../ui/styles/style-apple.css");
const CSS_STYLE_MATERIAL: &str = include_str!("../../ui/styles/style-material.css");
const CSS_STYLE_NOTHING: &str = include_str!("../../ui/styles/style-nothing.css");
const CSS_STYLE_SPATIAL: &str = include_str!("../../ui/styles/style-spatial.css");
const JS_CORE_API: &str = include_str!("../../ui/core/api.js");
const JS_CORE_STORE: &str = include_str!("../../ui/core/store.js");
const JS_CORE_ACTIONS: &str = include_str!("../../ui/core/actions.js");
const JS_APP_THEME_BRIDGE: &str = include_str!("../../ui/app/theme-bridge.js");
const JS_APP_RENDER: &str = include_str!("../../ui/app/render.js");
const JS_APP_MAIN: &str = include_str!("../../ui/app/main.js");

pub struct HttpUiServer {
    pub port: u16,
    pub token: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl HttpUiServer {
    pub fn start(service: Arc<AppService>, preferred_port: Option<u16>) -> Result<Self, String> {
        let port_try = preferred_port.unwrap_or(DEFAULT_UI_PORT);
        let listener = TcpListener::bind(("127.0.0.1", port_try))
            .or_else(|_| TcpListener::bind(("127.0.0.1", 0)))
            .map_err(|e| format!("无法绑定本地 UI HTTP 端口: {}", e))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        listener
            .set_nonblocking(true)
            .map_err(|e| e.to_string())?;

        let token = generate_token();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let token_clone = token.clone();

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let svc = service.clone();
                        let tok = token_clone.clone();
                        thread::spawn(move || handle_client(stream, &svc, &tok));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(35));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });

        Ok(Self {
            port,
            token,
            stop,
            handle: Some(handle),
        })
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/?token={}", self.port, self.token)
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for HttpUiServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn handle_client(mut stream: TcpStream, service: &AppService, expected_token: &str) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                if buf.len() > 65536 {
                    write_response(&mut stream, "413 Payload Too Large", "text/plain", b"Too large");
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");

    let mut content_length: usize = 0;
    let mut auth_token = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            } else if kl == "x-auth-token" {
                auth_token = val.to_string();
            }
        }
    }

    let body_start = header_end + 4;
    if content_length > 1024 * 1024 {
        write_response(&mut stream, "413 Payload Too Large", "text/plain", b"Too large");
        return;
    }
    while buf.len() < body_start + content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let body_slice = if buf.len() >= body_start {
        let end = (body_start + content_length).min(buf.len());
        &buf[body_start..end]
    } else {
        &[]
    };

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let meta = format!("<meta name=\"ss-token\" content=\"{}\">", expected_token);
            let html = UI_HTML.replace("</head>", &format!("  {}\n</head>", meta));
            write_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            );
        }
        ("GET", "/styles/base.css") => write_response(
            &mut stream,
            "200 OK",
            "text/css; charset=utf-8",
            CSS_BASE.as_bytes(),
        ),
        ("GET", "/styles/shell.css") => write_response(
            &mut stream,
            "200 OK",
            "text/css; charset=utf-8",
            CSS_SHELL.as_bytes(),
        ),
        ("GET", "/styles/style-apple.css") => write_response(
            &mut stream,
            "200 OK",
            "text/css; charset=utf-8",
            CSS_STYLE_APPLE.as_bytes(),
        ),
        ("GET", "/styles/style-material.css") => write_response(
            &mut stream,
            "200 OK",
            "text/css; charset=utf-8",
            CSS_STYLE_MATERIAL.as_bytes(),
        ),
        ("GET", "/styles/style-nothing.css") => write_response(
            &mut stream,
            "200 OK",
            "text/css; charset=utf-8",
            CSS_STYLE_NOTHING.as_bytes(),
        ),
        ("GET", "/styles/style-spatial.css") => write_response(
            &mut stream,
            "200 OK",
            "text/css; charset=utf-8",
            CSS_STYLE_SPATIAL.as_bytes(),
        ),
        ("GET", "/core/api.js") => write_response(
            &mut stream,
            "200 OK",
            "application/javascript; charset=utf-8",
            JS_CORE_API.as_bytes(),
        ),
        ("GET", "/core/store.js") => write_response(
            &mut stream,
            "200 OK",
            "application/javascript; charset=utf-8",
            JS_CORE_STORE.as_bytes(),
        ),
        ("GET", "/core/actions.js") => write_response(
            &mut stream,
            "200 OK",
            "application/javascript; charset=utf-8",
            JS_CORE_ACTIONS.as_bytes(),
        ),
        ("GET", "/app/theme-bridge.js") => write_response(
            &mut stream,
            "200 OK",
            "application/javascript; charset=utf-8",
            JS_APP_THEME_BRIDGE.as_bytes(),
        ),
        ("GET", "/app/render.js") => write_response(
            &mut stream,
            "200 OK",
            "application/javascript; charset=utf-8",
            JS_APP_RENDER.as_bytes(),
        ),
        ("GET", "/app/main.js") => write_response(
            &mut stream,
            "200 OK",
            "application/javascript; charset=utf-8",
            JS_APP_MAIN.as_bytes(),
        ),
        ("GET", "/favicon.ico") => {
            write_response(&mut stream, "200 OK", "image/x-icon", APP_ICON_BYTES);
        }
        ("POST", p) if p.starts_with("/api/") => {
            if auth_token != expected_token {
                write_response(
                    &mut stream,
                    "403 Forbidden",
                    "application/json; charset=utf-8",
                    br#"{"ok":false,"error":"forbidden"}"#,
                );
                return;
            }
            let api_method = &p["/api/".len()..];
            let args: Vec<Value> = if body_slice.is_empty() {
                Vec::new()
            } else {
                match serde_json::from_slice::<Value>(body_slice) {
                    Ok(Value::Object(m)) => m
                        .get("args")
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default(),
                    Ok(Value::Array(a)) => a,
                    _ => Vec::new(),
                }
            };
            match service.dispatch(api_method, &args) {
                Ok(val) => {
                    let body = serde_json::to_vec(&val).unwrap_or_else(|_| b"{}".to_vec());
                    write_response(
                        &mut stream,
                        "200 OK",
                        "application/json; charset=utf-8",
                        &body,
                    );
                }
                Err(e) => {
                    let body = serde_json::to_vec(&json!({ "ok": false, "error": e }))
                        .unwrap_or_else(|_| b"{}".to_vec());
                    write_response(
                        &mut stream,
                        "404 Not Found",
                        "application/json; charset=utf-8",
                        &body,
                    );
                }
            }
        }
        _ => write_response(&mut stream, "404 Not Found", "text/plain", b"Not found"),
    }
}

/// Launch StreamSmooth's own native Win32 WebView2 child window (never launches `msedge.exe`).
pub fn launch_app_window(url: &str) {
    if crate::platform::webview_win::focus_existing_ui_window() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let _ = Command::new(exe)
        .args(["--ui-window", url])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake_host::FakeHost;
    use std::fs;

    fn http_get_or_post(port: u16, req: &str) -> (u16, Vec<u8>) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&raw[..split]);
        let status = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, raw[split + 4..].to_vec())
    }

    #[test]
    fn http_server_serves_modular_assets_and_enforces_token_auth() {
        let tmp = std::env::temp_dir().join(format!("ss_v3_http_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let host = Arc::new(FakeHost::new(true));
        let svc = AppService::new(host, Some(&tmp));
        let mut srv = HttpUiServer::start(svc, Some(0)).unwrap();
        let port = srv.port;
        let tok = srv.token.clone();

        for path in [
            "/",
            "/styles/base.css",
            "/styles/shell.css",
            "/styles/style-apple.css",
            "/styles/style-material.css",
            "/styles/style-nothing.css",
            "/styles/style-spatial.css",
            "/core/api.js",
            "/core/store.js",
            "/core/actions.js",
            "/app/theme-bridge.js",
            "/app/render.js",
            "/app/main.js",
            "/favicon.ico",
        ] {
            let req = format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", path);
            let (st, body) = http_get_or_post(port, &req);
            assert_eq!(st, 200, "asset {} failed", path);
            assert!(!body.is_empty(), "asset {} empty", path);
        }

        let (st_unauth, _) = http_get_or_post(
            port,
            "POST /api/get_settings HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert_eq!(st_unauth, 403);

        let save_body = r#"{"args":[{"theme":"dark","ui_style":"nothing"}]}"#;
        let req_save = format!(
            "POST /api/save_settings HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Auth-Token: {}\r\nContent-Length: {}\r\n\r\n{}",
            tok,
            save_body.len(),
            save_body
        );
        let (st_save, resp_save) = http_get_or_post(port, &req_save);
        assert_eq!(st_save, 200);
        let parsed: Value = serde_json::from_slice(&resp_save).unwrap();
        assert_eq!(parsed["theme"], json!("dark"));
        assert_eq!(parsed["ui_style"], json!("nothing"));

        let req_clash = format!(
            "POST /api/get_clash_rules HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Auth-Token: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            tok
        );
        let (st_clash, body_clash) = http_get_or_post(port, &req_clash);
        assert_eq!(st_clash, 200);
        assert!(String::from_utf8_lossy(&body_clash).contains("mcdn.bilivideo.cn"));

        let req_restore = format!(
            "POST /api/restore_all HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Auth-Token: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            tok
        );
        let (st_restore, _) = http_get_or_post(port, &req_restore);
        assert_eq!(st_restore, 200);

        srv.stop();
        let _ = fs::remove_dir_all(&tmp);
    }
}
