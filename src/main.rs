// cdnrust: Rust 版 CDN 单二进制 —— 哪吒探针 + 中文面板 + VLESS/Trojan WS 代理。
// 行为与 cdnnzdailijs（全 JS 版）对齐：单端口分流、代理默认关、直连默认、
// UUID 按公网 IP 派生、控制台静默、面板哨兵自动临时隧道。
// 环境变量：NZ_SERVER / NZ_CLIENT_SECRET / NZ_UUID / NZ_TLS / NZ_REPORT_DELAY /
//   NZ_DISABLE_COMMAND / NZ_ROTATE_SEC / PROXY_UUID / PANEL_PASSWORD / PANEL_PATH(默认/pk) /
//   PROXY=on|off / PUBLIC_HOST /
//   ALLOCATED_PORT|SERVER_PORT|PORT / INDEX_INTERNAL_PORT / PANEL_WATCH=off
mod config;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bytes::Bytes;
use sha1::{Digest as _, Sha1};
use sha2::{Digest as _, Sha224, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;

// ---------------- 配置与状态 ----------------
fn env_or(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}
fn decode_parts(parts: &[&str]) -> String {
    let joined: String = parts.concat();
    B64.decode(joined)
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default()
}
// 面板路径单源变量（同 JS PX.panelPath）：PANEL_PATH 环境变量，默认 /pk；
// 面板路由与哨兵检查都跟随它，/api/pk/* 接口路径不变。
fn normalize_panel_path(raw: &str) -> String {
    let mut p = raw.trim().to_string();
    if p.is_empty() {
        return "/pk".to_string();
    }
    if !p.starts_with('/') {
        p = format!("/{}", p);
    }
    while p.len() > 1 && p.ends_with('/') {
        p.pop();
    }
    // 根路径会遮住首页、/api/pk* 与接口冲突、空白/?/# 不是合法路径：回退默认
    if p == "/"
        || p == "/api/pk"
        || p.starts_with("/api/pk/")
        || p.chars().any(|c| c.is_whitespace() || c == '?' || c == '#')
    {
        return "/pk".to_string();
    }
    p
}
struct Cfg {
    nz_server: String,
    nz_secret: String,
    nz_tls: bool,
    nz_delay: u64,
    nz_delay_random: bool,
    nz_rotate_secs: u64,
    disable_command: bool,
    panel_password: String,
    panel_path: String,
    proxy_on: bool,
    mux_port: u16,
    diary_port: u16,
    public_host: String,
    sentinel: bool,
}
impl Cfg {
    fn load() -> Cfg {
        let server = {
            let e = env_or("NZ_SERVER", "");
            if e.is_empty() { decode_parts(config::SERVER_PARTS) } else { e }
        };
        let secret = {
            let e = env_or("NZ_CLIENT_SECRET", "");
            if e.is_empty() { decode_parts(config::KEY_PARTS) } else { e }
        };
        let tls_env = std::env::var("NZ_TLS").unwrap_or_default();
        let mux = ["ALLOCATED_PORT", "SERVER_PORT", "PORT"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .filter_map(|v| v.parse::<u16>().ok())
            .next()
            .unwrap_or(3000);
        Cfg {
            nz_server: server,
            nz_secret: secret,
            nz_tls: !matches!(tls_env.to_lowercase().as_str(), "0" | "false" | "no"),
            nz_delay: env_or("NZ_REPORT_DELAY", "4").parse::<u64>().unwrap_or(4).max(1),
            // 未显式设 NZ_REPORT_DELAY 时默认 4~7 秒随机上报防齐发；显式设置固定按变量
            nz_delay_random: std::env::var("NZ_REPORT_DELAY").map(|v| v.is_empty()).unwrap_or(true),
            // 连接轮换接力：面板经 CF/反代约 60 秒掐长流，PING 保不住，
            // 默认 48 秒（实际 42~48 随机）在被掐前先建新束确认再断旧束，
            // 针不断、日志不刷；显式 NZ_ROTATE_SEC=0 才关，>0 按该值轮换
            nz_rotate_secs: match std::env::var("NZ_ROTATE_SEC") {
                Ok(v) if !v.trim().is_empty() => v.trim().parse::<u64>().unwrap_or(48),
                _ => 48,
            },
            disable_command: matches!(
                env_or("NZ_DISABLE_COMMAND", "").to_lowercase().as_str(),
                "1" | "true" | "yes"
            ),
            panel_password: env_or("PANEL_PASSWORD", "1715"),
            panel_path: normalize_panel_path(&env_or("PANEL_PATH", "/pk")),
            proxy_on: matches!(
                env_or("PROXY", "").to_lowercase().as_str(),
                "on" | "1" | "true" | "yes"
            ),
            mux_port: mux,
            diary_port: env_or("INDEX_INTERNAL_PORT", "18083").parse().unwrap_or(18083),
            public_host: env_or("PUBLIC_HOST", ""),
            sentinel: !matches!(
                env_or("PANEL_WATCH", "").to_lowercase().as_str(),
                "off" | "0" | "false" | "no"
            ),
        }
    }
}

struct State {
    running: bool,
    typ: String,  // vless | trojan
    mode: String, // direct | tunnel
    tunnel_url: String,
    tunnel_handle: Option<cloudflare_quick_tunnel::QuickTunnelHandle>,
    tunnel_starting: bool,
    tunnel_pinned: bool, // 哨兵为面板开的隧道：停节点/切直连都不关
    uuid: String,
    node_id: String,
    public_ip: String,
    seen_host: String, // 访问请求 Host 头记忆（同 JS pxState.seenHost），哨兵自动域名一路
    nezha_online: bool,
    nezha_uuid: String,
    nz_enabled: bool,
    nz_handle: Option<tokio::task::JoinHandle<()>>,
    logs: VecDeque<String>, // 环形日志缓冲，上限 50（面板只看最近 20）
    last_log: (String, u64), // 同文日志 60 秒去重
    log_throttle: HashMap<String, (u64, u32)>,
}
struct App {
    cfg: Cfg,
    st: Mutex<State>,
    writable: PathBuf,
}
impl App {
    fn log(&self, line: &str) {
        // 日志精简：只记开始与错误；同文 60 秒内只记首条，单行截断 512。
        let line: String = line.chars().take(512).collect();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        {
            let mut st = self.st.lock().unwrap();
            if st.last_log.0 == line && now.saturating_sub(st.last_log.1) < 60 {
                return;
            }
            st.last_log = (line.clone(), now);
        }
        let s = format!("[{}] [cdnrust] {}", iso_now(), line);
        // 日志落 nzbg（与 JS 版同路径），控制台静默；目录只建一次
        static LOG_DIR_ONCE: std::sync::Once = std::sync::Once::new();
        LOG_DIR_ONCE.call_once(|| {
            let _ = std::fs::create_dir_all("node_modules/.cache");
        });
        if let Ok(mut fh) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("node_modules/.cache/nzbg")
        {
            use std::io::Write;
            let _ = writeln!(fh, "{}", s);
        }
        let mut st = self.st.lock().unwrap();
        st.logs.push_back(s);
        while st.logs.len() > 50 {
            st.logs.pop_front();
        }
    }
    // 同类日志节流：窗口内只记首条，下一条带被压条数（防断线/轮换刷屏落盘）
    fn log_throttled(&self, key: &str, window_secs: u64, line: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let suppressed = {
            let mut st = self.st.lock().unwrap();
            let e = st.log_throttle.entry(key.to_string()).or_insert((0, 0));
            if e.0 != 0 && now.saturating_sub(e.0) < window_secs {
                e.1 += 1;
                return;
            }
            let n = e.1;
            *e = (now, 0);
            n
        };
        if suppressed > 0 {
            self.log(&format!("{} (+{} suppressed)", line, suppressed));
        } else {
            self.log(line);
        }
    }
}
fn iso_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // 简化 ISO（UTC），不引入 chrono
    let (y, mo, d, h, mi, s) = civil(secs);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z", y, mo, d, h, mi, s)
}
fn civil(secs: u64) -> (u64, u64, u64, u64, u64, u64) {
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant civil_from_days
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u64, m, d, h, mi, s)
}

// 智能选写入目录：/tmp 能写且剩余 >=120MB 用 /tmp，否则 node_modules/.cache
fn writable_dir() -> PathBuf {
    let tmp = std::env::temp_dir();
    let ok = (|| -> bool {
        if let Some(free) = statvfs_free(&tmp) {
            if free < 120 * 1024 * 1024 {
                return false;
            }
        }
        let probe = tmp.join(format!(".wtest-{}", std::process::id()));
        if std::fs::write(&probe, b"ok").is_err() {
            return false;
        }
        let _ = std::fs::remove_file(&probe);
        true
    })();
    if ok {
        return tmp;
    }
    let d = PathBuf::from("node_modules/.cache");
    let _ = std::fs::create_dir_all(&d);
    d
}
fn statvfs_free(p: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 {
            return None;
        }
        Some(st.f_bavail as u64 * st.f_frsize as u64)
    }
}
fn statvfs_total_used(p: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) != 0 {
            return None;
        }
        let total = st.f_blocks as u64 * st.f_frsize as u64;
        let used = (st.f_blocks - st.f_bfree) as u64 * st.f_frsize as u64;
        Some((total, used))
    }
}

// ---------------- 哈希 / UUID ----------------
fn sha256_hex(s: &str) -> String {
    let h = Sha256::digest(s.as_bytes());
    h.iter().map(|b| format!("{:02x}", b)).collect()
}
fn uuid_from_seed(seed: &str) -> String {
    let mut h = Sha256::digest(format!("nezha-agent-uuid:{}", seed).as_bytes()).to_vec();
    h[6] = (h[6] & 0x0f) | 0x40;
    h[8] = (h[8] & 0x3f) | 0x80;
    let x: String = h[..16].iter().map(|b| format!("{:02x}", b)).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &x[0..8],
        &x[8..12],
        &x[12..16],
        &x[16..20],
        &x[20..32]
    )
}
fn hmac_sha256_hex(key: &str, msg: &str) -> String {
    let mut k = key.as_bytes().to_vec();
    if k.len() > 64 {
        k = Sha256::digest(&k).to_vec();
    }
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = Sha256::digest([ipad.as_slice(), msg.as_bytes()].concat());
    let outer = Sha256::digest([opad.as_slice(), inner.as_slice()].concat());
    outer.iter().map(|b| format!("{:02x}", b)).collect()
}
fn rand_u64() -> u64 {
    let mut buf = [0u8; 8];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut buf);
    }
    u64::from_le_bytes(buf)
}
fn rand_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut buf);
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------- 出站连接（支持 HTTPS_PROXY CONNECT，Percher 类平台） ----------------
fn egress_proxy() -> Option<(String, u16, Option<String>)> {
    for k in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(v) = std::env::var(k) {
            let v = v.trim().to_string();
            let rest = v
                .strip_prefix("http://")
                .or_else(|| v.strip_prefix("https://"))
                .unwrap_or(&v);
            let hostport = rest.split('/').next().unwrap_or("");
            // 支持 user:pass@host:port
            let (auth, hp) = match hostport.rsplit_once('@') {
                Some((a, h)) => (Some(B64.encode(a)), h),
                None => (None, hostport),
            };
            if let Some((h, p)) = hp.rsplit_once(':') {
                if let Ok(port) = p.parse::<u16>() {
                    return Some((h.to_string(), port, auth));
                }
            }
            if !hp.is_empty() {
                return Some((hp.to_string(), 8080, auth));
            }
        }
    }
    None
}
async fn tcp_connect(host: &str, port: u16) -> std::io::Result<TcpStream> {
    if let Some((ph, pp, auth)) = egress_proxy() {
        let mut sock = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((ph.as_str(), pp)))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "egress connect timeout"))??;
        let req = match &auth {
            Some(a) => format!(
                "CONNECT {h}:{p} HTTP/1.1\r\nHost: {h}:{p}\r\nProxy-Authorization: Basic {a}\r\n\r\n",
                h = host,
                p = port,
                a = a
            ),
            None => format!(
                "CONNECT {h}:{p} HTTP/1.1\r\nHost: {h}:{p}\r\n\r\n",
                h = host,
                p = port
            ),
        };
        sock.write_all(req.as_bytes()).await?;
        // 读响应头到 \r\n\r\n
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 1024];
        let head_end;
        loop {
            let n = tokio::time::timeout(Duration::from_secs(15), sock.read(&mut tmp))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "egress CONNECT timeout"))??;
            if n == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "egress closed"));
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                head_end = pos + 4;
                break;
            }
            if buf.len() > 16384 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "egress head too large"));
            }
        }
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        if !(head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                format!("egress CONNECT {}", head.lines().next().unwrap_or("")),
            ));
        }
        if buf.len() > head_end {
            // CONNECT 后多读的字节极少见；丢弃会坏协议，这里直接报错重连更安全
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "egress extra bytes"));
        }
        return Ok(sock);
    }
    tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host, port)))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout"))?
}
fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// TLS 客户端（webpki 根证书）
fn tls_connector(alpn: &[&[u8]]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}
async fn tls_connect(
    host: &str,
    port: u16,
    alpn: &[&[u8]],
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let sock = tcp_connect(host, port).await?;
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    tls_connector(alpn)
        .connect(name, sock)
        .await
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::ConnectionAborted, e.to_string()))
}

// 简单 HTTPS GET（跟随重定向），返回 (status, headers小写map, body)
async fn https_get(url: &str, max_body: usize) -> Result<(u16, HashMap<String, String>, Vec<u8>), String> {
    let mut cur = url.to_string();
    for _ in 0..7 {
        let (host, port, path) = parse_url(&cur).ok_or("bad url")?;
        let mut stream = tls_connect(&host, port, &[b"http/1.1"])
            .await
            .map_err(|e| e.to_string())?;
        let host_hdr = if host.contains(':') {
            format!("[{}]", host)
        } else {
            host.clone()
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cdnrust\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            path, host_hdr
        );
        stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut raw: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 16384];
        loop {
            match tokio::time::timeout(Duration::from_secs(60), stream.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    raw.extend_from_slice(&tmp[..n]);
                    if raw.len() > max_body + 65536 {
                        break;
                    }
                }
                Ok(Err(e)) => return Err(e.to_string()),
                Err(_) => return Err("https read timeout".into()),
            }
        }
        let pos = find_subslice(&raw, b"\r\n\r\n").ok_or("no http head")?;
        let head = String::from_utf8_lossy(&raw[..pos]).to_string();
        let mut lines = head.lines();
        let status: u16 = lines
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut headers = HashMap::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                headers.insert(k.trim().to_lowercase(), v.trim().to_string());
            }
        }
        let body_raw = &raw[pos + 4..];
        if [301, 302, 303, 307, 308].contains(&status) {
            if let Some(loc) = headers.get("location") {
                cur = if loc.starts_with("http") {
                    loc.clone()
                } else {
                    format!("https://{}{}", host, loc)
                };
                continue;
            }
        }
        let body = if headers.get("transfer-encoding").map(|v| v.contains("chunked")).unwrap_or(false) {
            dechunk(body_raw)
        } else {
            body_raw.to_vec()
        };
        return Ok((status, headers, body));
    }
    Err("too many redirects".into())
}
fn dechunk(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let line_end = match find_subslice(&raw[i..], b"\r\n") {
            Some(p) => i + p,
            None => break,
        };
        let size_str = String::from_utf8_lossy(&raw[i..line_end]).trim().to_string();
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("0"), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = (start + size).min(raw.len());
        out.extend_from_slice(&raw[start..end]);
        i = end + 2;
    }
    out
}
fn parse_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if hostport.starts_with('[') {
        match hostport.find(']') {
            Some(end) => {
                let p = hostport[end + 1..]
                    .strip_prefix(':')
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(443);
                (hostport[1..end].to_string(), p)
            }
            None => (hostport.to_string(), 443),
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().unwrap_or(443)),
            None => (hostport.to_string(), 443),
        }
    };
    Some((host, port, path.to_string()))
}
async fn fetch_public_ip() -> String {
    for url in [
        "https://api.ipify.org",
        "https://api64.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
        "https://checkip.amazonaws.com",
    ] {
        if let Ok(Ok((200, _, body))) =
            tokio::time::timeout(Duration::from_secs(5), https_get(url, 256)).await
        {
            let ip = String::from_utf8_lossy(&body)
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            if !ip.is_empty() && !is_private_ipv4(&ip) {
                return ip;
            }
        }
    }
    String::new()
}
fn blog_host(raw: &str) -> String {
    let mut host = raw.trim().to_string();
    for scheme in ["https://", "http://"] {
        if host.to_lowercase().starts_with(scheme) {
            host = host[scheme.len()..].to_string();
            break;
        }
    }
    host = host.split('/').next().unwrap_or("").split('?').next().unwrap_or("").to_string();
    if host.starts_with('[') {
        if let Some(end) = host.find(']') {
            host = host[1..end].to_string();
        }
    } else if host.matches(':').count() == 1 {
        host = host.split(':').next().unwrap_or("").to_string();
    }
    if host.is_empty() || host == "localhost" {
        return String::new();
    }
    if !host.chars().any(|c| c.is_ascii_alphabetic()) && is_private_ipv4(&host) {
        return String::new(); // 内网 IP 不打印
    }
    host
}
fn print_blog(app: &Arc<App>, force: bool) {
    if PRINTED_BLOG.load(Ordering::SeqCst) {
        return;
    }
    // 只打印公网 IP:分配端口（或手填公网域名）；公网 IP 没查到先不打印，
    // 等 fetch_public_ip 回来再打，绝不用内网 IP/127 凑数（force 兜底除外）。
    let mut host = blog_host(&app.cfg.public_host);
    if host.is_empty() {
        host = blog_host(&env_or("SERVER_IP", ""));
    }
    if host.is_empty() {
        host = blog_host(&env_or("P_SERVER_IP", ""));
    }
    if host.is_empty() {
        host = blog_host(&app.st.lock().unwrap().public_ip.clone());
    }
    if host.is_empty() && !force {
        return;
    }
    if PRINTED_BLOG.swap(true, Ordering::SeqCst) {
        return;
    }
    if host.is_empty() {
        host = "127.0.0.1".into();
    }
    println!("Blog address: http://{}:{}/", host, app.cfg.mux_port);
}

// ---------------- protobuf 手工编解码（与 JS 版同字段号） ----------------
fn pb_varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}
fn pb_uint(field: u64, n: u64, out: &mut Vec<u8>) {
    if n == 0 {
        return;
    }
    pb_varint(field << 3, out);
    pb_varint(n, out);
}
fn pb_bool(field: u64, b: bool, out: &mut Vec<u8>) {
    if b {
        pb_varint(field << 3, out);
        out.push(1);
    }
}
fn pb_double(field: u64, x: f64, out: &mut Vec<u8>) {
    if x == 0.0 {
        return;
    }
    out.push(((field << 3) | 1) as u8);
    out.extend_from_slice(&x.to_le_bytes());
}
fn pb_float(field: u64, x: f32, out: &mut Vec<u8>) {
    if x == 0.0 {
        return;
    }
    out.push(((field << 3) | 5) as u8);
    out.extend_from_slice(&x.to_le_bytes());
}
fn pb_bytes(field: u64, buf: &[u8], out: &mut Vec<u8>) {
    if buf.is_empty() {
        return;
    }
    pb_varint((field << 3) | 2, out);
    pb_varint(buf.len() as u64, out);
    out.extend_from_slice(buf);
}
fn pb_str(field: u64, s: &str, out: &mut Vec<u8>) {
    pb_bytes(field, s.as_bytes(), out);
}
#[derive(Clone)]
enum PbVal {
    Num(u64),
    Bytes(Vec<u8>),
}
fn pb_decode(buf: &[u8]) -> HashMap<u64, Vec<PbVal>> {
    let mut fields: HashMap<u64, Vec<PbVal>> = HashMap::new();
    let mut i = 0usize;
    let read_varint = |buf: &[u8], i: &mut usize| -> u64 {
        let mut v: u64 = 0;
        let mut shift = 0;
        while *i < buf.len() {
            let b = buf[*i];
            *i += 1;
            v |= ((b & 0x7f) as u64) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
        }
        v
    };
    while i < buf.len() {
        let tag = read_varint(buf, &mut i);
        let field = tag >> 3;
        let wire = tag & 7;
        let val = match wire {
            0 => PbVal::Num(read_varint(buf, &mut i)),
            1 => {
                let v = buf.get(i..i + 8).unwrap_or(&[]).to_vec();
                i += 8;
                PbVal::Bytes(v)
            }
            5 => {
                let v = buf.get(i..i + 4).unwrap_or(&[]).to_vec();
                i += 4;
                PbVal::Bytes(v)
            }
            2 => {
                let len = read_varint(buf, &mut i) as usize;
                let v = buf.get(i..(i + len).min(buf.len())).unwrap_or(&[]).to_vec();
                i += len;
                PbVal::Bytes(v)
            }
            _ => break,
        };
        fields.entry(field).or_default().push(val);
    }
    fields
}
fn pb_num(f: &HashMap<u64, Vec<PbVal>>, field: u64) -> u64 {
    match f.get(&field).and_then(|v| v.first()) {
        Some(PbVal::Num(n)) => *n,
        _ => 0,
    }
}
fn pb_text(f: &HashMap<u64, Vec<PbVal>>, field: u64) -> String {
    match f.get(&field).and_then(|v| v.first()) {
        Some(PbVal::Bytes(b)) => String::from_utf8_lossy(b).to_string(),
        _ => String::new(),
    }
}
// 缓冲池：WS 帧/代理数据块写完回收复用，免每包新分配；
// 池内总容量封顶 3MB、单块封顶 64KB，空闲不占大内存（与 JS 版同口径）
static BUF_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
fn pool_get(min_cap: usize) -> Vec<u8> {
    let mut pool = BUF_POOL.lock().unwrap();
    // 取容量够用里最小的一块，免大块被小包占住
    let mut best: Option<usize> = None;
    for (i, b) in pool.iter().enumerate() {
        if b.capacity() >= min_cap {
            match best {
                Some(j) if pool[j].capacity() <= b.capacity() => {}
                _ => best = Some(i),
            }
        }
    }
    let mut buf = match best {
        Some(i) => pool.swap_remove(i),
        None => Vec::with_capacity(min_cap),
    };
    buf.clear();
    buf
}
fn pool_put(mut buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > 65536 {
        return;
    }
    buf.clear();
    let mut pool = BUF_POOL.lock().unwrap();
    let total: usize = pool.iter().map(|b| b.capacity()).sum();
    if pool.len() < 96 && total + buf.capacity() <= 3 * 1024 * 1024 {
        pool.push(buf);
    }
}

fn grpc_frame(msg: &[u8]) -> Bytes {
    let mut out = pool_get(5 + msg.len());
    out.push(0);
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg);
    Bytes::from(out)
}
struct GrpcParser {
    buf: Vec<u8>,
    pos: usize, // 已消费偏移：免每条消息 drain memmove，攒够再压缩
}
impl GrpcParser {
    fn new() -> Self {
        GrpcParser { buf: Vec::new(), pos: 0 }
    }
    fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(chunk);
        let mut msgs = Vec::new();
        while self.buf.len() - self.pos >= 5 {
            let b = &self.buf[self.pos..];
            let len = u32::from_be_bytes([b[1], b[2], b[3], b[4]]) as usize;
            if b.len() < 5 + len {
                break;
            }
            let mut msg = pool_get(len);
            msg.extend_from_slice(&b[5..5 + len]);
            msgs.push(msg);
            self.pos += 5 + len;
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 8192 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        msgs
    }
}

// ---------------- 系统指标 ----------------
fn read_text(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}
// 读 /proc 小文件到复用 scratch（容量保留），免每报一次分配一串 String
fn read_proc<'a>(p: &str, scratch: &'a mut Vec<u8>) -> &'a str {
    use std::io::Read;
    scratch.clear();
    if let Ok(mut f) = std::fs::File::open(p) {
        let _ = f.read_to_end(scratch);
    }
    std::str::from_utf8(scratch).unwrap_or("")
}
static PREV_CPU: Mutex<Option<(u64, u64)>> = Mutex::new(None);
fn cpu_percent(scratch: &mut Vec<u8>) -> f64 {
    let stat = read_proc("/proc/stat", scratch);
    let line = stat.lines().next().unwrap_or("");
    let mut idle = 0u64;
    let mut total = 0u64;
    let mut n = 0usize;
    for (i, tok) in line.split_whitespace().skip(1).enumerate() {
        if let Ok(v) = tok.parse::<u64>() {
            total += v;
            n += 1;
            if i == 3 || i == 4 {
                idle += v;
            }
        }
    }
    if n < 4 {
        return 0.0;
    }
    let mut prev = PREV_CPU.lock().unwrap();
    let pct = match *prev {
        Some((pi, pt)) if total > pt => 100.0 * (1.0 - (idle - pi) as f64 / (total - pt) as f64),
        _ => 0.0,
    };
    *prev = Some((idle, total));
    pct.clamp(0.0, 100.0)
}
// (MemTotal, MemAvailable|MemFree, SwapTotal, SwapFree)，直接扫行不建 HashMap
fn mem_info(scratch: &mut Vec<u8>) -> (u64, u64, u64, u64) {
    let (mut total, mut avail, mut free, mut swap_total, mut swap_free) = (0, 0, 0, 0, 0);
    for l in read_proc("/proc/meminfo", scratch).lines() {
        let (k, v) = match l.split_once(':') {
            Some(kv) => kv,
            None => continue,
        };
        let kb: u64 = v.trim().trim_end_matches("kB").trim().parse().unwrap_or(0);
        match k {
            "MemTotal" => total = kb * 1024,
            "MemAvailable" => avail = kb * 1024,
            "MemFree" => free = kb * 1024,
            "SwapTotal" => swap_total = kb * 1024,
            "SwapFree" => swap_free = kb * 1024,
            _ => {}
        }
    }
    if total == 0 {
        // cgroup 限额兜底
        for p in ["/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"] {
            if let Ok(v) = read_proc(p, scratch).trim().parse::<u64>() {
                if v > 0 && v < 1125899906842624 {
                    total = v;
                    break;
                }
            }
        }
    }
    if total == 0 {
        if let Ok(mb) = std::env::var("NZ_MEM_TOTAL_MB") {
            if let Ok(v) = mb.parse::<u64>() {
                total = v * 1048576;
            }
        }
    }
    (total, if avail > 0 { avail } else { free }, swap_total, swap_free)
}
fn net_totals(scratch: &mut Vec<u8>) -> (u64, u64) {
    let (mut rx, mut tx) = (0u64, 0u64);
    for l in read_proc("/proc/net/dev", scratch).lines().skip(2) {
        if let Some((name, rest)) = l.split_once(':') {
            if name.trim() == "lo" {
                continue;
            }
            for (i, tok) in rest.split_whitespace().enumerate() {
                if i == 0 {
                    rx += tok.parse::<u64>().unwrap_or(0);
                } else if i == 8 {
                    tx += tok.parse::<u64>().unwrap_or(0);
                    break;
                }
            }
        }
    }
    (rx, tx)
}
fn disk_info() -> (u64, u64) {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    for d in [cwd.as_path(), Path::new("/"), Path::new("/tmp")] {
        if let Some((total, used)) = statvfs_total_used(d) {
            if total > 0 {
                return (total.max(used), used);
            }
            if used > 0 {
                return (used, used);
            }
        }
    }
    if let Ok(mb) = std::env::var("NZ_DISK_TOTAL_MB") {
        if let Ok(v) = mb.parse::<u64>() {
            return (v * 1048576, 0);
        }
    }
    (0, 0)
}
fn uptime_secs(scratch: &mut Vec<u8>) -> u64 {
    read_proc("/proc/uptime", scratch)
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0) as u64
}
fn load_avg(scratch: &mut Vec<u8>) -> (f64, f64, f64) {
    let mut it = read_proc("/proc/loadavg", scratch)
        .split_whitespace()
        .filter_map(|s| s.parse::<f64>().ok());
    (
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
    )
}
fn cpu_count_model() -> (usize, String) {
    let info = read_text("/proc/cpuinfo");
    let count = info.matches("processor").count().max(1);
    let model = info
        .lines()
        .find(|l| l.starts_with("model name"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    (count, model)
}
fn host_message() -> Vec<u8> {
    let rel = read_text("/etc/os-release");
    let get = |k: &str| -> String {
        rel.lines()
            .find(|l| l.starts_with(&format!("{}=", k)))
            .map(|l| l.split_once('=').map(|(_, v)| v.trim_matches('"').to_string()).unwrap_or_default())
            .unwrap_or_default()
    };
    let name = {
        let n = get("NAME");
        if n.is_empty() { "Linux".into() } else { n }
    };
    let ver = get("VERSION_ID");
    let (cpus, model) = cpu_count_model();
    let mut scratch = Vec::new();
    let mem = mem_info(&mut scratch);
    let disk = disk_info();
    let virt = if Path::new("/.dockerenv").exists() || std::env::var("container").is_ok() {
        "docker"
    } else {
        ""
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut out = Vec::new();
    pb_str(1, &name, &mut out);
    pb_str(2, &ver, &mut out);
    pb_str(3, &format!("{} {} Virtual Core", model, cpus), &mut out);
    pb_uint(4, mem.0, &mut out);
    pb_uint(5, disk.0, &mut out);
    pb_uint(6, mem.2, &mut out);
    pb_str(7, std::env::consts::ARCH, &mut out);
    pb_str(8, virt, &mut out);
    pb_uint(9, now.saturating_sub(uptime_secs(&mut scratch)), &mut out);
    pb_str(10, "9.9.9", &mut out);
    out
}
static PREV_NET: Mutex<Option<(u64, u64, u64)>> = Mutex::new(None);
// 状态上报写进调用方复用的 out（容量保留）+ scratch 读 /proc，
// 每报只剩 grpc_frame 一次分配（Bytes 所有权交 h2，释放后分配器复用）
fn state_message_into(out: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    out.clear();
    if out.capacity() > 4096 { out.shrink_to(512); } // 异常膨胀后回收，不长期占大块内存
    let mem = mem_info(scratch);
    let disk = disk_info();
    let net = net_totals(scratch);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let (mut in_sp, mut out_sp) = (0u64, 0u64);
    {
        let mut prev = PREV_NET.lock().unwrap();
        if let Some((prx, ptx, pat)) = *prev {
            if now_ms > pat {
                let sec = (now_ms - pat) as f64 / 1000.0;
                in_sp = ((net.0.saturating_sub(prx)) as f64 / sec) as u64;
                out_sp = ((net.1.saturating_sub(ptx)) as f64 / sec) as u64;
            }
        }
        *prev = Some((net.0, net.1, now_ms));
    }
    let load = load_avg(scratch);
    pb_double(1, cpu_percent(scratch), out);
    pb_uint(2, mem.0.saturating_sub(mem.1), out);
    pb_uint(3, mem.2.saturating_sub(mem.3), out);
    pb_uint(4, disk.1, out);
    pb_uint(5, net.0, out);
    pb_uint(6, net.1, out);
    pb_uint(7, in_sp, out);
    pb_uint(8, out_sp, out);
    pb_uint(9, uptime_secs(scratch), out);
    pb_double(10, load.0, out);
    pb_double(11, load.1, out);
    pb_double(12, load.2, out);
    // 13/14/15 连接数/进程数关闭（与 JS 版一致，写 0 被 protobuf 省略）
}

// ---------------- 哪吒探针（HTTP/2 gRPC，与 JS 版同协议） ----------------
async fn resolve_nezha_uuid(app: &Arc<App>) -> String {
    if let Ok(u) = std::env::var("NZ_UUID") {
        if !u.is_empty() {
            return u;
        }
    }
    let ip = fetch_public_ip().await;
    if !ip.is_empty() {
        app.st.lock().unwrap().public_ip = ip.clone();
        return uuid_from_seed(&ip);
    }
    let file = std::env::temp_dir().join(".nzrs-uuid");
    if let Ok(saved) = std::fs::read_to_string(&file) {
        let s = saved.trim();
        if s.len() == 36 {
            return s.to_string();
        }
    }
    let u = uuid_from_seed(&rand_hex(16));
    let _ = std::fs::write(&file, &u);
    u
}

type H2Send = h2::client::SendRequest<Bytes>;
fn nz_request(app: &App, authority: &str, path: &str) -> http::Request<()> {
    let scheme = if app.cfg.nz_tls { "https" } else { "http" };
    let uuid = app.st.lock().unwrap().nezha_uuid.clone();
    http::Request::builder()
        .method("POST")
        .uri(format!("{}://{}{}", scheme, authority, path))
        .header("content-type", "application/grpc")
        .header("user-agent", "grpc-go/1.64.0")
        .header("te", "trailers")
        // 连字符版必须带：CF Tunnel/反代会剥下划线头
        .header("client-secret", &app.cfg.nz_secret)
        .header("client-uuid", &uuid)
        .header("client_secret", &app.cfg.nz_secret)
        .header("client_uuid", &uuid)
        .body(())
        .unwrap()
}
async fn nz_unary(
    app: &Arc<App>,
    send: &mut H2Send,
    authority: &str,
    path: &str,
    msg: Vec<u8>,
) -> Result<HashMap<u64, Vec<PbVal>>, String> {
    let req = nz_request(app, authority, path);
    let mut sender = send.clone();
    let fut = async move {
        sender = sender.ready().await.map_err(|e| e.to_string())?;
        let (resp_fut, mut stream) = sender.send_request(req, false).map_err(|e| e.to_string())?;
        stream.send_data(grpc_frame(&msg), true).map_err(|e| e.to_string())?;
        let resp = resp_fut.await.map_err(|e| e.to_string())?;
        // 面板 502/503/504（CF/反代错误页）不是 gRPC 成功：必须查状态，
        // 否则空 body 会被当上报成功，退避与轮换确认全失真
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(format!("{} http {}", path, status));
        }
        if let Some(gs) = resp.headers().get("grpc-status").and_then(|v| v.to_str().ok()) {
            if gs != "0" {
                return Err(format!("{} grpc-status={}", path, gs));
            }
        }
        let mut body = resp.into_body();
        let mut parser = GrpcParser::new();
        let mut out = HashMap::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| e.to_string())?;
            let _ = body.flow_control().release_capacity(chunk.len());
            for m in parser.feed(&chunk) {
                out = pb_decode(&m);
            }
        }
        if let Some(trailers) = body.trailers().await.map_err(|e| e.to_string())? {
            let status = trailers
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if status != "0" {
                let msg = trailers
                    .get("grpc-message")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                return Err(format!("{} grpc-status={} {}", path, status, msg));
            }
        }
        Ok(out)
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| format!("{} timeout", path))?
}

async fn nz_report_geoip(app: &Arc<App>, send: &mut H2Send, authority: &str) {
    let mut ip = app.st.lock().unwrap().public_ip.clone();
    if ip.is_empty() {
        ip = fetch_public_ip().await;
        if !ip.is_empty() {
            app.st.lock().unwrap().public_ip = ip.clone();
        }
    }
    if ip.is_empty() {
        return;
    }
    let is6 = ip.contains(':');
    let mut ip_msg = Vec::new();
    pb_str(1, if is6 { "" } else { &ip }, &mut ip_msg);
    pb_str(2, if is6 { &ip } else { "" }, &mut ip_msg);
    let mut msg = Vec::new();
    pb_bool(1, is6, &mut msg);
    pb_bytes(2, &ip_msg, &mut msg);
    if let Ok(resp) = nz_unary(app, send, authority, "/proto.NezhaService/ReportGeoIP", msg).await {
        let _cc = pb_text(&resp, 3); // 地区信息不记日志（只记开始与错误）
    }
}

fn task_result(id: u64, typ: u64, delay: f32, data: &str, ok: bool) -> Vec<u8> {
    let mut out = Vec::new();
    pb_uint(1, id, &mut out);
    pb_uint(2, typ, &mut out);
    pb_float(3, delay, &mut out);
    pb_str(4, data, &mut out);
    pb_bool(5, ok, &mut out);
    out
}
// JoinHandle 丢弃不等于取消：守卫保证会话早退/被 abort 时子任务一并取消，不残留
struct AbortOnDrop(Vec<tokio::task::JoinHandle<()>>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}
// 子进程超时必须整组杀掉：只丢 future 时 sh 及其子进程会继续跑（句柄/进程泄漏）
async fn run_cmd_output(mut cmd: tokio::process::Command, secs: u64) -> Option<std::process::Output> {
    cmd.kill_on_drop(true)
        .process_group(0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = cmd.spawn().ok()?;
    let pid = child.id().unwrap_or(0) as i32;
    match tokio::time::timeout(Duration::from_secs(secs), child.wait_with_output()).await {
        Ok(Ok(o)) => Some(o),
        _ => {
            if pid > 0 {
                unsafe { libc::kill(-pid, libc::SIGKILL) };
            }
            None
        }
    }
}
async fn run_task(app: Arc<App>, task: HashMap<u64, Vec<PbVal>>) -> Option<Vec<u8>> {
    // 官方 TaskType: 1 HTTPGet, 2 ICMPPing, 3 TCPPing, 4 Command, 7 ReportHostInfo,
    // 10 Keepalive, 12 ReportConfig
    let id = pb_num(&task, 1);
    let typ = pb_num(&task, 2);
    let data = pb_text(&task, 3);
    let start = std::time::Instant::now();
    match typ {
        4 => {
            if app.cfg.disable_command {
                return Some(task_result(id, typ, 0.0, "command execution disabled", false));
            }
            let mut cmd = tokio::process::Command::new("/bin/sh");
            cmd.arg("-c").arg(&data);
            match run_cmd_output(cmd, 30).await {
                Some(o) => {
                    let mut s = String::from_utf8_lossy(&o.stdout).to_string();
                    s.push_str(&String::from_utf8_lossy(&o.stderr));
                    if s.len() > 1024 * 1024 {
                        s.truncate(1024 * 1024);
                    }
                    Some(task_result(id, typ, 0.0, &s, o.status.success()))
                }
                None => Some(task_result(id, typ, 0.0, "command timeout/error", false)),
            }
        }
        3 => {
            let m = data.rsplit_once(':');
            match m {
                Some((host, port_s)) => {
                    let host = host.trim_matches(|c| c == '[' || c == ']');
                    let port: u16 = port_s.parse().unwrap_or(0);
                    match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host, port))).await {
                        Ok(Ok(_)) => Some(task_result(
                            id,
                            typ,
                            start.elapsed().as_millis() as f32,
                            "",
                            true,
                        )),
                        _ => Some(task_result(id, typ, 0.0, "timeout", false)),
                    }
                }
                None => Some(task_result(id, typ, 0.0, "bad address", false)),
            }
        }
        1 => {
            let is_https = data.to_lowercase().starts_with("https:");
            let status = if is_https {
                https_get(&data, 65536).await.map(|(s, _, _)| s).unwrap_or(0)
            } else if let Some((host, port, path)) = parse_url(&data) {
                let port = if port == 443 { 80 } else { port };
                match tcp_connect(&host, port).await {
                    Ok(mut sock) => {
                        let req = format!(
                            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: nezha-agent/rust\r\nConnection: close\r\n\r\n",
                            path, host
                        );
                        let _ = sock.write_all(req.as_bytes()).await;
                        let mut buf = [0u8; 1024];
                        match tokio::time::timeout(Duration::from_secs(10), sock.read(&mut buf)).await {
                            Ok(Ok(n)) if n > 0 => String::from_utf8_lossy(&buf[..n])
                                .split_whitespace()
                                .nth(1)
                                .and_then(|s| s.parse::<u16>().ok())
                                .unwrap_or(0),
                            _ => 0,
                        }
                    }
                    Err(_) => 0,
                }
            } else {
                0
            };
            Some(task_result(
                id,
                typ,
                start.elapsed().as_millis() as f32,
                "",
                (200..400).contains(&status),
            ))
        }
        2 => {
            let host: String = data
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || ".-:".contains(*c))
                .collect();
            let mut cmd = tokio::process::Command::new("ping");
            cmd.args(["-c", "1", "-W", "3", &host]);
            match run_cmd_output(cmd, 6).await {
                Some(o) => {
                    let stdout = String::from_utf8_lossy(&o.stdout).to_string();
                    let ms = stdout
                        .split("time=")
                        .nth(1)
                        .and_then(|s| s.split_whitespace().next())
                        .and_then(|s| s.parse::<f32>().ok())
                        .unwrap_or(0.0);
                    Some(task_result(
                        id,
                        typ,
                        ms,
                        if o.status.success() { "" } else { "ping failed" },
                        o.status.success(),
                    ))
                }
                None => Some(task_result(id, typ, 0.0, "ping failed", false)),
            }
        }
        7 => None, // 重报 Host：由心跳周期覆盖，不回结果
        10 => None,
        12 => {
            let cfg = format!(
                "{{\"server\":\"{}\",\"uuid\":\"{}\",\"tls\":{},\"report_delay\":{},\"version\":\"9.9.9\"}}",
                app.cfg.nz_server,
                app.st.lock().unwrap().nezha_uuid,
                app.cfg.nz_tls,
                app.cfg.nz_delay
            );
            Some(task_result(id, typ, 0.0, &cfg, true))
        }
        _ => Some(task_result(id, typ, 0.0, "unsupported in rust agent", false)),
    }
}

// 一条探针连接束：h2 连接 + 任务流 + 状态流。轮换接力时先建新束、
// 首个状态上报拿到面板 Receipt 确认成功后才 retire 旧束（与 JS 版同口径）。
struct NzBundle {
    send: H2Send,
    _conn: AbortOnDrop,
    _subs: AbortOnDrop,
    state_stream: h2::SendStream<Bytes>,
    task_handles: Arc<Mutex<AbortOnDrop>>,
    dead: Arc<AtomicBool>,
    fail_notify: Arc<Notify>,
    receipts: Arc<AtomicU64>,
}

// 轮换间隔带抖动：默认 48 -> 42~48 秒随机，防多探针齐轮换，
// 且给新束建连确认留出余量（面板约 60 秒掐流）
fn nz_rotate_duration(base_secs: u64) -> Duration {
    if base_secs == 0 {
        return Duration::from_secs(86400);
    }
    let span = (base_secs / 8).max(1);
    Duration::from_secs(base_secs - span + rand_u64() % (span + 1))
}

async fn nz_wait_receipt(receipts: &Arc<AtomicU64>, target: u64, secs: u64, dead: &AtomicBool) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if receipts.load(Ordering::SeqCst) >= target {
            return true;
        }
        if dead.load(Ordering::SeqCst) {
            return false;
        }
        if tokio::time::Instant::now() >= deadline {
            return receipts.load(Ordering::SeqCst) >= target;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn nz_connect_bundle(
    app: &Arc<App>,
    authority: &str,
    host: &str,
    port: u16,
) -> Result<NzBundle, String> {
    // 建连：TLS 走 rustls ALPN h2；明文 h2c 直连
    let mut send: H2Send;
    let conn_task: tokio::task::JoinHandle<()>;
    let mut ping_pong: Option<h2::PingPong>;
    if app.cfg.nz_tls {
        let stream = tls_connect(host, port, &[b"h2"])
            .await
            .map_err(|e| format!("tls {}", e))?;
        let (s, mut conn) = h2::client::handshake(stream)
            .await
            .map_err(|e| format!("h2 handshake {}", e))?;
        send = s;
        ping_pong = conn.ping_pong();
        conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
    } else {
        let stream = tcp_connect(host, port).await.map_err(|e| e.to_string())?;
        let (s, mut conn) = h2::client::handshake(stream)
            .await
            .map_err(|e| format!("h2 handshake {}", e))?;
        send = s;
        ping_pong = conn.ping_pong();
        conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
    }
    let dead = Arc::new(AtomicBool::new(false));
    let fail_notify = Arc::new(Notify::new());
    let receipts = Arc::new(AtomicU64::new(0));
    let conn_guard = AbortOnDrop(vec![conn_task]);
    let mut sub_tasks = AbortOnDrop(Vec::new());
    // 任务流派生的 run_task 句柄统一登记：束 retire 时等其跑完再断（见 nz_retire）
    let task_handles = Arc::new(Mutex::new(AbortOnDrop(Vec::new())));

    // 首报 Host（失败=未上线；504/超时在此被 nz_unary 查出，不假成功）
    nz_unary(app, &mut send, authority, "/proto.NezhaService/ReportSystemInfo2", host_message())
        .await
        .map_err(|e| format!("initial report failed: {}", e))?;

    // 任务流（官方顺序：RequestTask 在状态流之前）
    let (task_resp_fut, task_stream) = {
        let mut sender = send.clone();
        sender = sender.ready().await.map_err(|e| e.to_string())?;
        sender
            .send_request(nz_request(app, authority, "/proto.NezhaService/RequestTask"), false)
            .map_err(|e| e.to_string())?
    };
    let task_stream = Arc::new(Mutex::new(task_stream));
    {
        let app2 = app.clone();
        let dead2 = dead.clone();
        let notify2 = fail_notify.clone();
        let task_stream2 = task_stream.clone();
        let task_handles2 = task_handles.clone();
        sub_tasks.0.push(tokio::spawn(async move {
            match task_resp_fut.await {
                Ok(resp) if resp.status().as_u16() == 200 => {
                    let mut body = resp.into_body();
                    let mut parser = GrpcParser::new();
                    loop {
                        match body.data().await {
                            Some(Ok(chunk)) => {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                for m in parser.feed(&chunk) {
                                    {
                                        let mut hs = task_handles2.lock().unwrap();
                                        hs.0.retain(|h| !h.is_finished());
                                        if hs.0.len() >= 64 {
                                            continue;
                                        }
                                    }
                                    let app3 = app2.clone();
                                    let ts = task_stream2.clone();
                                    let h = tokio::spawn(async move {
                                        if let Some(result) = run_task(app3, pb_decode(&m)).await {
                                            let mut guard = ts.lock().unwrap();
                                            let _ = guard.send_data(grpc_frame(&result), false);
                                        }
                                    });
                                    task_handles2.lock().unwrap().0.push(h);
                                }
                            }
                            _ => break,
                        }
                    }
                }
                _ => {}
            }
            dead2.store(true, Ordering::SeqCst);
            notify2.notify_waiters();
        }));
    }
    // 状态流：面板每收一包回一个 Receipt，计数供上报确认/轮换确认
    let (state_resp_fut, mut state_stream) = {
        let mut sender = send.clone();
        sender = sender.ready().await.map_err(|e| e.to_string())?;
        sender
            .send_request(nz_request(app, authority, "/proto.NezhaService/ReportSystemState"), false)
            .map_err(|e| e.to_string())?
    };
    {
        let dead2 = dead.clone();
        let notify2 = fail_notify.clone();
        let receipts2 = receipts.clone();
        sub_tasks.0.push(tokio::spawn(async move {
            match state_resp_fut.await {
                Ok(resp) if resp.status().as_u16() == 200 => {
                    let mut body = resp.into_body();
                    let mut parser = GrpcParser::new();
                    loop {
                        match body.data().await {
                            Some(Ok(chunk)) => {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                for _m in parser.feed(&chunk) {
                                    receipts2.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                            _ => break,
                        }
                    }
                    if let Ok(Some(trailers)) = body.trailers().await {
                        let _ = trailers;
                    }
                }
                _ => {}
            }
            dead2.store(true, Ordering::SeqCst);
            notify2.notify_waiters();
        }));
    }
    // 首包状态 + 等 Receipt：确认新束真上报成功，轮换时才允许断旧束
    let mut state_buf: Vec<u8> = Vec::with_capacity(512); // Vec 追加自动扩容，无固定上限溢出
    let mut scratch = Vec::new();
    state_message_into(&mut state_buf, &mut scratch);
    state_stream
        .send_data(grpc_frame(&state_buf), false)
        .map_err(|e| format!("state write {}", e))?;
    if !nz_wait_receipt(&receipts, 1, 10, &dead).await {
        return Err("state receipt timeout".into());
    }
    // h2 PING 保活（25s）：防 CF/反代掐长连接；失败判死走 1~3s 重连
    {
        let dead3 = dead.clone();
        let notify3 = fail_notify.clone();
        sub_tasks.0.push(tokio::spawn(async move {
            if let Some(mut pp) = ping_pong {
                loop {
                    tokio::time::sleep(Duration::from_secs(25)).await;
                    if dead3.load(Ordering::SeqCst) { break; }
                    match tokio::time::timeout(Duration::from_secs(10), pp.ping(h2::Ping::opaque())).await {
                        Ok(Ok(_)) => {}
                        _ => {
                            dead3.store(true, Ordering::SeqCst);
                            notify3.notify_waiters();
                            break;
                        }
                    }
                }
            }
        }));
    }
    Ok(NzBundle {
        send,
        _conn: conn_guard,
        _subs: sub_tasks,
        state_stream,
        task_handles,
        dead,
        fail_notify,
        receipts,
    })
}

// retire 旧束：先半关状态流（不再上报），等在飞任务跑完（结果还要走旧任务流
// 回面板，命令也不被轮换腰斩）再整束 drop 断连；宽限 90 秒封顶，
// 期间探针被关则立即断。Rust 无终端/文件管理 IOStream，无需 JS 那样等 IO。
fn nz_retire(app: Arc<App>, mut old: NzBundle) {
    let _ = old.state_stream.send_data(Bytes::new(), true);
    tokio::spawn(async move {
        for _ in 0..180 {
            let busy = {
                let mut hs = old.task_handles.lock().unwrap();
                hs.0.retain(|h| !h.is_finished());
                !hs.0.is_empty()
            };
            if !busy || !app.st.lock().unwrap().nz_enabled {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        drop(old);
    });
}

async fn nz_session(app: Arc<App>) -> Result<(), String> {
    let authority = app
        .cfg
        .nz_server
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string();
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(if app.cfg.nz_tls { 443 } else { 80 })),
        None => (authority.clone(), if app.cfg.nz_tls { 443 } else { 80 }),
    };
    let mut bundle = nz_connect_bundle(&app, &authority, &host, port).await?;
    app.st.lock().unwrap().nezha_online = true;
    let (online_uuid, online_ip) = {
        let st = app.st.lock().unwrap();
        (st.nezha_uuid.clone(), st.public_ip.clone())
    };
    app.log_throttled("nz-online", 60, &format!("online uuid={} ip={}", online_uuid, online_ip));
    // GeoIP 后台报：公网 IP 未知时要外查（最长 8 秒），不能堵住状态上报循环
    {
        let app_g = app.clone();
        let mut send_g = bundle.send.clone();
        let authority_g = authority.clone();
        tokio::spawn(async move {
            nz_report_geoip(&app_g, &mut send_g, &authority_g).await;
        });
    }

    let delay = app.cfg.nz_delay;
    let delay_random = app.cfg.nz_delay_random;
    let next_delay_ms = |delay: u64, random: bool| -> u64 {
        if random {
            4000 + rand_u64() % 3000
        } else {
            delay * 1000
        }
    };
    // 建束时已发首包并确认 Receipt，下一包等一个上报间隔（默认 4~7 秒随机）
    let state_sleep = tokio::time::sleep(Duration::from_millis(next_delay_ms(delay, delay_random)));
    tokio::pin!(state_sleep);
    // 轮换：默认 48 秒（42~48 随机）在面板掐流前接力；NZ_ROTATE_SEC=0 才关
    let rotate_secs = app.cfg.nz_rotate_secs;
    let rotate_sleep = tokio::time::sleep(nz_rotate_duration(rotate_secs));
    tokio::pin!(rotate_sleep);
    // Host 全量只在建束/轮换时报 + 每 600 秒补报；GeoIP 1800 秒。
    // 不再有 45 秒心跳 unary：状态 Receipt 等待本身就是应用层存活确认。
    let mut info_tick = tokio::time::interval(Duration::from_secs(600));
    let mut geo_tick = tokio::time::interval(Duration::from_secs(1800));
    info_tick.tick().await;
    geo_tick.tick().await;
    let mut cur_notify = bundle.fail_notify.clone();
    // 上报复用缓冲：整个会话反复用同一块，不每报新分配
    let mut state_buf: Vec<u8> = Vec::with_capacity(512); // 现字段约 129 字节，Vec 自动扩容绝不越界
    let mut scratch: Vec<u8> = Vec::with_capacity(4096);

    let result: Result<(), String> = 'outer: loop {
        if bundle.dead.load(Ordering::SeqCst) {
            break Err("stream closed".into());
        }
        tokio::select! {
            _ = cur_notify.notified() => {
                break Err("stream closed".into());
            }
            _ = &mut state_sleep => {
                let target = bundle.receipts.load(Ordering::SeqCst) + 1;
                state_message_into(&mut state_buf, &mut scratch);
                if let Err(e) = bundle.state_stream.send_data(grpc_frame(&state_buf), false) {
                    break Err(format!("state write {}", e));
                }
                // 等面板 Receipt 才算上报成功（官方口径）；8 秒无回执判死重连，
                // 不对着已掐/504 的连接盲发
                if !nz_wait_receipt(&bundle.receipts, target, 8, &bundle.dead).await {
                    break Err("state receipt timeout".into());
                }
                app.st.lock().unwrap().nezha_online = true;
                state_sleep.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(next_delay_ms(delay, delay_random)));
            }
            _ = &mut rotate_sleep, if rotate_secs > 0 => {
                // 先建新束并确认首包 Receipt，成功才 retire 旧束；失败保留旧束
                // 继续上报，20 秒后再试轮换（旧束真被掐则走断线重连）
                match tokio::time::timeout(Duration::from_secs(12), nz_connect_bundle(&app, &authority, &host, port)).await {
                    Ok(Ok(new_bundle)) => {
                        let old = std::mem::replace(&mut bundle, new_bundle);
                        cur_notify = bundle.fail_notify.clone();
                        nz_retire(app.clone(), old);
                        app.st.lock().unwrap().nezha_online = true;
                        state_sleep.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(next_delay_ms(delay, delay_random)));
                        rotate_sleep.as_mut().reset(tokio::time::Instant::now() + nz_rotate_duration(rotate_secs));
                    }
                    Ok(Err(e)) => {
                        app.log_throttled("nz-rotate", 60, &format!("rotate failed, keep current: {}", e));
                        rotate_sleep.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(8));
                    }
                    Err(_) => {
                        app.log_throttled("nz-rotate", 60, "rotate timeout, keep current");
                        rotate_sleep.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(8));
                    }
                }
            }
            _ = info_tick.tick() => {
                let _ = nz_unary(&app, &mut bundle.send, &authority, "/proto.NezhaService/ReportSystemInfo2", host_message()).await;
            }
            _ = geo_tick.tick() => {
                let app_g = app.clone();
                let mut send_g = bundle.send.clone();
                let authority_g = authority.clone();
                tokio::spawn(async move {
                    nz_report_geoip(&app_g, &mut send_g, &authority_g).await;
                });
            }
        }
    };

    app.st.lock().unwrap().nezha_online = false;
    // bundle 的 conn/subs/task 守卫随 drop 整批取消（含在飞任务）
    drop(bundle);
    result
}

// 哪吒开关持久标记：优先当前目录 node_modules/.cache/nz-off（重启后还在），
// 写不了才落 writable（/tmp 或 cache）。自 exec trim 重启同样读此标记。
fn nz_marker_paths(app: &App) -> Vec<PathBuf> {
    vec![
        PathBuf::from("node_modules/.cache/nz-off"),
        app.writable.join("nz-off"),
    ]
}
fn nz_marker_exists(app: &App) -> bool {
    nz_marker_paths(app).iter().any(|p| p.exists())
}
fn nz_set_marker(app: &App, off: bool) {
    if off {
        for p in nz_marker_paths(app) {
            if let Some(d) = p.parent() {
                let _ = std::fs::create_dir_all(d);
            }
            if std::fs::write(&p, b"off\n").is_ok() {
                return;
            }
        }
    } else {
        for p in nz_marker_paths(app) {
            let _ = std::fs::remove_file(&p);
        }
    }
}

async fn nezha_loop(app: Arc<App>) {
    if app.cfg.nz_server.is_empty() || app.cfg.nz_secret.is_empty() {
        app.log("missing NZ_SERVER/NZ_CLIENT_SECRET, agent idle");
        return;
    }
    let uuid = resolve_nezha_uuid(&app).await;
    app.st.lock().unwrap().nezha_uuid = uuid;
    let mut failures: u32 = 0;
    loop {
        if !app.st.lock().unwrap().nz_enabled {
            app.st.lock().unwrap().nezha_online = false;
            return;
        }
        let started = tokio::time::Instant::now();
        let err = match nz_session(app.clone()).await {
            Ok(()) => "closed".to_string(),
            Err(e) => e,
        };
        // 健康跑满 30 秒（轮换保活下正常会话远超此）后断线，失败计数清零：
        // 首次重连 1~3 秒随机秒重连，不被历史失败拖到几十秒
        if started.elapsed() >= Duration::from_secs(30) {
            failures = 0;
        }
        failures += 1;
        app.log_throttled("nz-disconnected", 60, &format!("disconnected: {}", err));
        // 面板 502/503/504/超时/UNAVAILABLE：面板侧故障，退避更狠不狂重试
        let panel_fault = ["http 502", "http 503", "http 504", "grpc-status=14"]
            .iter()
            .any(|k| err.contains(k));
        let base_ms: u64 = if failures == 1 && !panel_fault {
            1000 + rand_u64() % 2000
        } else if panel_fault {
            // 10s 起指数涨，封顶 60s
            (10000u64 << (failures - 1).min(3)).min(60000)
        } else {
            // 3,6,12,24,45 秒指数退避封顶
            (3000u64 << (failures - 2).min(4)).min(45000)
        };
        // ±30% 随机抖动防多探针齐重连，最终封顶 60 秒
        let jitter_pct = 70 + rand_u64() % 61;
        let wait_ms = (base_ms * jitter_pct / 100).min(60000).max(500);
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    }
}

// ---------------- 代理会话（VLESS/Trojan WS，含 UDP） ----------------
fn parse_addr(buf: &[u8], off: usize, trojan_style: bool) -> Option<(String, usize)> {
    let typ = *buf.get(off)?;
    if typ == 1 {
        let b = buf.get(off + 1..off + 5)?;
        return Some((format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]), off + 5));
    }
    if (typ == 2 && !trojan_style) || (typ == 3 && trojan_style) {
        let len = *buf.get(off + 1)? as usize;
        let b = buf.get(off + 2..off + 2 + len)?;
        return Some((String::from_utf8_lossy(b).to_string(), off + 2 + len));
    }
    if (typ == 3 && !trojan_style) || (typ == 4 && trojan_style) {
        let b = buf.get(off + 1..off + 17)?;
        let parts: Vec<String> = (0..8)
            .map(|i| format!("{:x}", u16::from_be_bytes([b[i * 2], b[i * 2 + 1]])))
            .collect();
        return Some((parts.join(":"), off + 17));
    }
    None
}
fn addr_bytes(host: &str, trojan_style: bool) -> Vec<u8> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        let mut out = vec![1u8];
        out.extend(parts.iter().map(|p| p.parse::<u8>().unwrap()));
        return out;
    }
    if host.contains(':') {
        if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
            let mut out = vec![if trojan_style { 4 } else { 3 }];
            out.extend_from_slice(&ip.octets());
            return out;
        }
    }
    let hb = host.as_bytes();
    let mut out = vec![if trojan_style { 3 } else { 2 }, hb.len() as u8];
    out.extend_from_slice(hb);
    out
}

// WS 帧
fn ws_frame(op: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut head = pool_get(len + 10);
    head.push(0x80 | op);
    if len < 126 {
        head.push(len as u8);
    } else if len < 65536 {
        head.push(126);
        head.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        head.push(127);
        head.extend_from_slice(&(len as u64).to_be_bytes());
    }
    head.extend_from_slice(payload);
    head
}
enum WsEvent {
    Msg(Vec<u8>),
    Ping(Vec<u8>),
    Close,
}
struct WsParser {
    buf: Vec<u8>,
    pos: usize, // 已消费偏移：免每帧 drain memmove，攒够再压缩，容量保留复用
    frags: Vec<u8>,
}
impl WsParser {
    fn new() -> Self {
        WsParser { buf: Vec::new(), pos: 0, frags: Vec::new() }
    }
    fn feed(&mut self, chunk: &[u8]) -> Vec<WsEvent> {
        self.buf.extend_from_slice(chunk);
        let mut events = Vec::new();
        loop {
            let avail = self.buf.len() - self.pos;
            if avail < 2 {
                break;
            }
            let base = self.pos;
            let fin = self.buf[base] & 0x80 != 0;
            let op = self.buf[base] & 0x0f;
            let masked = self.buf[base + 1] & 0x80 != 0;
            let mut len = (self.buf[base + 1] & 0x7f) as usize;
            let mut off = 2usize;
            if len == 126 {
                if avail < 4 {
                    break;
                }
                len = u16::from_be_bytes([self.buf[base + 2], self.buf[base + 3]]) as usize;
                off = 4;
            } else if len == 127 {
                if avail < 10 {
                    break;
                }
                len = u64::from_be_bytes([
                    self.buf[base + 2], self.buf[base + 3], self.buf[base + 4], self.buf[base + 5],
                    self.buf[base + 6], self.buf[base + 7], self.buf[base + 8], self.buf[base + 9],
                ]) as usize;
                off = 10;
            }
            let mask = if masked {
                if avail < off + 4 {
                    break;
                }
                let m = [
                    self.buf[base + off],
                    self.buf[base + off + 1],
                    self.buf[base + off + 2],
                    self.buf[base + off + 3],
                ];
                off += 4;
                Some(m)
            } else {
                None
            };
            if avail < off + len {
                break;
            }
            let mut payload = pool_get(len);
            payload.extend_from_slice(&self.buf[base + off..base + off + len]);
            self.pos += off + len;
            if let Some(m) = mask {
                // u32 块异或快过逐字节
                let mw = u32::from_ne_bytes(m);
                let mut chunks = payload.chunks_exact_mut(4);
                for c in &mut chunks {
                    let v = u32::from_ne_bytes([c[0], c[1], c[2], c[3]]) ^ mw;
                    c.copy_from_slice(&v.to_ne_bytes());
                }
                for (i, b) in chunks.into_remainder().iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }
            match op {
                8 => {
                    pool_put(payload);
                    events.push(WsEvent::Close);
                    self.compact();
                    return events;
                }
                9 => events.push(WsEvent::Ping(payload)),
                10 => pool_put(payload),
                0 => {
                    self.frags.extend_from_slice(&payload);
                    pool_put(payload);
                    if fin {
                        events.push(WsEvent::Msg(std::mem::take(&mut self.frags)));
                    }
                }
                _ => {
                    if !fin {
                        self.frags = payload;
                    } else {
                        events.push(WsEvent::Msg(payload));
                    }
                }
            }
        }
        self.compact();
        events
    }
    fn compact(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 16384 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }
}

fn tcp_idle_ms() -> u64 {
    // 默认30分钟无收发断开，PX_TCP_IDLE_MS 可调，0=关
    match std::env::var("PX_TCP_IDLE_MS") {
        Ok(v) => match v.trim().parse::<i64>() {
            Ok(n) if n <= 0 => 0,
            Ok(n) => (n as u64).max(1000),
            Err(_) => 1800000,
        },
        Err(_) => 1800000,
    }
}
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}
enum SessionOut {
    Tcp(tokio::sync::mpsc::Sender<Vec<u8>>, Arc<AtomicBool>), // tx, dead(空闲超时/出站失败后通知主循环关连接)
    Udp(Arc<UdpSocket>, String, u16, bool, tokio::task::JoinHandle<()>), // socket, dest, is_vless, recv task
}
async fn proxy_ws_session(
    app: Arc<App>,
    kind: String,
    mut read_half: tokio::net::tcp::OwnedReadHalf,
    write_half: tokio::net::tcp::OwnedWriteHalf,
    head: Vec<u8>,
    early: Vec<u8>,
) {
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let mut writer = tokio::spawn(async move {
        let mut wh = write_half;
        while let Some(frame) = out_rx.recv().await {
            let ok = matches!(
                tokio::time::timeout(Duration::from_secs(30), wh.write_all(&frame)).await,
                Ok(Ok(()))
            );
            pool_put(frame); // 写完回收复用
            if !ok {
                break;
            }
        }
        let _ = wh.shutdown().await;
    });
    let send = |tx: &tokio::sync::mpsc::Sender<Vec<u8>>, payload: &[u8]| {
        if let Err(e) = tx.try_send(ws_frame(2, payload)) { pool_put(e.into_inner()); }
    };
    let mut parser = WsParser::new();
    let mut stage = 0u8; // 0 handshake, 2 tcp, 3 udp
    let mut buf: Vec<u8> = Vec::new();
    let mut out: Option<SessionOut> = None;
    let mut udp_buf: Vec<u8> = Vec::new();
    let uuid = app.st.lock().unwrap().uuid.clone();

    // 处理一条完整 WS 消息；返回 false 表示关闭
    macro_rules! handle_msg {
        ($msg:expr) => {{
            let msg: Vec<u8> = $msg;
            let mut keep = true;
            if stage == 0 {
                buf.extend_from_slice(&msg);
                if kind == "vless" {
                    if buf.len() >= 18 {
                        let ver = buf[0];
                        let uuid_hex: String =
                            buf[1..17].iter().map(|b| format!("{:02x}", b)).collect();
                        if uuid_hex != uuid.replace('-', "") {
                            keep = false;
                        } else {
                            let addon = buf[17] as usize;
                            if buf.len() >= 18 + addon + 4 {
                                let off = 18 + addon;
                                let cmd = buf[off];
                                let port = u16::from_be_bytes([buf[off + 1], buf[off + 2]]);
                                if let Some((host, next)) = parse_addr(&buf, off + 3, false) {
                                    if buf.len() >= next {
                                        let rest = buf[next..].to_vec();
                                        buf.clear();
                                        if cmd == 1 {
                                            stage = 2;
                                            out = Some(start_tcp(&app, &out_tx, host, port, rest, vec![ver, 0]));
                                        } else if cmd == 2 {
                                            stage = 3;
                                            out = start_udp(&out_tx, host, port, true, vec![ver, 0]).await;
                                            if out.is_none() {
                                                keep = false;
                                            } else if !rest.is_empty() {
                                                udp_feed(&out, &mut udp_buf, &rest, true).await;
                                            }
                                        } else {
                                            keep = false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // trojan
                    if buf.len() >= 58 {
                        let pass = String::from_utf8_lossy(&buf[..56]).to_string();
                        let expect = {
                            let h = Sha224::digest(uuid.as_bytes());
                            h.iter().map(|b| format!("{:02x}", b)).collect::<String>()
                        };
                        if pass != expect {
                            keep = false;
                        } else if buf.len() >= 60 {
                            let cmd = buf[58];
                            if let Some((host, next)) = parse_addr(&buf, 59, true) {
                                if buf.len() >= next + 4 {
                                    let port = u16::from_be_bytes([buf[next], buf[next + 1]]);
                                    let rest = buf[next + 4..].to_vec();
                                    buf.clear();
                                    if cmd == 1 {
                                        stage = 2;
                                        out = Some(start_tcp(&app, &out_tx, host, port, rest, Vec::new()));
                                    } else if cmd == 3 {
                                        stage = 3;
                                        out = start_udp(&out_tx, host, port, false, Vec::new()).await;
                                        if out.is_none() {
                                            keep = false;
                                        } else if !rest.is_empty() {
                                            udp_feed(&out, &mut udp_buf, &rest, false).await;
                                        }
                                    } else {
                                        keep = false;
                                    }
                                }
                            }
                        }
                    }
                }
                if stage == 0 && buf.len() > 65536 {
                    keep = false; // 握手未完成缓冲封顶64KB防灌爆；已完成stage已变2/3，合法大首包不受影响
                }
            } else if stage == 2 {
                if let Some(SessionOut::Tcp(tx, _)) = &out {
                    if tx.send(msg).await.is_err() {
                        keep = false;
                    }
                }
            } else if stage == 3 {
                udp_feed(&out, &mut udp_buf, &msg, kind == "vless").await;
            }
            keep
        }};
    }

    if !early.is_empty() {
        if !handle_msg!(early) {
            if let Some(SessionOut::Udp(_, _, _, _, h)) = out.take() {
                h.abort();
            }
            drop(out);
            drop(out_tx);
            if tokio::time::timeout(Duration::from_secs(5), &mut writer).await.is_err() {
                writer.abort();
            }
            return;
        }
    }
    let mut initial = head;
    let mut last_client_read = tokio::time::Instant::now();
    loop {
        if let Some(SessionOut::Tcp(_, dead)) = &out {
            if dead.load(Ordering::Relaxed) {
                break; // TCP 空闲超时/出站失败，关掉整个会话
            }
        }
        let events = if !initial.is_empty() {
            let chunk = std::mem::take(&mut initial);
            parser.feed(&chunk)
        } else {
            let mut tmp = [0u8; 16384];
            match tokio::time::timeout(Duration::from_secs(1), read_half.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    last_client_read = tokio::time::Instant::now();
                    parser.feed(&tmp[..n])
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    if last_client_read.elapsed() > Duration::from_secs(300) {
                        break; // 客户端静默300秒，原口径不变
                    }
                    Vec::new()
                }
            }
        };
        let mut closed = false;
        for ev in events {
            match ev {
                WsEvent::Ping(p) => {
                    if let Err(e) = out_tx.try_send(ws_frame(10, &p[..p.len().min(125)])) { pool_put(e.into_inner()); }
                }
                WsEvent::Close => {
                    closed = true;
                    break;
                }
                WsEvent::Msg(m) => {
                    if !handle_msg!(m) {
                        closed = true;
                        break;
                    }
                }
            }
        }
        if closed {
            break;
        }
        let _ = &send;
    }
    if let Some(SessionOut::Udp(_, _, _, _, h)) = out.take() {
        h.abort();
    }
    drop(out);
    drop(out_tx);
    if tokio::time::timeout(Duration::from_secs(5), &mut writer).await.is_err() {
        writer.abort();
    }
}
fn start_tcp(
    app: &Arc<App>,
    out_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    host: String,
    port: u16,
    rest: Vec<u8>,
    reply_head: Vec<u8>,
) -> SessionOut {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let out_tx = out_tx.clone();
    let app = app.clone();
    let dead = Arc::new(AtomicBool::new(false));
    let dead2 = dead.clone();
    let idle_ms = tcp_idle_ms();
    let last_active = Arc::new(AtomicU64::new(now_ms()));
    tokio::spawn(async move {
        match tcp_connect(&host, port).await {
            Ok(sock) => {
                let (mut rd, mut wr) = sock.into_split();
                if !reply_head.is_empty() {
                    if let Err(e) = out_tx.try_send(ws_frame(2, &reply_head)) { pool_put(e.into_inner()); }
                }
                if !rest.is_empty() {
                    last_active.store(now_ms(), Ordering::Relaxed);
                    let _ = tokio::time::timeout(Duration::from_secs(30), wr.write_all(&rest)).await;
                }
                let check = if idle_ms == 0 {
                    Duration::from_secs(3600)
                } else {
                    Duration::from_millis((idle_ms / 4).clamp(100, 5000))
                };
                let out_tx2 = out_tx.clone();
                let last_r = last_active.clone();
                let dead_r = dead2.clone();
                let reader = tokio::spawn(async move {
                    let mut tmp = [0u8; 16384];
                    loop {
                        match tokio::time::timeout(check, rd.read(&mut tmp)).await {
                            Ok(Ok(0)) | Ok(Err(_)) => break,
                            Ok(Ok(n)) => {
                                last_r.store(now_ms(), Ordering::Relaxed);
                                if out_tx2.send(ws_frame(2, &tmp[..n])).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => {
                                if idle_ms > 0 && now_ms().saturating_sub(last_r.load(Ordering::Relaxed)) > idle_ms {
                                    dead_r.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                    }
                });
                loop {
                    match tokio::time::timeout(check, rx.recv()).await {
                        Ok(Some(data)) => {
                            last_active.store(now_ms(), Ordering::Relaxed);
                            let ok = matches!(
                                tokio::time::timeout(Duration::from_secs(30), wr.write_all(&data)).await,
                                Ok(Ok(()))
                            );
                            pool_put(data); // 写完回收复用
                            if !ok {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => {
                            if idle_ms > 0 && now_ms().saturating_sub(last_active.load(Ordering::Relaxed)) > idle_ms {
                                dead2.store(true, Ordering::Relaxed);
                                break;
                            }
                        }
                    }
                }
                reader.abort();
            }
            Err(e) => {
                dead2.store(true, Ordering::Relaxed);
                app.log_throttled("proxy-out", 60, &format!("代理出站失败 {}:{} {}", host, port, e));
            }
        }
    });
    SessionOut::Tcp(tx, dead)
}
async fn start_udp(
    out_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    host: String,
    port: u16,
    is_vless: bool,
    reply_head: Vec<u8>,
) -> Option<SessionOut> {
    let bind = if host.contains(':') { "[::]:0" } else { "0.0.0.0:0" };
    let sock = Arc::new(UdpSocket::bind(bind).await.ok()?);
    if !reply_head.is_empty() {
        if let Err(e) = out_tx.try_send(ws_frame(2, &reply_head)) { pool_put(e.into_inner()); }
    }
    let sock2 = sock.clone();
    let out_tx = out_tx.clone();
    let recv_task = tokio::spawn(async move {
        let mut tmp = [0u8; 65535];
        loop {
            match tokio::time::timeout(Duration::from_secs(120), sock2.recv_from(&mut tmp)).await {
                Ok(Ok((n, rinfo))) => {
                    let msg = &tmp[..n];
                    let payload = if is_vless {
                        let mut p = pool_get(n + 2);
                        p.extend_from_slice(&(n as u16).to_be_bytes());
                        p.extend_from_slice(msg);
                        p
                    } else {
                        let mut p = pool_get(n + 32);
                        p.extend_from_slice(&addr_bytes(&rinfo.ip().to_string(), true));
                        p.extend_from_slice(&rinfo.port().to_be_bytes());
                        p.extend_from_slice(&(n as u16).to_be_bytes());
                        p.extend_from_slice(b"\r\n");
                        p.extend_from_slice(msg);
                        p
                    };
                    let frame = ws_frame(2, &payload);
                    pool_put(payload);
                    if out_tx.send(frame).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    });
    Some(SessionOut::Udp(sock, host, port, is_vless, recv_task))
}
async fn udp_feed(out: &Option<SessionOut>, buf: &mut Vec<u8>, payload: &[u8], is_vless: bool) {
    if buf.len() + payload.len() > 262144 {
        buf.clear(); // UDP缓冲封顶256KB，非法/截断流无法同步时丢弃防灌爆
        return;
    }
    buf.extend_from_slice(payload);
    if let Some(SessionOut::Udp(sock, host, port, _, _)) = out {
        if is_vless {
            while buf.len() >= 2 {
                let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                if buf.len() < 2 + len {
                    break;
                }
                let _ = sock.send_to(&buf[2..2 + len], (host.as_str(), *port)).await;
                buf.drain(..2 + len);
            }
        } else {
            while buf.len() > 4 {
                let a = match parse_addr(buf, 0, true) {
                    Some(a) => a,
                    None => break,
                };
                if buf.len() < a.1 + 4 {
                    break;
                }
                let port = u16::from_be_bytes([buf[a.1], buf[a.1 + 1]]);
                let len = u16::from_be_bytes([buf[a.1 + 2], buf[a.1 + 3]]) as usize;
                if buf.len() < a.1 + 4 + 2 + len {
                    break;
                }
                let _ = sock.send_to(&buf[a.1 + 6..a.1 + 6 + len], (a.0.as_str(), port)).await;
                buf.drain(..a.1 + 6 + len);
            }
        }
    }
}

// ---------------- 临时隧道（Quick Tunnel） ----------------
async fn start_tunnel(app: Arc<App>) -> Result<String, String> {
    let (existing_url, starting) = {
        let st = app.st.lock().unwrap();
        (
            if st.tunnel_handle.is_some() {
                st.tunnel_url.clone()
            } else {
                String::new()
            },
            st.tunnel_starting,
        )
    };
    if !existing_url.is_empty() {
        return Ok(existing_url);
    }
    if starting {
        for _ in 0..180 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let (url, still) = {
                let st = app.st.lock().unwrap();
                (st.tunnel_url.clone(), st.tunnel_starting)
            };
            if !url.is_empty() {
                return Ok(url);
            }
            if !still {
                break;
            }
        }
        return Err("tunnel start timeout".into());
    }
    app.st.lock().unwrap().tunnel_starting = true;
    let result = start_tunnel_inner(app.clone()).await;
    app.st.lock().unwrap().tunnel_starting = false;
    if let Err(e) = &result {
        app.log(&format!("隧道启动失败 {}", e));
    }
    result
}
async fn start_tunnel_inner(app: Arc<App>) -> Result<String, String> {
    // Pure-Rust quick tunnel (cloudflare-quick-tunnel, vendored + WS patch):
    // no cloudflared download, no subprocess.
    let handle = cloudflare_quick_tunnel::QuickTunnelManager::new(app.cfg.mux_port)
        .with_ha_connections(1)
        .start()
        .await
        .map_err(|e| e.to_string())?;
    let url = handle.url.trim_start_matches("https://").to_string();
    {
        let mut st = app.st.lock().unwrap();
        st.tunnel_url = url.clone();
        st.tunnel_handle = Some(handle);
    }
    app.log(&format!("隧道上线 https://{}", url));
    write_access(&app);
    Ok(url)
}
fn stop_tunnel(app: &App) {
    if app.st.lock().unwrap().tunnel_pinned {
        return; // 面板隧道由哨兵开启，保留不关
    }
    let handle = {
        let mut st = app.st.lock().unwrap();
        st.tunnel_url.clear();
        st.tunnel_starting = false;
        st.tunnel_handle.take()
    };
    if let Some(h) = handle {
        tokio::spawn(async move { let _ = h.shutdown().await; });
    }
}

// ---------------- 节点链接 / 设置持久化 ----------------
fn ws_path(app: &App) -> String {
    format!("/api/v2/ws/{}", app.st.lock().unwrap().node_id)
}
fn tj_path(app: &App) -> String {
    format!("/api/v2/tj/{}", app.st.lock().unwrap().node_id)
}
fn valid_pref_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.contains("..")
        && h.chars().next().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && h.chars().last().map(|c| c.is_ascii_alphanumeric()).unwrap_or(false)
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}
fn vvhan_pref_host() -> String {
    // VVHan 优选：固定前缀（随机前缀会 NXDOMAIN）
    "xixi-haha.cname.cf.vvhan.com".to_string()
}
fn pref_default() -> String {
    // CF_PREF_HOST 优先；否则进程内随机选一站（FindPing / VVHan）并缓存，稳定不跳
    if let Ok(v) = std::env::var("CF_PREF_HOST") {
        if valid_pref_host(&v) {
            return v;
        }
    }
    static PREF: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PREF.get_or_init(|| {
        if rand_u64() % 2 == 0 {
            "cn-cu-v4.cf.findping.net".to_string()
        } else {
            vvhan_pref_host()
        }
    })
    .clone()
}
fn node_link(app: &App, host_header: Option<&str>, force_mode: Option<&str>) -> String {
    node_link_pref(app, host_header, force_mode, None)
}
fn node_link_pref(app: &App, host_header: Option<&str>, force_mode: Option<&str>, pref: Option<&str>) -> String {
    let st = app.st.lock().unwrap();
    let is_trojan = st.typ == "trojan";
    let path_raw = if is_trojan {
        format!("/api/v2/tj/{}?ed=2048", st.node_id)
    } else {
        format!("/api/v2/ws/{}?ed=2048", st.node_id)
    };
    let p = url_encode(&path_raw);
    let mode = force_mode.unwrap_or(&st.mode).to_string();
    let (host, is_domain) = if mode == "tunnel" && !st.tunnel_url.is_empty() {
        (st.tunnel_url.clone(), true)
    } else {
        let mut hh = host_header
            .map(|h| h.split(':').next().unwrap_or("").to_string())
            .unwrap_or_default();
        if !hh.is_empty() && hh == st.tunnel_url {
            hh.clear();
        }
        let host = if !app.cfg.public_host.is_empty() {
            app.cfg.public_host.clone()
        } else if !hh.is_empty() {
            hh
        } else if !st.public_ip.is_empty() {
            st.public_ip.clone()
        } else {
            "127.0.0.1".into()
        };
        let is_domain = !app.cfg.public_host.is_empty() || host.chars().any(|c| c.is_ascii_alphabetic());
        (host, is_domain)
    };
    let port = if is_domain { 443 } else { app.cfg.mux_port };
    // 优选只换连接地址，host/sni 仍是隧道/固定域名；非域名（直连 IP）不换
    let pref_addr = if is_domain { pref.filter(|h| valid_pref_host(h)) } else { None };
    let addr: &str = pref_addr.unwrap_or(&host);
    let pref_suffix = if pref_addr.is_some() { "-pref" } else { "" };
    if is_trojan {
        format!(
            "trojan://{}@{}:{}?security={}&type=ws{}&path={}#cdnrust-trojan{}",
            st.uuid,
            addr,
            port,
            if is_domain { "tls" } else { "none" },
            if is_domain {
                format!("&host={}&sni={}", host, host)
            } else {
                String::new()
            },
            p,
            pref_suffix
        )
    } else {
        format!(
            "vless://{}@{}:{}?encryption=none&type=ws&security={}{}&path={}&fp=chrome&alpn=http%2F1.1#cdnrust-vless{}",
            st.uuid,
            addr,
            port,
            if is_domain { "tls" } else { "none" },
            if is_domain {
                format!("&host={}&sni={}", host, host)
            } else {
                String::new()
            },
            p,
            pref_suffix
        )
    }
}
fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{:02X}", b),
        })
        .collect()
}
fn save_settings(app: &App) {
    let st = app.st.lock().unwrap();
    let json = format!(
        "{{\"type\":\"{}\",\"uuid\":\"{}\",\"publicHost\":\"{}\",\"mode\":\"{}\"}}",
        st.typ, st.uuid, app.cfg.public_host, st.mode
    );
    let _ = std::fs::write(app.writable.join("settings.json"), json);
}
fn load_settings(app: &App) -> HashMap<String, String> {
    let txt = std::fs::read_to_string(app.writable.join("settings.json")).unwrap_or_default();
    parse_json_strings(&txt)
}
fn parse_json_strings(txt: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let bytes = txt.as_bytes();
    let mut i = 0;
    let read_str = |bytes: &[u8], mut i: usize| -> Option<(String, usize)> {
        if bytes.get(i) != Some(&b'"') {
            return None;
        }
        i += 1;
        let mut s = String::new();
        while i < bytes.len() {
            match bytes[i] {
                b'"' => return Some((s, i + 1)),
                b'\\' if i + 1 < bytes.len() => {
                    s.push(bytes[i + 1] as char);
                    i += 2;
                }
                b => {
                    // 按 UTF-8 收集
                    let start = i;
                    let mut end = i + 1;
                    while end < bytes.len() && (bytes[end] & 0xC0) == 0x80 {
                        end += 1;
                    }
                    s.push_str(&String::from_utf8_lossy(&bytes[start..end]));
                    i = end;
                    let _ = b;
                }
            }
        }
        None
    };
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some((key, next)) = read_str(bytes, i) {
                let mut j = next;
                while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b':') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'"') {
                    if let Some((val, next2)) = read_str(bytes, j) {
                        out.insert(key, val);
                        i = next2;
                        continue;
                    }
                }
                i = next;
                continue;
            }
        }
        i += 1;
    }
    out
}
fn write_access(app: &App) {
    let is_running = app.st.lock().unwrap().running;
    let node = if is_running {
        node_link(app, None, None)
    } else {
        String::new()
    };
    let st = app.st.lock().unwrap();
    let content = format!(
        "panel: http://{}:{}{}\nmode: {}\ntunnel: {}\nnode: {}\nnezha: {}\n",
        if st.public_ip.is_empty() { "127.0.0.1" } else { &st.public_ip },
        app.cfg.mux_port,
        app.cfg.panel_path,
        st.mode,
        if st.tunnel_url.is_empty() {
            String::new()
        } else {
            format!("https://{}", st.tunnel_url)
        },
        node,
        if st.nezha_online { "online" } else { "offline" }
    );
    drop(st);
    let _ = std::fs::write(app.writable.join("access.info"), content);
}

// ---------------- 面板 ----------------
fn panel_token(app: &App) -> String {
    hmac_sha256_hex(&app.cfg.panel_password, "cdnrust-panel")[..32].to_string()
}
fn sub_token(app: &App) -> String {
    let uuid = app.st.lock().unwrap().uuid.clone();
    hmac_sha256_hex(&app.cfg.panel_password, &format!("sub:{}", uuid))[..24].to_string()
}
fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}
const PANEL_HTML: &str = r#"<!doctype html><html lang=zh translate=no><head><meta charset=utf-8><meta name=google content=notranslate><meta name=viewport content='width=device-width,initial-scale=1'><title>代理面板</title><style>body{background:#0b0e14;color:#e6e6e6;font-family:system-ui,sans-serif;margin:0;padding:24px}.card{max-width:1180px;margin:24px auto;background:#141a26;border:1px solid #232c3d;border-radius:14px;padding:24px}input,select,button{width:100%;box-sizing:border-box;margin:8px 0;padding:11px;border-radius:9px;border:1px solid #2b3650;background:#0f1420;color:#e6e6e6}button{background:linear-gradient(180deg,#2f6bf0,#1d4ed8);border:0;cursor:pointer;color:#fff;font-size:15px;box-shadow:0 4px 0 #173a8a,0 6px 14px rgba(0,0,0,.45);transition:all .08s ease}button:hover{filter:brightness(1.12)}button:active{transform:translateY(3px);box-shadow:0 1px 0 #173a8a,inset 0 3px 8px rgba(0,0,0,.55)}button.stop{background:linear-gradient(180deg,#4b5563,#374151);box-shadow:0 4px 0 #1f2937,0 6px 14px rgba(0,0,0,.45)}button.stop:active{box-shadow:0 1px 0 #1f2937,inset 0 3px 8px rgba(0,0,0,.55)}button.pref-on{background:linear-gradient(180deg,#22c55e,#16a34a);box-shadow:0 4px 0 #14532d,0 6px 14px rgba(0,0,0,.45)}button.pref-on:active{box-shadow:0 1px 0 #14532d,inset 0 3px 8px rgba(0,0,0,.55)}button.pref-testing{background:linear-gradient(180deg,#eab308,#ca8a04);box-shadow:0 4px 0 #713f12,0 6px 14px rgba(0,0,0,.45)}button.pref-testing:active{box-shadow:0 1px 0 #713f12,inset 0 3px 8px rgba(0,0,0,.55)}textarea{width:100%;height:90px;background:#0f1420;color:#9fd3a8;border:1px solid #2b3650;border-radius:9px;padding:10px;box-sizing:border-box}.badge{display:inline-block;padding:2px 10px;border-radius:99px;background:#14532d;color:#bbf7d0;font-size:13px}.badge.off{background:#450a0a;color:#fecaca}small{color:#8b93a7;word-break:break-all}button.eye{width:auto;display:inline-block;margin:0 0 0 6px;padding:2px 9px;font-size:14px;vertical-align:middle;box-shadow:0 2px 0 #173a8a}#loginBox{max-width:520px;margin:0 auto}.split{display:flex;gap:20px;align-items:stretch}.left{flex:1 1 520px;min-width:0}.right{flex:1 1 420px;min-width:0;display:flex;flex-direction:column}.right p{margin:8px 0 0}.right textarea{flex:1;min-height:520px;height:auto;resize:vertical}@media(max-width:860px){body{padding:12px}.card{margin:12px auto;padding:16px}.split{flex-direction:column}.right textarea{flex:none;height:220px;min-height:220px}}</style></head><body><div class=card><h2>代理面板 <span id=badge class='badge off'>未登录</span> <span id=nzbadge class='badge off'>哪吒离线</span></h2><div id=loginBox><input id=pw type=password placeholder=面板密码 onkeydown="if(event.key==='Enter')login()"><button onclick=login()>登录</button></div><div id=mainBox style=display:none><div class=split><div class=left><p><small id=info></small></p><p><small>UUID: <span id=uuidText>••••••••••••</span><button id=uuidEye class=eye onclick=toggleUuid()>👁</button></small></p><select id=type><option value=vless>VLESS-WS</option><option value=trojan>Trojan-WS</option></select><select id=mode><option value=direct>直连模式</option><option value=tunnel>临时隧道模式</option></select><button onclick=deploy()>部署 / 刷新节点</button><button class=stop onclick=stopNode()>停止节点</button><button id=nzbtn class=stop onclick=toggleNz()>关闭哪吒</button><p><small>订阅链接</small></p><textarea id=sub readonly></textarea><p><small>节点链接（当前模式）</small></p><button id=prefBtn class=stop onclick=togglePref()>优选</button><textarea id=link readonly></textarea></div><div class=right><p><small>最近日志</small></p><textarea id=logs readonly></textarea></div></div></div></div><script>async function j(u,o){const r=await fetch(u,o);return r.json()}async function login(){const btn=event&&event.target;if(btn){btn.disabled=true;btn.textContent='登录中...'}try{const r=await j('/api/pk/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({password:document.getElementById('pw').value})});if(r.ok){document.getElementById('loginBox').style.display='none';document.getElementById('mainBox').style.display='block';document.getElementById('badge').textContent='加载中';show()}else alert('密码错误')}catch(e){alert('登录失败: '+e.message)}finally{if(btn){btn.disabled=false;btn.textContent='登录'}}}async function show(){const s=await j('/api/pk/status');if(!s.authed){document.getElementById('badge').textContent='未登录';document.getElementById('badge').className='badge off';return}document.getElementById('loginBox').style.display='none';document.getElementById('mainBox').style.display='block';document.getElementById('badge').textContent=s.running?'节点运行中':'节点已停止';document.getElementById('badge').className='badge'+(s.running?'':' off');document.getElementById('nzbadge').textContent=s.nzEnabled===false?'哪吒已关':(s.nezhaOnline?'哪吒在线':'哪吒离线');document.getElementById('nzbtn').textContent=s.nzEnabled===false?'开启哪吒':'关闭哪吒';document.getElementById('nzbadge').className='badge'+(s.nezhaOnline?'':' off');document.getElementById('info').textContent='协议: '+s.type+' · 模式: '+(!s.running?'未启动':s.mode==='tunnel'?'临时隧道':'直连')+(s.tunnelUrl?' · 隧道: https://'+s.tunnelUrl:'');document.getElementById('type').value=s.type;document.getElementById('mode').value=s.mode;window._s=s;uuidRender();document.getElementById('link').value=window._pref?prefLink():(s.link||'');if(!window._pref)document.getElementById('prefBtn').textContent='优选';prefBtnState();document.getElementById('logs').value=(s.logs||[]).join('\n');var lg=document.getElementById('logs');lg.scrollTop=lg.scrollHeight;document.getElementById('sub').value=window._pref?subUrl():(location.origin+'/api/pk/subscription?token='+s.subToken)}function prefBtnState(){var b=document.getElementById('prefBtn');if(b)b.className=window._pref?(window._prefTesting?'pref-testing':'pref-on'):'stop'}function uuidRender(){var s=window._s||{};var t=document.getElementById('uuidText');if(t)t.textContent=window._uuidShow?(s.uuid||''):'••••••••••••';var b=document.getElementById('uuidEye');if(b)b.textContent=window._uuidShow?'🙈':'👁'}function toggleUuid(){window._uuidShow=!window._uuidShow;uuidRender()}function subUrl(){var s=window._s||{};return location.origin+'/api/pk/subscription?token='+s.subToken+(window._pref?'&pref='+encodeURIComponent(window._prefHost||'cn-cu-v4.cf.findping.net'):'')}function prefLink(){var s=window._s||{};var l=s.prefLink||s.link||'';if(window._prefHost&&l&&l!==s.link)l=l.replace(/@[^:\/]+:/,'@'+window._prefHost+':');return l}function vvhanHost(){return 'xixi-haha.cname.cf.vvhan.com'}async function prefTest(hosts){var best=null,bestMs=1e9;await Promise.all(hosts.map(async function(h){var t0=performance.now();try{var c=new AbortController();setTimeout(function(){c.abort()},4000);await fetch('https://'+h+'/cdn-cgi/trace',{mode:'no-cors',cache:'no-store',signal:c.signal});var ms=performance.now()-t0;if(ms<bestMs){bestMs=ms;best=h}}catch(e){}}));return best?{host:best,ms:bestMs}:null}async function autoPref(){var btn=document.getElementById('prefBtn');window._prefSeq=(window._prefSeq||0)+1;var seq=window._prefSeq;window._prefTesting=true;prefBtnState();btn.textContent='优选检测中...';var fp=['cn-cu-v4.cf.findping.net','cn-all-v4.cf.findping.net'];var firstFp=Math.random()<0.5;var r=firstFp?await prefTest(fp):await prefTest([vvhanHost()]);if(!r&&window._pref&&seq===window._prefSeq)r=firstFp?await prefTest([vvhanHost()]):await prefTest(fp);if(seq!==window._prefSeq)return;window._prefTesting=false;if(!window._pref){prefBtnState();return}if(r){window._prefHost=r.host;document.getElementById('link').value=prefLink();document.getElementById('sub').value=subUrl();btn.textContent='优选开 '+r.host+' '+Math.round(r.ms)+'ms（点关）';prefBtnState()}else{window._prefHost=window._prefHost||'cn-cu-v4.cf.findping.net';document.getElementById('link').value=prefLink();document.getElementById('sub').value=subUrl();btn.textContent='优选开（点关）';prefBtnState()}}function togglePref(){window._pref=!window._pref;var s=window._s||{};if(window._pref){prefBtnState();if(!window._prefHost&&s.prefLink&&s.prefLink!==s.link){var m=s.prefLink.match(/@([^:\/]+):/);if(m)window._prefHost=m[1]}document.getElementById('link').value=prefLink();document.getElementById('sub').value=subUrl();autoPref()}else{document.getElementById('link').value=s.link||'';document.getElementById('sub').value=location.origin+'/api/pk/subscription?token='+s.subToken;window._prefSeq=(window._prefSeq||0)+1;window._prefTesting=false;document.getElementById('prefBtn').textContent='优选';prefBtnState()}}async function deploy(){document.getElementById('logs').value+='\n部署请求已发送，等待结果...';await j('/api/pk/deploy',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({type:document.getElementById('type').value,mode:document.getElementById('mode').value})});show();setTimeout(show,3000)}async function stopNode(){await j('/api/pk/stop',{method:'POST'});show()}async function toggleNz(){await j('/api/pk/nezha-toggle',{method:'POST'});show();setTimeout(show,2500)}show();setInterval(show,5000);</script></body></html>"#;

struct HttpReq {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    head_raw: Vec<u8>,
    rest: Vec<u8>,
}
async fn read_http_head(sock: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let rest = buf[pos + 4..].to_vec();
            return Some((head, rest));
        }
        if buf.len() > 65536 {
            return None;
        }
        match tokio::time::timeout(Duration::from_secs(30), sock.read(&mut tmp)).await {
            Ok(Ok(0)) => return None,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            _ => return None,
        }
    }
}
fn parse_http(head: &[u8], rest: Vec<u8>) -> Option<HttpReq> {
    let text = String::from_utf8_lossy(head).to_string();
    let mut lines = text.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => {
            let mut map = HashMap::new();
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    map.insert(k.to_string(), v.to_string());
                }
            }
            (p.to_string(), map)
        }
        None => (target, HashMap::new()),
    };
    let mut headers = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    Some(HttpReq {
        method,
        path,
        query,
        headers,
        body: Vec::new(),
        head_raw: head.to_vec(),
        rest,
    })
}
async fn read_body(sock: &mut TcpStream, req: &mut HttpReq) {
    let len: usize = req
        .headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(65536);
    let mut body = std::mem::take(&mut req.rest);
    let mut tmp = [0u8; 8192];
    while body.len() < len {
        match tokio::time::timeout(Duration::from_secs(10), sock.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => body.extend_from_slice(&tmp[..n]),
            _ => break,
        }
    }
    body.truncate(len);
    req.body = body;
}
async fn send_resp(sock: &mut TcpStream, code: u16, ctype: &str, body: &[u8], extra: &[(&str, String)]) {
    let reason = match code {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        502 => "Bad Gateway",
        _ => "OK",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        code,
        reason,
        ctype,
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    let _ = sock.write_all(head.as_bytes()).await;
    let _ = sock.write_all(body).await;
    let _ = sock.shutdown().await;
}
fn is_authed(app: &App, req: &HttpReq) -> bool {
    req.headers
        .get("cookie")
        .map(|c| c.contains(&format!("nzpanel={}", panel_token(app))))
        .unwrap_or(false)
}
async fn handle_panel(app: Arc<App>, mut sock: TcpStream, mut req: HttpReq) {
    if req.path == app.cfg.panel_path {
        send_resp(&mut sock, 200, "text/html; charset=utf-8", PANEL_HTML.as_bytes(), &[]).await;
        return;
    }
    if req.path == "/api/pk/login" && req.method == "POST" {
        read_body(&mut sock, &mut req).await;
        let fields = parse_json_strings(&String::from_utf8_lossy(&req.body));
        if fields.get("password").map(|p| p == &app.cfg.panel_password).unwrap_or(false) {
            let cookie = format!("nzpanel={}; Path=/; HttpOnly; Max-Age=86400", panel_token(&app));
            send_resp(&mut sock, 200, "application/json", b"{\"ok\":true}", &[("Set-Cookie", cookie)]).await;
        } else {
            send_resp(&mut sock, 401, "application/json", b"{\"ok\":false}", &[]).await;
        }
        return;
    }
    if req.path == "/api/pk/subscription" {
        if !is_authed(&app, &req) && req.query.get("token") != Some(&sub_token(&app)) {
            send_resp(&mut sock, 401, "application/json", b"{\"ok\":false}", &[]).await;
            return;
        }
        // 订阅只含当前模式链接（模式互斥）
        let host = req.headers.get("host").cloned();
        let is_running = app.st.lock().unwrap().running;
        let pref = req.query.get("pref").filter(|h| valid_pref_host(h)).cloned();
        let lines = if is_running {
            node_link_pref(&app, host.as_deref(), None, pref.as_deref())
        } else {
            String::new()
        };
        let body = B64.encode(if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines)
        });
        send_resp(&mut sock, 200, "text/plain; charset=utf-8", body.as_bytes(), &[]).await;
        return;
    }
    if !is_authed(&app, &req) {
        send_resp(&mut sock, 401, "application/json", b"{\"authed\":false}", &[]).await;
        return;
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/pk/status") => {
            let host = req.headers.get("host").cloned();
            let (running, typ, uuid, nz_online, nz_enabled, mode, tunnel_url, logs) = {
                let st = app.st.lock().unwrap();
                (
                    st.running,
                    st.typ.clone(),
                    st.uuid.clone(),
                    st.nezha_online,
                    st.nz_enabled,
                    st.mode.clone(),
                    st.tunnel_url.clone(),
                    st.logs.iter().rev().take(20).rev().cloned().collect::<Vec<_>>(),
                )
            };
            let link = if running {
                node_link(&app, host.as_deref(), None)
            } else {
                String::new()
            };
            let pref_def = pref_default();
            let pref_link = if running {
                node_link_pref(&app, host.as_deref(), None, Some(&pref_def))
            } else {
                String::new()
            };
            let logs_json: Vec<String> = logs.iter().map(|l| format!("\"{}\"", json_escape(l))).collect();
            let body = format!(
                "{{\"authed\":true,\"running\":{},\"type\":\"{}\",\"uuid\":\"{}\",\"nezhaOnline\":{},\"nzEnabled\":{},\"mode\":\"{}\",\"tunnelUrl\":\"{}\",\"link\":\"{}\",\"prefLink\":\"{}\",\"subToken\":\"{}\",\"logs\":[{}]}}",
                running,
                typ,
                uuid,
                nz_online,
                nz_enabled,
                mode,
                tunnel_url,
                json_escape(&link),
                json_escape(&pref_link),
                sub_token(&app),
                logs_json.join(",")
            );
            send_resp(&mut sock, 200, "application/json; charset=utf-8", body.as_bytes(), &[]).await;
        }
        ("POST", "/api/pk/deploy") => {
            read_body(&mut sock, &mut req).await;
            let fields = parse_json_strings(&String::from_utf8_lossy(&req.body));
            {
                let mut st = app.st.lock().unwrap();
                if let Some(t) = fields.get("type") {
                    if t == "trojan" || t == "vless" {
                        st.typ = t.clone();
                    }
                }
                if let Some(m) = fields.get("mode") {
                    if m == "tunnel" || m == "direct" {
                        st.mode = m.clone();
                    }
                }
                st.running = true;
            }
            save_settings(&app);
            let mode = app.st.lock().unwrap().mode.clone();
            let typ = app.st.lock().unwrap().typ.clone();
            app.log(&format!(
                "节点部署完成 协议={} 模式={}",
                typ,
                if mode == "tunnel" { "临时隧道" } else { "直连" }
            ));
            let mut ok = true;
            let mut err = String::new();
            if mode == "tunnel" {
                if let Err(e) = start_tunnel(app.clone()).await {
                    ok = false;
                    err = e;
                }
            } else {
                stop_tunnel(&app);
            }
            write_access(&app);
            let host = req.headers.get("host").cloned();
            let tunnel_url_now = app.st.lock().unwrap().tunnel_url.clone();
            let link_now = node_link(&app, host.as_deref(), None);
            let body = format!(
                "{{\"ok\":{},\"error\":\"{}\",\"tunnelUrl\":\"{}\",\"link\":\"{}\"}}",
                ok,
                json_escape(&err),
                tunnel_url_now,
                json_escape(&link_now)
            );
            send_resp(&mut sock, 200, "application/json; charset=utf-8", body.as_bytes(), &[]).await;
        }
        ("POST", "/api/pk/nezha-toggle") => {
            read_body(&mut sock, &mut req).await;
            let (enabled, running) = {
                let mut st = app.st.lock().unwrap();
                st.nz_enabled = !st.nz_enabled;
                if !st.nz_enabled {
                    st.nezha_online = false;
                    if let Some(h) = st.nz_handle.take() {
                        h.abort();
                    }
                }
                (st.nz_enabled, st.running)
            };
            nz_set_marker(&app, !enabled);
            if enabled {
                let app_nz = app.clone();
                let handle = tokio::spawn(async move {
                    nezha_loop(app_nz).await;
                });
                app.st.lock().unwrap().nz_handle = Some(handle);
                send_resp(&mut sock, 200, "application/json", b"{\"ok\":true,\"nzEnabled\":true}", &[]).await;
            } else {
                app.log("哪吒已关闭，重启回收内存（重启后不自动启动）");
                send_resp(&mut sock, 200, "application/json", b"{\"ok\":true,\"nzEnabled\":false}", &[]).await;
                // 彻底关闭并回收内存：自 exec 重启，标记已落盘，
                // 重启后哪吒不自动启动；PROXY 按当前状态保留，面板/代理照常
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if let Ok(exe) = std::env::current_exe() {
                        use std::os::unix::process::CommandExt;
                        let _ = std::process::Command::new(&exe)
                            .env("PROXY", if running { "on" } else { "off" })
                            .exec();
                    }
                });
            }
        }
        ("POST", "/api/pk/stop") => {
            read_body(&mut sock, &mut req).await;
            app.st.lock().unwrap().running = false;
            stop_tunnel(&app);
            write_access(&app);
            send_resp(&mut sock, 200, "application/json", b"{\"ok\":true}", &[]).await;
            if app.st.lock().unwrap().tunnel_pinned {
                // 面板靠哨兵隧道进来：不自 exec，否则隧道断、面板失联
                return;
            }
            // self_exec_trim: 停止后自 exec 重启，内存回落到初始占用
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                if let Ok(exe) = std::env::current_exe() {
                    use std::os::unix::process::CommandExt;
                    let _ = std::process::Command::new(&exe).env("PROXY", "off").exec();
                }
            });
        }
        _ => {
            send_resp(&mut sock, 404, "application/json", b"{\"ok\":false}", &[]).await;
        }
    }
}

// ---------------- 单端口分流 ----------------
async fn handle_conn(app: Arc<App>, mut sock: TcpStream) {
    let (head, rest) = match read_http_head(&mut sock).await {
        Some(v) => v,
        None => return,
    };
    let req = match parse_http(&head, rest) {
        Some(r) => r,
        None => return,
    };
    let is_upgrade = req
        .headers
        .get("upgrade")
        .map(|v| v.to_lowercase().contains("websocket"))
        .unwrap_or(false);
    if is_upgrade {
        let kind = if req.path == ws_path(&app) {
            Some("vless")
        } else if req.path == tj_path(&app) {
            Some("trojan")
        } else {
            None
        };
        let running = app.st.lock().unwrap().running;
        if kind.is_none() || !running {
            return;
        }
        let key = match req.headers.get("sec-websocket-key") {
            Some(k) => k.clone(),
            None => return,
        };
        let accept = {
            let mut h = Sha1::new();
            h.update(key.as_bytes());
            h.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
            B64.encode(h.finalize())
        };
        let proto = req.headers.get("sec-websocket-protocol").cloned();
        let mut lines = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
            accept
        );
        if let Some(p) = &proto {
            lines.push_str(&format!("Sec-WebSocket-Protocol: {}\r\n", p));
        }
        lines.push_str("\r\n");
        if sock.write_all(lines.as_bytes()).await.is_err() {
            return;
        }
        let early = proto
            .map(|p| {
                let norm = p.replace('-', "+").replace('_', "/");
                let mut padded = norm.clone();
                while padded.len() % 4 != 0 {
                    padded.push('=');
                }
                B64.decode(padded).unwrap_or_default()
            })
            .unwrap_or_default();
        let (rd, wr) = sock.into_split();
        proxy_ws_session(app, kind.unwrap().to_string(), rd, wr, req.rest, early).await;
        return;
    }
    if let Some(h) = req.headers.get("host") {
        app.st.lock().unwrap().seen_host = h.to_lowercase();
    }
    if req.path == app.cfg.panel_path || req.path.starts_with("/api/pk/") {
        handle_panel(app, sock, req).await;
        return;
    }
    // 转发 index 内部端口
    match TcpStream::connect(("127.0.0.1", app.cfg.diary_port)).await {
        Ok(mut upstream) => {
            if upstream.write_all(&req.head_raw).await.is_err() {
                return;
            }
            if !req.rest.is_empty() && upstream.write_all(&req.rest).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
        }
        Err(_) => {
            // index 不开内部端口（只许听 SERVER_PORT 的托管）时出自带贪吃蛇
            if req.path == "/" || req.path == "/index.html" {
                let page = std::fs::read("/tmp/index_page.html").unwrap_or_else(|_| GAME_HTML.as_bytes().to_vec());
                send_resp(&mut sock, 200, "text/html; charset=utf-8", &page, &[]).await;
            } else {
                send_resp(&mut sock, 502, "text/plain; charset=utf-8", b"Bad Gateway", &[]).await;
            }
        }
    }
}
const GAME_HTML: &str = r##"<!doctype html><html lang=en><head><meta charset=utf-8>
<title>Snake Game</title><style>
*{box-sizing:border-box}body{background:#0b0e14;color:#e6e6e6;font-family:system-ui,sans-serif;margin:0;padding:24px 16px;text-align:center}
h1{margin:0 0 6px;font-size:34px}p{color:#aab3c5;margin:4px 0 14px}
#wrap{max-width:440px;margin:0 auto}canvas{background:#111827;border:2px solid #26324a;border-radius:12px;width:100%;max-width:420px;aspect-ratio:1;touch-action:none}
.bar{display:flex;justify-content:space-between;max-width:420px;margin:10px auto;font-size:16px}
button{background:#1d4ed8;color:#fff;border:0;border-radius:8px;padding:10px 18px;font-size:15px;cursor:pointer;margin:4px}
button:hover{background:#2563eb}.pad{display:grid;grid-template-columns:repeat(3,64px);gap:6px;justify-content:center;margin-top:10px}
.pad button{padding:14px 0;font-size:18px}.pad .empty{visibility:hidden}
</style></head><body><div id=wrap>
<h1>Snake</h1><p>Use arrow keys, WASD, swipe, or the buttons below.</p>
<div class=bar><span>Score: <b id=score>0</b></span><span>Best: <b id=best>0</b></span></div>
<canvas id=game width=420 height=420></canvas>
<div><button id=start>Start</button><button id=pause>Pause</button></div>
<div class=pad><span class=empty></span><button data-dir=up>&#9650;</button><span class=empty></span>
<button data-dir=left>&#9664;</button><button data-dir=down>&#9660;</button><button data-dir=right>&#9654;</button></div>
<p id=msg>Press Start to play.</p></div>
<script>
var c=document.getElementById('game'),x=c.getContext('2d'),N=21,S=20;
var snake,dir,nextDir,food,score,best=+(localStorage.getItem('snakeBest')||0),timer=null,speed;
document.getElementById('best').textContent=best;
function placeFood(){while(true){food={x:Math.floor(Math.random()*N),y:Math.floor(Math.random()*N)};
if(!snake.some(function(s){return s.x===food.x&&s.y===food.y}))return;}}
function reset(){snake=[{x:10,y:10},{x:9,y:10},{x:8,y:10}];dir={x:1,y:0};nextDir=dir;score=0;speed=160;
document.getElementById('score').textContent=0;placeFood();draw();
document.getElementById('msg').textContent='Press Start to play.';}
function draw(){x.fillStyle='#111827';x.fillRect(0,0,420,420);
x.strokeStyle='#1b2436';for(var i=1;i<N;i++){x.beginPath();x.moveTo(i*S,0);x.lineTo(i*S,420);x.stroke();
x.beginPath();x.moveTo(0,i*S);x.lineTo(420,i*S);x.stroke();}
x.fillStyle='#f87171';x.beginPath();x.arc(food.x*S+10,food.y*S+10,8,0,7);x.fill();
snake.forEach(function(s,i){x.fillStyle=i?'#4ade80':'#bbf7d0';x.fillRect(s.x*S+1,s.y*S+1,S-2,S-2);});}
function step(){dir=nextDir;var head={x:snake[0].x+dir.x,y:snake[0].y+dir.y};
if(head.x<0||head.y<0||head.x>=N||head.y>=N||snake.some(function(s){return s.x===head.x&&s.y===head.y})){
clearInterval(timer);timer=null;document.getElementById('msg').textContent='Game over! Score '+score+'. Press Start to play again.';
document.getElementById('start').textContent='Play Again';return;}
snake.unshift(head);
if(head.x===food.x&&head.y===food.y){score+=10;document.getElementById('score').textContent=score;
if(score>best){best=score;localStorage.setItem('snakeBest',best);document.getElementById('best').textContent=best;}
placeFood();if(speed>70){speed-=4;clearInterval(timer);timer=setInterval(step,speed);}}
else snake.pop();draw();}
function setDir(d){var m={up:{x:0,y:-1},down:{x:0,y:1},left:{x:-1,y:0},right:{x:1,y:0}}[d];
if(m&&!(m.x===-dir.x&&m.y===-dir.y))nextDir=m;}
function start(){if(timer)return;if(document.getElementById('start').textContent==='Play Again')reset();
document.getElementById('start').textContent='Start';document.getElementById('msg').textContent='Good luck!';
timer=setInterval(step,speed);}
document.getElementById('start').onclick=start;
document.getElementById('pause').onclick=function(){if(timer){clearInterval(timer);timer=null;
document.getElementById('msg').textContent='Paused. Press Start to continue.';}};
document.querySelectorAll('[data-dir]').forEach(function(b){b.onclick=function(){setDir(b.dataset.dir);start();};});
document.addEventListener('keydown',function(e){var k=e.key.toLowerCase();
var m={arrowup:'up',w:'up',arrowdown:'down',s:'down',arrowleft:'left',a:'left',arrowright:'right',d:'right'}[k];
if(m){e.preventDefault();setDir(m);start();}if(k===' '){e.preventDefault();start();}});
var tx=0,ty=0;c.addEventListener('touchstart',function(e){tx=e.touches[0].clientX;ty=e.touches[0].clientY;});
c.addEventListener('touchend',function(e){var dx=e.changedTouches[0].clientX-tx,dy=e.changedTouches[0].clientY-ty;
if(Math.max(Math.abs(dx),Math.abs(dy))<24)return;
setDir(Math.abs(dx)>Math.abs(dy)?(dx>0?'right':'left'):(dy>0?'down':'up'));start();});
reset();
</script></body></html>"##;
async fn mux_server(app: Arc<App>) {
    let listener = match TcpListener::bind(("0.0.0.0", app.cfg.mux_port)).await {
        Ok(l) => l,
        Err(e) => {
            app.log(&format!("端口分流错误 {}", e));
            return;
        }
    };
    app.log(&format!(
        "端口分流监听中 端口={} 日记端口={} 节点={}",
        app.cfg.mux_port,
        app.cfg.diary_port,
        if app.st.lock().unwrap().running { "开" } else { "关" }
    ));
    write_access(&app);
    loop {
        match listener.accept().await {
            Ok((sock, _)) => {
                let app2 = app.clone();
                tokio::spawn(async move {
                    handle_conn(app2, sock).await;
                });
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

// ---------------- 面板哨兵 ----------------
// 同 JS 口径（pxAutoDomainRaws/pxAddHostRoutes/pxSentinelTargets）：
// 检查路线顺序 手填 PUBLIC_HOST（优先）> 自动域名（平台环境变量、访问 Host 头）
// > 公网IP:分配端口；任一路「域名/IP:端口 + 实际面板路径」可达即判通，不起隧道。
fn is_private_ipv4(ip: &str) -> bool {
    // pxIsPrivateIP：空/含冒号（IPv6）/非四段都算内网，不作外网检查目标
    if ip.is_empty() || ip.contains(':') {
        return true;
    }
    let o: Vec<&str> = ip.split('.').collect();
    if o.len() != 4 {
        return true;
    }
    let (a, b) = match (o[0].parse::<u64>(), o[1].parse::<u64>()) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return false, // JS parseInt 得 NaN 时各比较均为 false
    };
    a == 10 || a == 127 || a == 0 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}
fn auto_domain_raws() -> Vec<String> {
    // pxAutoDomainRaws：平台环境变量自动域名（不用手填 PUBLIC_HOST）
    let mut out: Vec<String> = Vec::new();
    for k in [
        "RENDER_EXTERNAL_URL",
        "RAILWAY_PUBLIC_DOMAIN",
        "RAILWAY_STATIC_URL",
        "VERCEL_PROJECT_PRODUCTION_URL",
        "VERCEL_URL",
        "CF_PAGES_URL",
        "DEPLOY_PRIME_URL",
        "REPLIT_DEV_DOMAIN",
        "SPACE_HOST",
        "KOYEB_PUBLIC_DOMAIN",
        "PUBLIC_URL",
        "EXTERNAL_URL",
        "APP_URL",
        "SITE_URL",
        "BASE_URL",
        "DOMAIN",
    ] {
        if let Ok(v) = std::env::var(k) {
            if !v.is_empty() {
                out.push(v);
            }
        }
    }
    if let Ok(v) = std::env::var("FLY_APP_NAME") {
        if !v.is_empty() {
            out.push(format!("{}.fly.dev", v));
        }
    }
    if let Ok(v) = std::env::var("HEROKU_APP_NAME") {
        if !v.is_empty() {
            out.push(format!("{}.herokuapp.com", v));
        }
    }
    if let Ok(v) = std::env::var("PROJECT_DOMAIN") {
        if !v.is_empty() {
            out.push(format!("{}.glitch.me", v));
        }
    }
    out
}
fn add_sentinel_target(targets: &mut Vec<(String, String, u16)>, scheme: &str, host: &str, port: u16) {
    if host.is_empty() || port == 0 {
        return;
    }
    let item = (scheme.to_string(), host.to_string(), port);
    if !targets.contains(&item) {
        targets.push(item);
    }
}
fn js_parse_port(s: &str) -> u16 {
    // JS parseInt：取前导数字；超 u16 的端口该路必失败，按无端口处理
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    match digits.parse::<u32>() {
        Ok(v) if (1..=65535).contains(&v) => v as u16,
        _ => 0,
    }
}
fn add_host_routes(targets: &mut Vec<(String, String, u16)>, raw_in: &str, mux_port: u16) {
    // pxAddHostRoutes：带协议按协议；裸域名 https:443 + http:分配端口；
    // 域名:端口 https:443 + http:该端口；IP http:分配端口（或自带端口）。
    let mut raw = raw_in.trim().to_string();
    if raw.is_empty() {
        return;
    }
    let lower = raw.to_lowercase();
    let mut scheme = "";
    if lower.starts_with("https://") {
        scheme = "https";
        raw = raw[8..].to_string();
    } else if lower.starts_with("http://") {
        scheme = "http";
        raw = raw[7..].to_string();
    }
    raw = raw
        .split('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .to_string();
    let mut host = raw.clone();
    let mut port: u16 = 0;
    if raw.starts_with('[') {
        if let Some(end) = raw.find(']') {
            if end > 0 {
                host = raw[1..end].to_string();
                let rest = &raw[end + 1..];
                if let Some(p) = rest.strip_prefix(':') {
                    port = js_parse_port(p);
                }
            }
        }
    } else if raw.matches(':').count() == 1 {
        let mut it = raw.splitn(2, ':');
        host = it.next().unwrap_or("").to_string();
        port = js_parse_port(it.next().unwrap_or(""));
    }
    host = host.to_lowercase();
    if host.is_empty() || host == "localhost" {
        return;
    }
    let has_alpha = host.chars().any(|c| c.is_ascii_alphabetic());
    if !scheme.is_empty() {
        add_sentinel_target(
            targets,
            scheme,
            &host,
            if port > 0 {
                port
            } else if scheme == "https" {
                443
            } else {
                mux_port
            },
        );
    } else if port > 0 {
        if has_alpha {
            add_sentinel_target(targets, "https", &host, 443);
        }
        add_sentinel_target(targets, "http", &host, port);
    } else if has_alpha {
        add_sentinel_target(targets, "https", &host, 443);
        add_sentinel_target(targets, "http", &host, mux_port);
    } else {
        add_sentinel_target(targets, "http", &host, mux_port);
    }
}
fn add_seen_host_routes(targets: &mut Vec<(String, String, u16)>, seen: &str, mux_port: u16) {
    // pxAddSeenHostRoutes：访问 Host 头记住的域名/IP:端口；内网 IP/localhost 跳过防误判
    let host = seen
        .trim()
        .to_lowercase()
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    let bare = if host.starts_with('[') {
        match host.find(']') {
            Some(end) => host[1..end].to_string(),
            None => return,
        }
    } else {
        host.split(':').next().unwrap_or("").to_string()
    };
    if bare.is_empty() || bare == "localhost" {
        return;
    }
    if !bare.chars().any(|c| c.is_ascii_alphabetic()) && is_private_ipv4(&bare) {
        return;
    }
    add_host_routes(targets, &host, mux_port);
}
fn sentinel_targets(app: &App, public_ip: &str) -> Vec<(String, String, u16)> {
    // pxSentinelTargets：PUBLIC_HOST > 平台环境变量 > 访问 Host 头 > 公网IP:分配端口
    let mut targets: Vec<(String, String, u16)> = Vec::new();
    add_host_routes(&mut targets, &app.cfg.public_host, app.cfg.mux_port);
    for raw in auto_domain_raws() {
        add_host_routes(&mut targets, &raw, app.cfg.mux_port);
    }
    let seen = app.st.lock().unwrap().seen_host.clone();
    add_seen_host_routes(&mut targets, &seen, app.cfg.mux_port);
    if !public_ip.is_empty() && !is_private_ipv4(public_ip) {
        add_sentinel_target(&mut targets, "http", public_ip, app.cfg.mux_port);
    }
    targets
}
async fn sentinel_http_check(
    scheme: &str,
    host: &str,
    port: u16,
    panel_path: &str,
) -> Result<(), String> {
    // 单路检查：200 + 面板关键词（代理面板/节点面板双认）才算可达。
    if scheme == "https" {
        let host_part = if host.contains(':') {
            format!("[{}]", host)
        } else {
            host.to_string()
        };
        let url = format!("{}://{}:{}{}", scheme, host_part, port, panel_path);
        let fut = https_get(&url, 65536);
        return match tokio::time::timeout(Duration::from_secs(8), fut).await {
            Ok(Ok((status, _h, body))) => {
                let text = String::from_utf8_lossy(&body);
                if status == 200 && (text.contains("代理面板") || text.contains("节点面板")) {
                    Ok(())
                } else {
                    Err(format!("HTTP {} 关键词不符", status))
                }
            }
            Ok(Err(e)) => Err(format!("连接失败: {}", e)),
            Err(_) => Err("连接超时".to_string()),
        };
    }
    let target = host.to_string();
    let path = panel_path.to_string();
    let fut = async {
        let mut sock = TcpStream::connect((target.as_str(), port)).await?;
        let host_hdr = if target.contains(':') {
            format!("[{}]:{}", target, port)
        } else {
            format!("{}:{}", target, port)
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
            path, host_hdr
        );
        sock.write_all(req.as_bytes()).await?;
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match sock.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() > 8192 {
                        break;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok::<Vec<u8>, std::io::Error>(buf)
    };
    match tokio::time::timeout(Duration::from_secs(6), fut).await {
        Ok(Ok(buf)) => {
            let text = String::from_utf8_lossy(&buf);
            let status_ok = text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200");
            if status_ok && (text.contains("代理面板") || text.contains("节点面板")) {
                Ok(())
            } else {
                let code = text.split_whitespace().nth(1).unwrap_or("?");
                Err(format!(
                    "HTTP {}{}",
                    code,
                    if text.contains("Bad Gateway") { " (Bad Gateway)" } else { " 关键词不符" }
                ))
            }
        }
        Ok(Err(e)) => Err(format!("连接失败: {}", e)),
        Err(_) => Err("连接超时".to_string()),
    }
}
async fn check_panel_alive(app: &Arc<App>) -> (Option<bool>, String) {
    // pxSentinelCheck：无检查目标返回 None 跳过本轮（不误判可达、也不计数开隧道）；
    // 任一路通即 Some(true)，全不通 Some(false) 且 detail 带每路目标+失败原因。
    let mut host = app.st.lock().unwrap().public_ip.clone();
    if host.is_empty() || is_private_ipv4(&host) {
        let ip = fetch_public_ip().await;
        if !ip.is_empty() {
            app.st.lock().unwrap().public_ip = ip.clone();
            host = ip;
        }
    }
    let targets = sentinel_targets(app, &host);
    if targets.is_empty() {
        return (None, "无 PUBLIC_HOST 且无公网 IP".to_string());
    }
    let mut details: Vec<String> = Vec::new();
    for (scheme, thost, tport) in &targets {
        match sentinel_http_check(scheme, thost, *tport, &app.cfg.panel_path).await {
            Ok(()) => {
                return (
                    Some(true),
                    format!("{}://{}:{}{}", scheme, thost, tport, app.cfg.panel_path),
                )
            }
            Err(e) => details.push(format!(
                "{}://{}:{}{} {}",
                scheme, thost, tport, app.cfg.panel_path, e
            )),
        }
    }
    (Some(false), details.join("; "))
}
fn write_argo_doc(app: &App, stage: &str, ok: bool, detail: &str) {
    let dir = Path::new("node_modules/.cache");
    let _ = std::fs::create_dir_all(dir);
    let is_running = app.st.lock().unwrap().running;
    let node = if is_running {
        node_link(app, None, None)
    } else {
        String::new()
    };
    let st = app.st.lock().unwrap();
    let mut lines = vec![
        format!("===== {} =====", stage),
        format!("time: {}", iso_now()),
        format!("ok: {}", ok),
        format!("panelCheck: {}", detail),
        format!(
            "panel: http://{}:{}{}",
            if st.public_ip.is_empty() { "127.0.0.1" } else { &st.public_ip },
            app.cfg.mux_port,
            app.cfg.panel_path
        ),
    ];
    if !st.tunnel_url.is_empty() {
        lines.push(format!("tunnel: https://{}", st.tunnel_url));
    }
    if st.running {
        lines.push(format!("node: {}", node));
    }
    if !st.tunnel_url.is_empty() {
        lines.push(format!(
            "订阅链接: https://{}/api/pk/subscription",
            st.tunnel_url
        ));
    } else if !st.public_ip.is_empty() {
        lines.push(format!(
            "订阅链接: http://{}:{}/api/pk/subscription",
            st.public_ip, app.cfg.mux_port
        ));
    }
    drop(st);
    let _ = std::fs::write(dir.join("argo-sub.info"), lines.join("\n") + "\n");
}
async fn sentinel_deploy(app: Arc<App>, detail: &str) {
    {
        let mut st = app.st.lock().unwrap();
        st.running = true;
        st.mode = "tunnel".into();
        st.tunnel_pinned = true;
    }
    save_settings(&app);
    write_argo_doc(&app, "panel-down-deploy-start", false, detail);
    match start_tunnel(app.clone()).await {
        Ok(url) => {
            app.log(&format!("哨兵已自动部署临时隧道节点: {}", url));
            write_argo_doc(&app, "panel-down-auto-deploy", true, detail);
        }
        Err(e) => {
            app.log(&format!("哨兵自动部署失败 {}", e));
            write_argo_doc(&app, "panel-down-auto-deploy", false, &format!("{} error: {}", detail, e));
        }
    }
    write_access(&app);
    sentinel_reclaim(app.clone()); // 触发隧道后回收
}
// 内存回收：glibc 调 malloc_trim 把空闲 arena 还 OS；musl 静态版无此符号，
// 大块缓冲靠 musl munmap 归还，小块留在分配器复用。IP 缓存
// （public_ip）保留不回收，避免重复查 IP/UUID 漂移。
fn reclaim_memory(app: &App) {
    {
        let mut st = app.st.lock().unwrap();
        if st.logs.capacity() > 64 {
            st.logs.shrink_to_fit();
        }
        if st.log_throttle.capacity() > 64 {
            st.log_throttle.shrink_to_fit();
        }
    }
    #[cfg(target_env = "gnu")]
    unsafe {
        libc::malloc_trim(0);
    }
}
fn sentinel_reclaim(app: Arc<App>) {
    // 哨兵结束回收 + 延迟 5 秒补一轮（等检查/隧道临时缓冲释放完）
    reclaim_memory(&app);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        reclaim_memory(&app);
    });
}
async fn sentinel_loop(app: Arc<App>) {
    if !app.cfg.sentinel {
        return;
    }
    // 启动后 4 分钟内工作：20 秒首检，之后每 60 秒
    tokio::time::sleep(Duration::from_secs(20)).await;
    let stop_at = std::time::Instant::now() + Duration::from_secs(220);
    let mut fail_streak = 0u32;
    let mut last_ok = true;
    let mut last_deploy: Option<std::time::Instant> = None;
    loop {
        // argo-auto.flag 触发文件
        let flag_running = app.st.lock().unwrap().running;
        if Path::new("node_modules/.cache/argo-auto.flag").exists() && !flag_running {
            app.log("检测到 argo-auto.flag，自动部署临时隧道节点");
            sentinel_deploy(app.clone(), "argo-auto.flag").await;
            last_deploy = Some(std::time::Instant::now());
        }
        let (ok, detail) = check_panel_alive(&app).await;
        if ok.is_none() {
            // 无检查目标：不记日志，下一轮再看
        } else if ok == Some(true) {
            if !last_ok {
                write_argo_doc(&app, "panel-recovered", true, "外网可达");
            }
            last_ok = true;
            fail_streak = 0;
        } else {
            last_ok = false;
            fail_streak += 1;
            if fail_streak < 2 {
                app.log(&format!(
                    "外网访问不了面板({})，下一轮再确认，确认后立即部署",
                    detail
                ));
                write_argo_doc(&app, "panel-down-probe", false, &detail);
            } else {
                let cooled = last_deploy
                    .map(|t| t.elapsed() >= Duration::from_secs(600))
                    .unwrap_or(true);
                if cooled {
                    last_deploy = Some(std::time::Instant::now());
                    app.log(&format!(
                        "外网连续访问不了面板({})，自动部署临时隧道节点",
                        detail
                    ));
                    sentinel_deploy(app.clone(), &detail).await;
                }
            }
        }
        if std::time::Instant::now() >= stop_at {
            break; // 哨兵窗口结束，下方统一回收
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
    sentinel_reclaim(app); // 4 分钟窗口结束回收（可达/已部署都经此）
}

// ---------------- 启动 ----------------
static PRINTED_BLOG: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicU64 = AtomicU64::new(0);
#[tokio::main]
async fn main() {
    STARTED.store(
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        Ordering::SeqCst,
    );
    let cfg = Cfg::load();
    let writable = writable_dir();
    let app = Arc::new(App {
        cfg,
        st: Mutex::new(State {
            running: false,
            typ: "vless".into(),
            mode: "direct".into(),
            tunnel_url: String::new(),
            tunnel_handle: None,
            tunnel_starting: false,
            tunnel_pinned: false,
            uuid: String::new(),
            node_id: String::new(),
            public_ip: String::new(),
            seen_host: String::new(),
            nezha_online: false,
            nezha_uuid: String::new(),
            nz_enabled: true,
            nz_handle: None,
            logs: VecDeque::new(),
            last_log: (String::new(), 0),
            log_throttle: HashMap::new(),
        }),
        writable,
    });
    println!("change this text 1"); // 面板启动完成判定行（照好版本 index）
    let saved = load_settings(&app);
    {
        let mut st = app.st.lock().unwrap();
        if let Some(t) = saved.get("type") {
            if t == "trojan" || t == "vless" {
                st.typ = t.clone();
            }
        }
        if let Some(m) = saved.get("mode") {
            if m == "tunnel" || m == "direct" {
                st.mode = m.clone();
            }
        }
    }
    // 先定哪吒 UUID 再派生代理 UUID，保证重启不变
    let nz_uuid = if app.cfg.nz_server.is_empty() || app.cfg.nz_secret.is_empty() {
        String::new()
    } else {
        resolve_nezha_uuid(&app).await
    };
    {
        let mut st = app.st.lock().unwrap();
        st.nezha_uuid = nz_uuid.clone();
        st.uuid = std::env::var("PROXY_UUID")
            .ok()
            .filter(|v| !v.is_empty())
            .or_else(|| saved.get("uuid").cloned().filter(|v| !v.is_empty()))
            .unwrap_or_else(|| {
                uuid_from_seed(&format!(
                    "proxy:{}",
                    if nz_uuid.is_empty() { "default" } else { &nz_uuid }
                ))
            });
        st.node_id = sha256_hex(&format!("cdnrust:{}", st.uuid))[..16].to_string();
        st.running = app.cfg.proxy_on;
    }
    let ip_empty = app.st.lock().unwrap().public_ip.is_empty();
    if ip_empty {
        let app2 = app.clone();
        tokio::spawn(async move {
            let ip = fetch_public_ip().await;
            if !ip.is_empty() {
                app2.st.lock().unwrap().public_ip = ip;
                write_access(&app2);
            }
            print_blog(&app2, true);
        });
    }
    save_settings(&app);
    // 控制台静默，只打印一行 Blog address（公网 IP:分配端口；没查到等上面回调）
    print_blog(&app, !ip_empty);
    let nz_enabled = !nz_marker_exists(&app);
    app.st.lock().unwrap().nz_enabled = nz_enabled;
    if nz_enabled {
        let app_nz = app.clone();
        let handle = tokio::spawn(async move {
            // nezha_loop 内部会再 resolve 一次 UUID（env/IP 同算法，结果一致）
            nezha_loop(app_nz).await;
        });
        app.st.lock().unwrap().nz_handle = Some(handle);
    } else {
        app.log("哪吒开关为关（标记文件存在），不自动启动");
    }
    // 隧道空闲缓冲回收：每 5 分钟 trim 一次空闲分配器内存（不关隧道、
    // 不清 IP 缓存 public_ip，只回收已释放缓冲的容量）。
    {
        let app_idle = app.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(300)).await;
                reclaim_memory(&app_idle);
            }
        });
    }
    let app_sentinel = app.clone();
    tokio::spawn(async move {
        sentinel_loop(app_sentinel).await;
    });
    let (auto_running, auto_mode) = {
        let st = app.st.lock().unwrap();
        (st.running, st.mode.clone())
    };
    if auto_running && auto_mode == "tunnel" {
        let app2 = app.clone();
        tokio::spawn(async move {
            if let Err(e) = start_tunnel(app2.clone()).await {
                app2.log(&format!("隧道自动启动失败 {}", e));
            }
        });
    }
    mux_server(app).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vvhan_pref_host_is_fixed() {
        assert_eq!(vvhan_pref_host(), "xixi-haha.cname.cf.vvhan.com");
        assert!(PANEL_HTML.contains("xixi-haha.cname.cf.vvhan.com"));
        assert!(!PANEL_HTML.contains("s='pref'"));
    }
}
