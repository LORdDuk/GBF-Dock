use crate::config::{is_asset_host, is_loopback_host, is_self_host_port, join_host_port, split_host_port};
use crate::logging::LogRing;
use base64::Engine;
use bytes::Bytes;
use http::Uri;
use http_body_util::{BodyExt, Empty, Full};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use regex::Regex;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tower_service::Service;
use url::Url;

tokio::task_local! {
    pub static LAN_CLIENT_CTX: bool;
}

pub fn is_lan_client_ctx() -> bool {
    LAN_CLIENT_CTX.try_with(|&v| v).unwrap_or(false)
}

#[derive(Debug, Clone)]
pub struct UpstreamDetection {
    pub proxy: String,
    pub source: String,
    pub alive: bool,
    pub tun: String,
}

#[derive(Clone, Debug)]
pub struct ParsedUpstream {
    pub raw: String,
    pub url: Url,
    pub host_port: String,
}

pub fn normalize_upstream_url(raw: &str) -> Result<Option<ParsedUpstream>, String> {
    let mut s = raw.trim().to_string();
    if s.is_empty() || s.eq_ignore_ascii_case("direct") || s.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    if !s.contains("://") {
        s = format!("http://{}", s);
    }
    let u = Url::parse(&s).map_err(|e| format!("代理地址格式无效：{}", e))?;
    match u.scheme().to_ascii_lowercase().as_str() {
        "http" | "https" | "socks5" | "socks5h" => {}
        other => {
            return Err(format!(
                "不支持的代理协议 {:?}（仅支持 http / https / socks5）",
                other
            ))
        }
    }
    let Some(host) = u.host_str() else {
        return Err("代理地址需要包含主机和端口（例如 127.0.0.1:7890）".to_string());
    };
    let Some(port) = u.port() else {
        return Err("代理地址需要包含主机和端口（例如 127.0.0.1:7890）".to_string());
    };
    let hp = join_host_port(host, &port.to_string());
    Ok(Some(ParsedUpstream {
        raw: u.to_string(),
        url: u,
        host_port: hp,
    }))
}

pub fn extract_upstream_url(server: &str) -> String {
    let s = server.trim();
    if s.is_empty() {
        return String::new();
    }
    if !s.contains('=') {
        return normalize_upstream_url(&format!("http://{}", s))
            .ok()
            .flatten()
            .map(|p| p.raw)
            .unwrap_or_default();
    }
    let mut by_scheme: HashMap<String, String> = HashMap::new();
    for part in s.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let v = v.trim();
            if !v.is_empty() {
                by_scheme.insert(k.trim().to_ascii_lowercase(), v.to_string());
            }
        }
    }
    if let Some(v) = by_scheme.get("http") {
        if let Ok(Some(p)) = normalize_upstream_url(&format!("http://{}", v)) {
            return p.raw;
        }
    }
    if let Some(v) = by_scheme.get("https") {
        if let Ok(Some(p)) = normalize_upstream_url(&format!("http://{}", v)) {
            return p.raw;
        }
    }
    if let Some(v) = by_scheme.get("socks") {
        if let Ok(Some(p)) = normalize_upstream_url(&format!("socks5://{}", v)) {
            return p.raw;
        }
    }
    String::new()
}

pub fn pac_fallback(server: &str) -> String {
    if server.is_empty() {
        return "DIRECT".to_string();
    }
    if !server.contains('=') {
        return format!("PROXY {}; DIRECT", server);
    }
    let mut by_scheme: HashMap<String, String> = HashMap::new();
    for part in server.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let v = v.trim();
            if !v.is_empty() {
                by_scheme.insert(k.trim().to_ascii_lowercase(), v.to_string());
            }
        }
    }
    if let Some(v) = by_scheme.get("https") {
        return format!("PROXY {}; DIRECT", v);
    }
    if let Some(v) = by_scheme.get("http") {
        return format!("PROXY {}; DIRECT", v);
    }
    if let Some(v) = by_scheme.get("socks") {
        return format!("SOCKS5 {}; DIRECT", v);
    }
    "DIRECT".to_string()
}

pub trait AsyncRw: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRw for T {}

pub struct BoxedStream {
    pub inner: Box<dyn AsyncRw>,
    pub alpn_h2: bool,
}

impl AsyncRead for BoxedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

pub struct ClientConn(pub TokioIo<BoxedStream>);

impl hyper::rt::Read for ClientConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for ClientConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }
}

impl Connection for ClientConn {
    fn connected(&self) -> Connected {
        let c = Connected::new();
        if self.0.inner().alpn_h2 {
            c.negotiated_h2()
        } else {
            c
        }
    }
}

pub type BoxErr = Box<dyn std::error::Error + Send + Sync>;

fn check_lan_peer_addr(peer: io::Result<SocketAddr>, target_host: &str) -> io::Result<()> {
    let clean_host = target_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if is_asset_host(&clean_host) {
        return Ok(());
    }
    if let Ok(sa) = peer {
        let ip = sa.ip();
        let blocked = match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            }
        };
        if blocked {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "forbidden LAN target",
            ));
        }
    }
    Ok(())
}

pub async fn dial_upstream_tunnel(
    upstream: Option<&ParsedUpstream>,
    tls_connector: &TlsConnector,
    target_addr: &str,
    target_host: &str,
    lan_client: bool,
) -> Result<Box<dyn AsyncRw>, String> {
    if lan_client && is_loopback_host(target_host) {
        return Err("forbidden LAN target".to_string());
    }

    let Some(up) = upstream else {
        let conn = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(target_addr))
            .await
            .map_err(|_| format!("连接 {} 超时", target_addr))?
            .map_err(|e| format!("连接 {} 失败：{}", target_addr, e))?;
        let _ = conn.set_nodelay(true);
        if lan_client {
            check_lan_peer_addr(conn.peer_addr(), target_host).map_err(|e| e.to_string())?;
        }
        return Ok(Box::new(conn));
    };

    if is_loopback_host(target_host) {
        let conn = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(target_addr))
            .await
            .map_err(|_| format!("连接 {} 超时", target_addr))?
            .map_err(|e| format!("连接 {} 失败：{}", target_addr, e))?;
        let _ = conn.set_nodelay(true);
        return Ok(Box::new(conn));
    }

    let raw = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(&up.host_port))
        .await
        .map_err(|_| format!("连接上游代理 {} 超时", up.host_port))?
        .map_err(|e| format!("连接上游代理 {} 失败：{}", up.host_port, e))?;
    let _ = raw.set_nodelay(true);

    let scheme = up.url.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "http" | "https" => {
            let mut stream: Box<dyn AsyncRw> = if scheme == "https" {
                let up_host = up.url.host_str().unwrap_or_default().to_string();
                let sn = ServerName::try_from(up_host)
                    .map_err(|_| "上游 HTTPS 代理主机名无效".to_string())?;
                let tls = tokio::time::timeout(Duration::from_secs(20), tls_connector.connect(sn, raw))
                    .await
                    .map_err(|_| "上游 HTTPS 代理握手超时".to_string())?
                    .map_err(|e| format!("上游 HTTPS 代理握手失败：{}", e))?;
                Box::new(tls)
            } else {
                Box::new(raw)
            };

            let mut req_str = format!(
                "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: keep-alive\r\n",
                target_addr, target_addr
            );
            if !up.url.username().is_empty() || up.url.password().is_some() {
                let cred_raw = format!(
                    "{}:{}",
                    up.url.username(),
                    up.url.password().unwrap_or_default()
                );
                let b64 = base64::engine::general_purpose::STANDARD.encode(cred_raw.as_bytes());
                req_str.push_str(&format!("Proxy-Authorization: Basic {}\r\n", b64));
            }
            req_str.push_str("\r\n");

            tokio::time::timeout(Duration::from_secs(20), stream.write_all(req_str.as_bytes()))
                .await
                .map_err(|_| "发送 CONNECT 到上游代理超时".to_string())?
                .map_err(|e| format!("发送 CONNECT 到上游代理失败：{}", e))?;

            let mut reader = BufReader::new(stream);
            let mut status_line = String::new();
            tokio::time::timeout(Duration::from_secs(20), async {
                reader.read_line(&mut status_line).await?;
                let mut hdr_line = String::new();
                loop {
                    hdr_line.clear();
                    let n = reader.read_line(&mut hdr_line).await?;
                    if n == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
                        break;
                    }
                }
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(|_| "读取上游代理响应超时".to_string())?
            .map_err(|e| format!("读取上游代理响应失败：{}", e))?;

            let ok = status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200");
            if !ok {
                return Err(format!(
                    "上游代理拒绝连接到 {}：{}",
                    target_addr,
                    status_line.trim()
                ));
            }

            let left = reader.buffer().to_vec();
            let inner = reader.into_inner();
            if left.is_empty() {
                Ok(inner)
            } else {
                Ok(Box::new(PreBufferedStream {
                    prefix: left,
                    pos: 0,
                    inner,
                }))
            }
        }
        "socks5" | "socks5h" => {
            let mut raw = raw;
            tokio::time::timeout(
                Duration::from_secs(20),
                socks5_handshake(
                    &mut raw,
                    up.url.username(),
                    up.url.password(),
                    target_addr,
                ),
            )
            .await
            .map_err(|_| "SOCKS5 上游代理握手超时".to_string())??;
            Ok(Box::new(raw))
        }
        other => Err(format!("不支持的上游代理协议：{}", other)),
    }
}

struct PreBufferedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PreBufferedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PreBufferedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn socks5_handshake(
    conn: &mut TcpStream,
    user: &str,
    pass: Option<&str>,
    target_addr: &str,
) -> Result<(), String> {
    let Some((host, port_str)) = split_host_port(target_addr) else {
        return Err(format!("无效目标地址：{}", target_addr));
    };
    let port_num: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("无效端口：{}", port_str))?;

    let has_auth = !user.is_empty() || pass.is_some();
    let greet: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    conn.write_all(greet).await.map_err(|e| e.to_string())?;
    let mut sel = [0u8; 2];
    conn.read_exact(&mut sel).await.map_err(|e| e.to_string())?;
    if sel[0] != 0x05 {
        return Err("SOCKS5 代理协议版本异常".to_string());
    }
    match sel[1] {
        0x00 => {}
        0x02 => {
            if !has_auth {
                return Err("SOCKS5 代理需要用户名密码".to_string());
            }
            let pw = pass.unwrap_or_default();
            if user.len() > 255 || pw.len() > 255 {
                return Err("SOCKS5 认证信息过长".to_string());
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pw.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user.as_bytes());
            auth.push(pw.len() as u8);
            auth.extend_from_slice(pw.as_bytes());
            conn.write_all(&auth).await.map_err(|e| e.to_string())?;
            let mut aresp = [0u8; 2];
            conn.read_exact(&mut aresp).await.map_err(|e| e.to_string())?;
            if aresp[1] != 0x00 {
                return Err("SOCKS5 用户名或密码认证失败".to_string());
            }
        }
        _ => return Err("SOCKS5 代理拒绝支持的认证方式".to_string()),
    }

    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = host.trim_matches(&['[', ']'][..]).parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if host.len() > 255 {
            return Err("SOCKS5 目标域名过长".to_string());
        }
        req.push(0x03);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port_num.to_be_bytes());
    conn.write_all(&req).await.map_err(|e| e.to_string())?;

    let mut hdr = [0u8; 4];
    conn.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    if hdr[1] != 0x00 {
        return Err(format!("SOCKS5 连接失败（状态码 {}）", hdr[1]));
    }
    let addr_len = match hdr[3] {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            let mut ln = [0u8; 1];
            conn.read_exact(&mut ln).await.map_err(|e| e.to_string())?;
            ln[0] as usize
        }
        _ => return Err("SOCKS5 响应地址类型无效".to_string()),
    };
    let mut tail = vec![0u8; addr_len + 2];
    conn.read_exact(&mut tail).await.map_err(|e| e.to_string())?;
    Ok(())
}

#[allow(deprecated)]
pub fn build_client_tls_config(extra_roots: &[CertificateDer<'static>]) -> Arc<ClientConfig> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra_roots {
        let _ = root_store.add(cert.clone());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe TLS versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
}

#[derive(Clone)]
pub struct UpstreamConnector {
    pub upstream: Arc<RwLock<Option<ParsedUpstream>>>,
    pub tls_connector: TlsConnector,
    pub host_override: Arc<RwLock<Option<SocketAddr>>>,
}

impl UpstreamConnector {
    pub fn new(upstream: Arc<RwLock<Option<ParsedUpstream>>>, tls_cfg: Arc<ClientConfig>) -> Self {
        Self {
            upstream,
            tls_connector: TlsConnector::from(tls_cfg),
            host_override: Arc::new(RwLock::new(None)),
        }
    }

    pub fn with_host_override(
        upstream: Arc<RwLock<Option<ParsedUpstream>>>,
        tls_cfg: Arc<ClientConfig>,
        host_override: Arc<RwLock<Option<SocketAddr>>>,
    ) -> Self {
        Self {
            upstream,
            tls_connector: TlsConnector::from(tls_cfg),
            host_override,
        }
    }
}

impl Service<Uri> for UpstreamConnector {
    type Response = ClientConn;
    type Error = BoxErr;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let upstream_arc = Arc::clone(&self.upstream);
        let tls_connector = self.tls_connector.clone();
        let lan_client = is_lan_client_ctx();
        let override_arc = Arc::clone(&self.host_override);

        Box::pin(async move {
            let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
            let host = uri
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "URI 缺少主机名"))?
                .to_string();
            let clean_host = host.trim_matches(&['[', ']'][..]).to_string();
            let default_port = if scheme == "https" { 443 } else { 80 };
            let port = uri.port_u16().unwrap_or(default_port);
            let target_addr = match *override_arc.read().expect("override lock") {
                Some(sa) if is_asset_host(&clean_host) => sa.to_string(),
                _ => join_host_port(&clean_host, &port.to_string()),
            };

            let cur_up = upstream_arc.read().expect("upstream read").clone();
            let raw_stream = if override_arc.read().expect("override lock").is_some() && is_asset_host(&clean_host) {
                dial_upstream_tunnel(None, &tls_connector, &target_addr, &clean_host, false)
                    .await
                    .map_err(|e| -> BoxErr { Box::new(io::Error::other(e)) })?
            } else {
                dial_upstream_tunnel(
                    cur_up.as_ref(),
                    &tls_connector,
                    &target_addr,
                    &clean_host,
                    lan_client,
                )
                .await
                .map_err(|e| -> BoxErr { Box::new(io::Error::other(e)) })?
            };

            if scheme == "https" {
                let sn = ServerName::try_from(clean_host.clone())
                    .map_err(|_| -> BoxErr { Box::new(io::Error::new(io::ErrorKind::InvalidInput, "无效 TLS 主机名")) })?;
                let tls = tokio::time::timeout(
                    Duration::from_secs(15),
                    tls_connector.connect(sn, raw_stream),
                )
                .await
                .map_err(|_| -> BoxErr { Box::new(io::Error::new(io::ErrorKind::TimedOut, "TLS 握手超时")) })?
                .map_err(|e| -> BoxErr { Box::new(e) })?;
                let alpn_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                Ok(ClientConn(TokioIo::new(BoxedStream {
                    inner: Box::new(tls),
                    alpn_h2,
                })))
            } else {
                Ok(ClientConn(TokioIo::new(BoxedStream {
                    inner: raw_stream,
                    alpn_h2: false,
                })))
            }
        })
    }
}

pub type UpstreamHttpClient = Client<UpstreamConnector, Full<Bytes>>;
pub type ForwardHttpClient = Client<UpstreamConnector, hyper::body::Incoming>;

pub fn new_upstream_clients(
    upstream: Arc<RwLock<Option<ParsedUpstream>>>,
    tls_cfg: Arc<ClientConfig>,
    host_override: Arc<RwLock<Option<SocketAddr>>>,
) -> (UpstreamHttpClient, ForwardHttpClient) {
    let conn = UpstreamConnector::with_host_override(upstream, tls_cfg, host_override);
    let tr = Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(16)
        .build(conn.clone());
    let forward_tr = Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(16)
        .build(conn);
    (tr, forward_tr)
}

#[derive(Clone, Copy)]
pub struct CandidatePort {
    pub port: u16,
    pub name: &'static str,
}

pub const CANDIDATE_PROXY_PORTS: &[CandidatePort] = &[
    CandidatePort { port: 7890, name: "Clash / FlClash" },
    CandidatePort { port: 7897, name: "Clash Verge" },
    CandidatePort { port: 10808, name: "v2rayN" },
    CandidatePort { port: 10809, name: "v2rayN HTTP" },
    CandidatePort { port: 2080, name: "Sing-box / NekoRay" },
    CandidatePort { port: 12334, name: "Hiddify" },
    CandidatePort { port: 1080, name: "Shadowsocks" },
    CandidatePort { port: 7891, name: "Clash SOCKS" },
    CandidatePort { port: 7892, name: "Clash HTTP" },
    CandidatePort { port: 7893, name: "Clash Mixed" },
    CandidatePort { port: 2081, name: "NekoRay HTTP" },
    CandidatePort { port: 2801, name: "Netch" },
    CandidatePort { port: 2802, name: "Netch HTTP" },
    CandidatePort { port: 10800, name: "本地代理" },
    CandidatePort { port: 1081, name: "本地代理" },
    CandidatePort { port: 8099, name: "岛风GO" },
    CandidatePort { port: 8123, name: "ACGP / 本地代理" },
    CandidatePort { port: 8118, name: "Privoxy" },
    CandidatePort { port: 7070, name: "本地 SOCKS" },
];

pub async fn is_tcp_reachable(host_port: &str, timeout: Duration) -> bool {
    if host_port.trim().is_empty() {
        return false;
    }
    matches!(tokio::time::timeout(timeout, TcpStream::connect(host_port)).await, Ok(Ok(_)))
}

pub async fn is_upstream_url_alive(raw_url: &str, timeout: Duration) -> bool {
    let s = raw_url.trim();
    if s.is_empty() {
        return false;
    }
    let Ok(Some(p)) = normalize_upstream_url(s) else {
        return false;
    };
    is_tcp_reachable(&p.host_port, timeout).await
}

async fn new_loopback_probe_target() -> Option<(String, tokio::task::JoinHandle<()>)> {
    let ln = TcpListener::bind("127.0.0.1:0").await.ok()?;
    let addr = ln.local_addr().ok()?.to_string();
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = ln.accept().await {
            drop(stream);
        }
    });
    Some((addr, handle))
}

async fn probe_local_proxy_port(host_port: &str, probe_target: &str) -> Option<&'static str> {
    if !probe_target.is_empty() {
        if let Ok(Ok(mut c)) =
            tokio::time::timeout(Duration::from_millis(120), TcpStream::connect(host_port)).await
        {
            let req = format!(
                "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
                probe_target, probe_target
            );
            let res = tokio::time::timeout(Duration::from_millis(160), async {
                c.write_all(req.as_bytes()).await?;
                let mut br = BufReader::with_capacity(256, c);
                let mut line = String::new();
                br.read_line(&mut line).await?;
                Ok::<String, io::Error>(line)
            })
            .await;
            if let Ok(Ok(line)) = res {
                if line.starts_with("HTTP/1.1 200") || line.starts_with("HTTP/1.0 200") {
                    return Some("http");
                }
            }
        }
    }

    if let Ok(Ok(mut c)) =
        tokio::time::timeout(Duration::from_millis(120), TcpStream::connect(host_port)).await
    {
        let res = tokio::time::timeout(Duration::from_millis(150), async {
            c.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut sel = [0u8; 2];
            c.read_exact(&mut sel).await?;
            Ok::<[u8; 2], io::Error>(sel)
        })
        .await;
        if let Ok(Ok(sel)) = res {
            if sel[0] == 0x05 && sel[1] == 0x00 {
                return Some("socks5");
            }
        }
    }
    None
}

pub async fn scan_local_proxy_ports(
    self_addr: &str,
    extra_ports: &[CandidatePort],
) -> Option<(String, String)> {
    let mut cands = Vec::with_capacity(extra_ports.len() + CANDIDATE_PROXY_PORTS.len());
    cands.extend_from_slice(extra_ports);
    cands.extend_from_slice(CANDIDATE_PROXY_PORTS);
    if cands.is_empty() {
        return None;
    }

    let (probe_target, probe_handle) = new_loopback_probe_target().await.unwrap_or_else(|| {
        (String::new(), tokio::spawn(async {}))
    });
    let mut handles = Vec::with_capacity(cands.len());

    for (idx, cand) in cands.iter().copied().enumerate() {
        let hp = format!("127.0.0.1:{}", cand.port);
        if is_self_host_port(&hp, self_addr) {
            continue;
        }
        let pt = probe_target.clone();
        handles.push(tokio::spawn(async move {
            let scheme = probe_local_proxy_port(&hp, &pt).await?;
            Some((
                idx,
                format!("{}://{}", scheme, hp),
                format!("端口扫描 ({} · {})", cand.name, cand.port),
            ))
        }));
    }

    let mut matched = Vec::new();
    for h in handles {
        if let Ok(Some(item)) = h.await {
            matched.push(item);
        }
    }
    probe_handle.abort();
    matched.sort_by_key(|(idx, _, _)| *idx);
    matched.into_iter().next().map(|(_, p, s)| (p, s))
}

fn pac_proxy_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(PROXY|HTTPS|SOCKS5|SOCKS)\s+([a-z0-9.\[\]:-]+)")
            .expect("valid pacProxyRe")
    })
}

pub async fn extract_upstream_from_pac(
    pac_url: &str,
    self_addr: &str,
    own_pac_url: &str,
) -> Option<String> {
    let pac_url = pac_url.trim();
    if pac_url.is_empty() || pac_url == own_pac_url {
        return None;
    }
    let u = Url::parse(pac_url).ok()?;
    let host = u.host_str()?;
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let port = u.port_or_known_default().unwrap_or(80);
    if is_self_host_port(&join_host_port(host, &port.to_string()), self_addr) {
        return None;
    }

    let tls_cfg = build_client_tls_config(&[]);
    let no_proxy = Arc::new(RwLock::new(None));
    let conn = UpstreamConnector::new(no_proxy, tls_cfg);
    let client: Client<UpstreamConnector, Empty<Bytes>> =
        Client::builder(TokioExecutor::new()).build(conn);
    let uri: Uri = pac_url.parse().ok()?;
    let resp = tokio::time::timeout(Duration::from_millis(400), client.get(uri))
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = tokio::time::timeout(Duration::from_millis(400), resp.into_body().collect())
        .await
        .ok()?
        .ok()?
        .to_bytes();
    let limit = body.len().min(256 * 1024);
    let text = String::from_utf8_lossy(&body[..limit]);
    for cap in pac_proxy_regex().captures_iter(&text) {
        let kind = cap[1].to_ascii_uppercase();
        let hp = cap[2].trim().trim_end_matches(&[';', ','][..]);
        if hp.is_empty() || is_self_host_port(hp, self_addr) {
            continue;
        }
        let raw = if kind == "SOCKS5" || kind == "SOCKS" {
            format!("socks5://{}", hp)
        } else {
            format!("http://{}", hp)
        };
        if let Ok(Some(parsed)) = normalize_upstream_url(&raw) {
            if !is_self_host_port(&parsed.host_port, self_addr)
                && is_tcp_reachable(&parsed.host_port, Duration::from_millis(150)).await
            {
                return Some(parsed.raw);
            }
        }
    }
    None
}

pub async fn extract_upstream_from_env(self_addr: &str) -> Option<(String, String)> {
    for k in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        let Ok(val) = std::env::var(k) else {
            continue;
        };
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        if let Ok(Some(parsed)) = normalize_upstream_url(val) {
            if !is_self_host_port(&parsed.host_port, self_addr)
                && is_tcp_reachable(&parsed.host_port, Duration::from_millis(150)).await
            {
                return Some((parsed.raw, format!("环境变量 ({})", k)));
            }
        }
    }
    None
}

pub async fn detect_upstream(
    self_addr: &str,
    own_pac_url: &str,
    manual_proxy: &str,
    proxy_enabled: bool,
    sys_pac: &str,
    saved_upstream: &str,
    saved_backup_pac: &str,
    prev_auto_proxy: &str,
    extra_ports: &[CandidatePort],
) -> UpstreamDetection {
    let tun = crate::platform::detect_tun_adapter();

    if !manual_proxy.is_empty() && !proxy_enabled {
        let cand = extract_upstream_url(manual_proxy);
        if !cand.is_empty() {
            if let Ok(Some(p)) = normalize_upstream_url(&cand) {
                if !is_self_host_port(&p.host_port, self_addr)
                    && is_tcp_reachable(&p.host_port, Duration::from_millis(150)).await
                {
                    return UpstreamDetection {
                        proxy: p.raw,
                        source: "系统代理".to_string(),
                        alive: true,
                        tun,
                    };
                }
            }
        }
    }

    if !saved_upstream.is_empty() {
        let cand = extract_upstream_url(saved_upstream);
        if !cand.is_empty() {
            if let Ok(Some(p)) = normalize_upstream_url(&cand) {
                if !is_self_host_port(&p.host_port, self_addr)
                    && is_tcp_reachable(&p.host_port, Duration::from_millis(150)).await
                {
                    return UpstreamDetection {
                        proxy: p.raw,
                        source: "原系统代理".to_string(),
                        alive: true,
                        tun,
                    };
                }
            }
        }
    }

    for pac_url in [sys_pac, saved_backup_pac] {
        if let Some(cand) = extract_upstream_from_pac(pac_url, self_addr, own_pac_url).await {
            return UpstreamDetection {
                proxy: cand,
                source: "系统 PAC".to_string(),
                alive: true,
                tun,
            };
        }
    }

    if let Some((cand, src)) = extract_upstream_from_env(self_addr).await {
        return UpstreamDetection {
            proxy: cand,
            source: src,
            alive: true,
            tun,
        };
    }

    if let Some((cand, src)) = scan_local_proxy_ports(self_addr, extra_ports).await {
        return UpstreamDetection {
            proxy: cand,
            source: src,
            alive: true,
            tun,
        };
    }

    let prev = prev_auto_proxy.trim();
    if !prev.is_empty() && prev != crate::config::DEFAULT_UPSTREAM {
        if let Ok(Some(p)) = normalize_upstream_url(prev) {
            if !is_self_host_port(&p.host_port, self_addr) {
                let host = p.url.host_str().unwrap_or_default();
                if is_loopback_host(host) {
                    if let Some((pt, ph)) = new_loopback_probe_target().await {
                        let scheme = probe_local_proxy_port(&p.host_port, &pt).await;
                        ph.abort();
                        if let Some(sc) = scheme {
                            return UpstreamDetection {
                                proxy: format!("{}://{}", sc, p.host_port),
                                source: "上次可用节点".to_string(),
                                alive: true,
                                tun,
                            };
                        }
                    }
                } else if is_tcp_reachable(&p.host_port, Duration::from_millis(150)).await {
                    return UpstreamDetection {
                        proxy: p.raw,
                        source: "上次可用节点".to_string(),
                        alive: true,
                        tun,
                    };
                }
            }
        }
    }

    if !tun.is_empty() {
        return UpstreamDetection {
            proxy: String::new(),
            source: format!("TUN / 加速器通道 ({})", tun),
            alive: false,
            tun,
        };
    }

    UpstreamDetection {
        proxy: String::new(),
        source: "直连（未检测到本地代理）".to_string(),
        alive: false,
        tun: String::new(),
    }
}

pub fn format_auto_detect_message(det: &UpstreamDetection) -> String {
    if !det.proxy.is_empty() {
        format!("已自动连接上游代理：{}（来源：{}）", det.proxy, det.source)
    } else if !det.tun.is_empty() {
        format!(
            "未检测到本地代理端口，已切换为直连（检测到加速器 / TUN 网卡：{}）",
            det.tun
        )
    } else {
        "未检测到本地代理端口，已切换为直连回源模式。".to_string()
    }
}

pub async fn ping_cdn_latency(
    tr: &UpstreamHttpClient,
    logs: &LogRing,
    target_url: &str,
    upstream_label: &str,
) -> Result<(i64, String), String> {
    let uri: Uri = target_url
        .parse()
        .map_err(|e| format!("测速地址无效：{}", e))?;
    let start = std::time::Instant::now();
    let req = http::Request::builder()
        .method(http::Method::HEAD)
        .uri(uri)
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("构造测速请求失败：{}", e))?;
    let resp = tokio::time::timeout(Duration::from_secs(6), tr.request(req))
        .await
        .map_err(|_| format!("测速失败（{}）：请求超时 (>6s)", upstream_label))?
        .map_err(|e| {
            let msg = format!("测速失败（{}）：{}", upstream_label, e);
            logs.log_line(&msg);
            msg
        })?;
    let ms = start.elapsed().as_millis().max(1) as i64;
    let status = resp.status().as_u16();
    Ok((
        ms,
        format!(
            "连通测速完成：{} ms（HTTP {} · 出口：{}）",
            ms, status, upstream_label
        ),
    ))
}
