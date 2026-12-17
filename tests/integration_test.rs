use bytes::Bytes;
use gbf_dock::api::{serve_admin_connection, AppState, SysState};
use gbf_dock::cache::cache_path;
use gbf_dock::config::{
    ask_running_instance_to_show, bind_listeners_with_fallback, BindOutcome, CSRF_HEADER_NAME,
};
use gbf_dock::logging::LogRing;
use gbf_dock::proxy::{serve_data_connection, ProxyState};
use gbf_dock::upstream::{BoxedStream, ClientConn};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tower_service::Service;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "gbf-dock-it-{}-{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[derive(Clone)]
struct ViaProxyHttpsConnector {
    proxy_addr: SocketAddr,
    tls: TlsConnector,
}

impl Service<http::Uri> for ViaProxyHttpsConnector {
    type Response = ClientConn;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let proxy_addr = self.proxy_addr;
        let tls = self.tls.clone();
        Box::pin(async move {
            let host = uri.host().unwrap().to_string();
            let port = uri.port_u16().unwrap_or(443);
            let mut tcp = TcpStream::connect(proxy_addr).await?;
            let connect_req = format!("CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n\r\n", host, port, host, port);
            tcp.write_all(connect_req.as_bytes()).await?;
            let mut buf = vec![0u8; 512];
            let mut n = 0;
            loop {
                let k = tcp.read(&mut buf[n..]).await?;
                if k == 0 {
                    return Err("EOF during CONNECT".into());
                }
                n += k;
                if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&buf[..n]);
            if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
                return Err(format!("CONNECT failed: {}", head).into());
            }
            let sn = ServerName::try_from(host)?;
            let tls_stream = tls.connect(sn, tcp).await?;
            Ok(ClientConn(TokioIo::new(BoxedStream {
                inner: Box::new(tls_stream),
                alpn_h2: false,
            })))
        })
    }
}

struct MockUpstreamServer {
    addr: SocketAddr,
    ca_der: CertificateDer<'static>,
    hits: Arc<AtomicUsize>,
}

#[allow(deprecated)]
async fn start_mock_https_cdn(san_hosts: &[&str]) -> MockUpstreamServer {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Mock Test CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    let ca_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());

    let sans: Vec<String> = san_hosts.iter().map(|s| (*s).to_string()).collect();
    let mut leaf_params = CertificateParams::new(sans).unwrap();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, san_hosts.first().copied().unwrap_or("localhost"));
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_kp, &ca_cert, &ca_kp).unwrap();
    let leaf_der = CertificateDer::from(leaf_cert.der().to_vec());
    let leaf_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_kp.serialize_der()));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let srv_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], leaf_key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);

    tokio::spawn(async move {
        let png_bytes: &'static [u8] = b"\x89PNG\r\n\x1a\n0123456789ABCDEF";
        let jpeg_bytes: &'static [u8] = b"\xFF\xD8\xFF\xE0JFIF-FAKE-DATA";
        while let Ok((tcp, _)) = ln.accept().await {
            let acc = acceptor.clone();
            let h = Arc::clone(&hits_c);
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else { return; };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let h2 = Arc::clone(&h);
                    async move {
                        h2.fetch_add(1, Ordering::Relaxed);
                        let path = req.uri().path().to_string();
                        if path == "/assets_en/img/sp/hdr_check.png" {
                            let ok_hdr = req
                                .headers()
                                .get("x-test-client")
                                .and_then(|v| v.to_str().ok())
                                == Some("gbf");
                            let no_range = req.headers().get("range").is_none();
                            if !ok_hdr || !no_range {
                                return Ok::<_, hyper::Error>(
                                    http::Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from_static(b"bad headers")))
                                        .unwrap(),
                                );
                            }
                        }
                        if path == "/assets_en/img/sp/slow.png" {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                        }
                        if path == "/assets_en/img/bad_html.png" {
                            return Ok::<_, hyper::Error>(
                                http::Response::builder()
                                    .status(StatusCode::OK)
                                    .header("Content-Type", "text/html")
                                    .body(Full::new(Bytes::from_static(b"<html>404</html>")))
                                    .unwrap(),
                            );
                        }
                        if path == "/assets_en/img/jpeg_as_png.png" {
                            return Ok(http::Response::builder()
                                .status(StatusCode::OK)
                                .header("Content-Type", "image/jpeg")
                                .header("Content-Length", jpeg_bytes.len().to_string())
                                .body(Full::new(Bytes::from_static(jpeg_bytes)))
                                .unwrap());
                        }
                        Ok(http::Response::builder()
                            .status(StatusCode::OK)
                            .header("Content-Type", "image/png")
                            .header("Etag", "\"png-v1\"")
                            .header("Content-Length", png_bytes.len().to_string())
                            .body(Full::new(Bytes::from_static(png_bytes)))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    MockUpstreamServer {
        addr,
        ca_der,
        hits,
    }
}

#[tokio::test]
#[allow(deprecated)]
async fn test_end_to_end_mitm_cache_coalesce_range_and_check() {
    let dir = temp_dir("e2e");
    let cdn_host = "prd-game-a1-granbluefantasy.akamaized.net";
    let upstream_srv = start_mock_https_cdn(&[cdn_host]).await;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = ln.local_addr().unwrap();

    let logs = Arc::new(LogRing::new(false));
    let p = ProxyState::new(
        dir.clone(),
        dir.join("certs"),
        proxy_addr.to_string(),
        Duration::from_secs(3600),
        Arc::clone(&logs),
        vec![upstream_srv.ca_der.clone()],
    )
    .unwrap();
    p.set_test_upstream_addr(upstream_srv.addr);
    let p_srv = Arc::clone(&p);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = ln.accept().await {
            let p_c = Arc::clone(&p_srv);
            tokio::spawn(async move {
                serve_data_connection(p_c, stream, remote).await;
            });
        }
    });

    // Trust GBF-Dock CA on our test HTTP client
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(p.ca.ca_der.clone())).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cli_tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ViaProxyHttpsConnector {
        proxy_addr,
        tls: TlsConnector::from(Arc::new(cli_tls)),
    };
    let client: Client<ViaProxyHttpsConnector, Empty<Bytes>> =
        Client::builder(TokioExecutor::new()).build(conn);

    // 1. /__gbf-dock-check
    let chk_uri: http::Uri = format!("https://{}/__gbf-dock-check?t=1", cdn_host)
        .parse()
        .unwrap();
    let chk_resp = client.get(chk_uri).await.unwrap();
    assert_eq!(chk_resp.status(), StatusCode::OK);
    let chk_body = String::from_utf8(chk_resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(chk_body.contains("检测通过"));
    assert!(p.checked_at.load(Ordering::Relaxed) > 0);

    // 2. Miss -> stores in disk & RAM (real port 443 MITM!)
    let target_url = format!("https://{}/assets_en/img/sp/a.png?v=1", cdn_host);
    let uri: http::Uri = target_url.parse().unwrap();

    // 2. Miss -> stores in disk & RAM
    let r1 = client.get(uri.clone()).await.unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let b1 = r1.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b1[..8], b"\x89PNG\r\n\x1a\n");
    assert_eq!(upstream_srv.hits.load(Ordering::Relaxed), 1);

    // Yield briefly for background stream store finalization
    tokio::time::sleep(Duration::from_millis(60)).await;

    // 3. RAM cache hit (no extra upstream hit)
    let r2 = client.get(uri.clone()).await.unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let b2 = r2.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(b2, b1);
    assert_eq!(upstream_srv.hits.load(Ordering::Relaxed), 1);
    assert!(p.ram_hits.load(Ordering::Relaxed) >= 1);

    // 4. 304 Not Modified via If-None-Match
    let req_304 = Request::builder()
        .uri(uri.clone())
        .header("If-None-Match", "\"png-v1\"")
        .body(Empty::new())
        .unwrap();
    let r3 = client.request(req_304).await.unwrap();
    assert_eq!(r3.status(), StatusCode::NOT_MODIFIED);
    assert!(p.hits_304.load(Ordering::Relaxed) >= 1);

    // 5. Partial Content Range
    let req_rng = Request::builder()
        .uri(uri)
        .header("Range", "bytes=0-3")
        .body(Empty::new())
        .unwrap();
    let r4 = client.request(req_rng).await.unwrap();
    assert_eq!(r4.status(), StatusCode::PARTIAL_CONTENT);
    let b4 = r4.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b4[..], b"\x89PNG");

    // 6. Concurrent request coalescing on slow uncached file
    let slow_uri: http::Uri = format!("https://{}/assets_en/img/sp/slow.png", cdn_host)
        .parse()
        .unwrap();
    let before_hits = upstream_srv.hits.load(Ordering::Relaxed);
    let mut futs = Vec::new();
    for _ in 0..6 {
        let c = client.clone();
        let u = slow_uri.clone();
        futs.push(tokio::spawn(async move {
            let resp = c.get(u).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.into_body().collect().await.unwrap().to_bytes()
        }));
    }
    for f in futs {
        let got = f.await.unwrap();
        assert_eq!(&got[..8], b"\x89PNG\r\n\x1a\n");
    }
    assert_eq!(upstream_srv.hits.load(Ordering::Relaxed) - before_hits, 1);
    assert!(p.merged.load(Ordering::Relaxed) >= 5);

    // 7. Reject HTML error page on .png (do not cache)
    let html_uri: http::Uri = format!("https://{}/assets_en/img/bad_html.png", cdn_host)
        .parse()
        .unwrap();
    let r_bad = client.get(html_uri).await.unwrap();
    assert_eq!(r_bad.status(), StatusCode::OK);
    let b_bad = r_bad.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b_bad[..], b"<html>404</html>");
    assert!(p.passthrough.load(Ordering::Relaxed) >= 1);

    // 8. Accept JPEG magic at .png URL
    let jpg_uri: http::Uri = format!("https://{}/assets_en/img/jpeg_as_png.png", cdn_host)
        .parse()
        .unwrap();
    let hits_before_jpg = upstream_srv.hits.load(Ordering::Relaxed);
    let r_j1 = client.get(jpg_uri.clone()).await.unwrap();
    assert_eq!(r_j1.status(), StatusCode::OK);
    let _ = r_j1.into_body().collect().await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let r_j2 = client.get(jpg_uri).await.unwrap();
    assert_eq!(r_j2.status(), StatusCode::OK);
    let _ = r_j2.into_body().collect().await.unwrap();
    assert_eq!(upstream_srv.hits.load(Ordering::Relaxed) - hits_before_jpg, 1);

    // 9. Open-range stream-through (`Range: bytes=0-`) + header forwarding check
    let hdr_uri: http::Uri = format!("https://{}/assets_en/img/sp/hdr_check.png", cdn_host)
        .parse()
        .unwrap();
    let hits_before_hdr = upstream_srv.hits.load(Ordering::Relaxed);
    let req_hdr_check = Request::builder()
        .uri(hdr_uri.clone())
        .header("Range", "bytes=0-")
        .header("X-Test-Client", "gbf")
        .body(Empty::new())
        .unwrap();
    let r_hdr = client.request(req_hdr_check).await.unwrap();
    assert_eq!(r_hdr.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        r_hdr
            .headers()
            .get("content-range")
            .and_then(|v| v.to_str().ok()),
        Some("bytes 0-23/24")
    );
    let b_hdr = r_hdr.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&b_hdr[..8], b"\x89PNG\r\n\x1a\n");
    tokio::time::sleep(Duration::from_millis(60)).await;
    let r_hdr_cached = client.get(hdr_uri).await.unwrap();
    assert_eq!(r_hdr_cached.status(), StatusCode::OK);
    let _ = r_hdr_cached.into_body().collect().await.unwrap();
    assert_eq!(upstream_srv.hits.load(Ordering::Relaxed) - hits_before_hdr, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_admin_api_access_mode_and_csrf_and_activity() {
    let dir = temp_dir("admin");
    let logs = Arc::new(LogRing::new(false));
    let ln_data = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = ln_data.local_addr().unwrap();
    let ln_adm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adm_addr = ln_adm.local_addr().unwrap();

    let p = ProxyState::new(
        dir.clone(),
        dir.join("certs"),
        data_addr.to_string(),
        Duration::from_secs(3600),
        Arc::clone(&logs),
        Vec::new(),
    )
    .unwrap();
    let app_arc = AppState::new(Arc::clone(&p), Arc::clone(&logs), adm_addr.to_string());
    // Override sys state so test doesn't read/modify Windows registry/proxy
    app_arc.set_sys_override(|| SysState::default());

    let app_srv = Arc::clone(&app_arc);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = ln_adm.accept().await {
            let a = Arc::clone(&app_srv);
            tokio::spawn(async move {
                serve_admin_connection(a, stream, remote).await;
            });
        }
    });

    p.events.add("ram", "image", "/assets_en/img/a.png", 1234);

    let http_client: Client<_, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    // 1. GET / serves ui.html
    let root_resp = http_client
        .get(format!("http://{}/", adm_addr).parse().unwrap())
        .await
        .unwrap();
    assert_eq!(root_resp.status(), StatusCode::OK);
    let html_body = String::from_utf8(root_resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(html_body.contains("GBF-Dock"));

    // 2. GET /api/status returns valid JSON + events
    let st_resp = http_client
        .get(format!("http://{}/api/status", adm_addr).parse().unwrap())
        .await
        .unwrap();
    assert_eq!(st_resp.status(), StatusCode::OK);
    let st_json: serde_json::Value =
        serde_json::from_slice(&st_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(st_json["version"], "1.2.2");
    assert_eq!(st_json["accessMode"], "isolated");
    assert_eq!(st_json["events"].as_array().unwrap().len(), 1);
    assert_eq!(st_json["events"][0]["kind"], "ram");

    // 3. POST without CSRF header rejected with 403
    let req_no_csrf = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/set-access-mode", adm_addr))
        .body(Full::new(Bytes::from(r#"{"mode":"system"}"#)))
        .unwrap();
    let resp_403 = http_client.request(req_no_csrf).await.unwrap();
    assert_eq!(resp_403.status(), StatusCode::FORBIDDEN);

    // 4. POST with X-GBF-Dock: 1 switches mode
    let req_ok = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/set-access-mode", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::from(r#"{"mode":"system"}"#)))
        .unwrap();
    let resp_200 = http_client.request(req_ok).await.unwrap();
    assert_eq!(resp_200.status(), StatusCode::OK);
    let out_json: serde_json::Value =
        serde_json::from_slice(&resp_200.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(out_json["accessMode"], "system");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_lan_ssrf_blocked() {
    let dir = temp_dir("ssrf");
    let logs = Arc::new(LogRing::new(false));
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = ln.local_addr().unwrap();
    let p = ProxyState::new(
        dir.clone(),
        dir.join("certs"),
        proxy_addr.to_string(),
        Duration::from_secs(3600),
        logs,
        Vec::new(),
    )
    .unwrap();
    // Simulate LAN enabled + admin addr check
    p.allow_lan.store(true, Ordering::Relaxed);
    p.set_admin_addr("127.0.0.1:18766");
    assert!(p.is_forbidden_lan_target("127.0.0.1", "18766"));
    assert!(p.is_forbidden_lan_target("localhost", "80"));
    assert!(p.is_forbidden_lan_target("0177.0.0.1", "80"));
    assert!(p.is_forbidden_lan_target("2130706433", "80"));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(deprecated)]
async fn test_dead_shard_fallback() {
    let dir = temp_dir("fallback");
    let main_host = "prd-game-a-granbluefantasy.akamaized.net";
    let dead_host = "prd-game-a5-granbluefantasy.akamaized.net";
    let upstream_srv = start_mock_https_cdn(&[main_host]).await;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = ln.local_addr().unwrap();

    let logs = Arc::new(LogRing::new(false));
    let p = ProxyState::new(
        dir.clone(),
        dir.join("certs"),
        proxy_addr.to_string(),
        Duration::from_secs(3600),
        Arc::clone(&logs),
        vec![upstream_srv.ca_der.clone()],
    )
    .unwrap();
    p.set_test_upstream_addr(upstream_srv.addr);
    let p_srv = Arc::clone(&p);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = ln.accept().await {
            let p_c = Arc::clone(&p_srv);
            tokio::spawn(async move {
                serve_data_connection(p_c, stream, remote).await;
            });
        }
    });

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(p.ca.ca_der.clone())).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cli_tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let conn = ViaProxyHttpsConnector {
        proxy_addr,
        tls: TlsConnector::from(Arc::new(cli_tls)),
    };
    let client: Client<ViaProxyHttpsConnector, Empty<Bytes>> =
        Client::builder(TokioExecutor::new()).build(conn);

    let dead_uri: http::Uri = format!("https://{}/assets_en/img/sp/fallback.png", dead_host)
        .parse()
        .unwrap();
    let resp = client.get(dead_uri).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..8], b"\x89PNG\r\n\x1a\n");

    let snap = p.logs.snapshot();
    assert!(
        snap.iter().any(|l| l.contains("自动回退主域名") && l.contains(main_host)),
        "expected fallback log, got: {:?}",
        snap
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_non_cdn_connect_passthrough() {
    let dir = temp_dir("passthrough");
    let logs = Arc::new(LogRing::new(false));
    let ln_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = ln_proxy.local_addr().unwrap();

    let ln_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = ln_echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = ln_echo.accept().await {
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf).await {
                if n > 0 {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        }
    });

    let p = ProxyState::new(
        dir.clone(),
        dir.join("certs"),
        proxy_addr.to_string(),
        Duration::from_secs(3600),
        logs,
        Vec::new(),
    )
    .unwrap();
    let p_srv = Arc::clone(&p);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = ln_proxy.accept().await {
            let p_c = Arc::clone(&p_srv);
            tokio::spawn(async move {
                serve_data_connection(p_c, stream, remote).await;
            });
        }
    });

    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo_port, echo_port
    );
    tcp.write_all(connect_req.as_bytes()).await.unwrap();
    let mut head_buf = vec![0u8; 512];
    let mut n = 0;
    loop {
        let k = tcp.read(&mut head_buf[n..]).await.unwrap();
        assert!(k > 0);
        n += k;
        if let Some(pos) = head_buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&head_buf[..pos]);
            assert!(
                head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200"),
                "unexpected CONNECT status: {}",
                head
            );
            let leftover = &head_buf[pos + 4..n];
            let payload = b"ping-passthrough";
            tcp.write_all(payload).await.unwrap();
            let mut echo_out = leftover.to_vec();
            while echo_out.len() < payload.len() {
                let m = tcp.read_buf(&mut echo_out).await.unwrap();
                assert!(m > 0);
            }
            assert_eq!(&echo_out[..payload.len()], payload);
            break;
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_port_auto_fallback_when_occupied() {
    let mut blocker = None;
    let mut blocked_port = 0u16;
    for _ in 0..8 {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = ln.local_addr().unwrap().port();
        if p < 65500 {
            blocked_port = p;
            blocker = Some(ln);
            break;
        }
    }
    let _blocker = blocker.expect("ephemeral port below 65500");
    let req_data = format!("127.0.0.1:{}", blocked_port);

    let out = bind_listeners_with_fallback(&req_data, "", true, true, None, |_| false)
        .await
        .unwrap();
    let BindOutcome::Bound(b) = out else {
        panic!("expected BindOutcome::Bound");
    };
    assert!(b.fell_back);
    assert_ne!(b.data_addr, req_data);
    assert!(b.admin_ln.is_some());
    drop(b);

    // Explicit -addr and -admin-addr must NOT silently fall back
    let req_admin = format!("127.0.0.1:{}", blocked_port + 1);
    let explicit_res =
        bind_listeners_with_fallback(&req_data, &req_admin, false, false, None, |_| false).await;
    assert!(explicit_res.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_single_instance_wakeup_via_recorded_admin() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = ln.local_addr().unwrap();
    let saw_show = Arc::new(AtomicUsize::new(0));
    let saw_show_c = Arc::clone(&saw_show);

    let srv = tokio::spawn(async move {
        let (mut sock, _) = ln.accept().await.unwrap();
        let mut buf = vec![0u8; 1024];
        let mut n = 0;
        loop {
            let k = sock.read(&mut buf[n..]).await.unwrap();
            if k == 0 {
                break;
            }
            n += k;
            if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let req_str = String::from_utf8_lossy(&buf[..n]);
        if req_str.starts_with("POST /api/show ") && req_str.contains("X-GBF-Dock: 1") {
            saw_show_c.fetch_add(1, Ordering::Relaxed);
        }
        let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"message\":\"\"}";
        sock.write_all(resp.as_bytes()).await.unwrap();
    });

    let outcome = bind_listeners_with_fallback(
        "127.0.0.1:8765",
        "",
        true,
        true,
        Some(&mock_addr.to_string()),
        ask_running_instance_to_show,
    )
    .await
    .unwrap();
    assert!(matches!(outcome, BindOutcome::WokeExisting));
    srv.await.unwrap();
    assert_eq!(saw_show.load(Ordering::Relaxed), 1);

    // Non-GBF-Dock plain HTTP 200 server must NOT be mistaken for GBF-Dock
    let plain_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain_ln.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = plain_ln.accept().await {
            let mut b = [0u8; 512];
            let _ = s.read(&mut b).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
                .await;
        }
    });
    let plain_str = plain_addr.to_string();
    let woke_plain = tokio::task::spawn_blocking(move || ask_running_instance_to_show(&plain_str))
        .await
        .unwrap();
    assert!(!woke_plain);
}

#[tokio::test]
async fn test_lan_sharing_toggle_and_mobile_guide() {
    let dir = temp_dir("lan_toggle");
    let logs = Arc::new(LogRing::new(false));
    let ln_data = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = ln_data.local_addr().unwrap();
    let ln_adm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adm_addr = ln_adm.local_addr().unwrap();

    let p = ProxyState::new(
        dir.clone(),
        dir.join("certs"),
        data_addr.to_string(),
        Duration::from_secs(3600),
        Arc::clone(&logs),
        Vec::new(),
    )
    .unwrap();
    let app = AppState::new(Arc::clone(&p), Arc::clone(&logs), adm_addr.to_string());
    app.set_sys_override(|| SysState::default());
    app.attach_data_listener(ln_data, data_addr.to_string()).await;

    let app_srv = Arc::clone(&app);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = ln_adm.accept().await {
            let a = Arc::clone(&app_srv);
            tokio::spawn(async move {
                serve_admin_connection(a, stream, remote).await;
            });
        }
    });

    let http_client: Client<_, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    let req_on = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/lan-on", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp_on = http_client.request(req_on).await.unwrap();
    assert_eq!(resp_on.status(), StatusCode::OK);
    let body_on: serde_json::Value =
        serde_json::from_slice(&resp_on.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(
        body_on.get("error").is_none(),
        "lan-on returned error: {:?}",
        body_on
    );
    assert!(app.p.allow_lan.load(Ordering::Relaxed));

    // Simulated LAN client gets mobile setup guide on / and LAN IP + DIRECT fallback on /proxy.pac
    let lan_remote: SocketAddr = "192.168.1.50:54321".parse().unwrap();
    let lan_host = format!("192.168.3.24:{}", data_addr.port());
    let guide_resp = app.dispatch_local_http(&Method::GET, "/", &lan_host, lan_remote);
    assert_eq!(guide_resp.status(), StatusCode::OK);
    let guide_html =
        String::from_utf8(guide_resp.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
    assert!(guide_html.contains("GBF-Dock 移动端接入向导"));
    assert!(guide_html.contains("/ca.crt"));
    assert!(guide_html.contains("/proxy.pac"));

    let pac_resp = app.dispatch_local_http(&Method::GET, "/proxy.pac", &lan_host, lan_remote);
    assert_eq!(pac_resp.status(), StatusCode::OK);
    let pac_body =
        String::from_utf8(pac_resp.into_body().collect().await.unwrap().to_bytes().to_vec())
            .unwrap();
    assert!(pac_body.contains(&lan_host));
    assert!(pac_body.contains("return \"DIRECT\""));

    let req_off = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/lan-off", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp_off = http_client.request(req_off).await.unwrap();
    assert_eq!(resp_off.status(), StatusCode::OK);
    assert!(!app.p.allow_lan.load(Ordering::Relaxed));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_old_cache_detect_preview_merge_and_cancel() {
    let dir = temp_dir("cache_import");
    let app_dir = dir.join("current-dock");
    let logs = Arc::new(LogRing::new(false));
    let ln_data = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = ln_data.local_addr().unwrap();
    let ln_adm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adm_addr = ln_adm.local_addr().unwrap();

    let p = ProxyState::new(
        app_dir.clone(),
        app_dir.join("certs"),
        data_addr.to_string(),
        Duration::from_secs(3600),
        Arc::clone(&logs),
        Vec::new(),
    )
    .unwrap();
    let app = AppState::new(Arc::clone(&p), Arc::clone(&logs), adm_addr.to_string());
    app.set_sys_override(|| SysState::default());

    let app_srv = Arc::clone(&app);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = ln_adm.accept().await {
            let a = Arc::clone(&app_srv);
            tokio::spawn(async move {
                serve_admin_connection(a, stream, remote).await;
            });
        }
    });

    // Old native cache dir (sibling under `dir` named `gbf-old` so detect_old finds it too)
    let old_native = dir.join("gbf-old");
    let valid_url = "https://prd-game-a1-granbluefantasy.akamaized.net/assets_en/img/sp/imp_valid.png";
    let valid_dst = cache_path(&old_native, valid_url);
    fs::create_dir_all(valid_dst.parent().unwrap()).unwrap();
    let mut valid_file = Vec::new();
    valid_file.extend_from_slice(
        format!(
            "{{\"url\":\"{}\",\"header\":{{\"Content-Type\":[\"image/png\"]}}}}\n",
            valid_url
        )
        .as_bytes(),
    );
    valid_file.extend_from_slice(b"\x89PNG\r\n\x1a\n0123456789ABCDEF");
    fs::write(&valid_dst, valid_file).unwrap();

    let bad_url = "https://prd-game-a1-granbluefantasy.akamaized.net/assets_en/img/sp/imp_bad.png";
    let bad_dst = cache_path(&old_native, bad_url);
    fs::create_dir_all(bad_dst.parent().unwrap()).unwrap();
    let mut bad_file = Vec::new();
    bad_file.extend_from_slice(
        format!(
            "{{\"url\":\"{}\",\"header\":{{\"Content-Type\":[\"text/html\"]}}}}\n",
            bad_url
        )
        .as_bytes(),
    );
    bad_file.extend_from_slice(b"<html>bad</html>");
    fs::write(&bad_dst, bad_file).unwrap();

    // Raw CDN directory
    let raw_dir = dir.join("raw-cdn");
    let raw_png = raw_dir.join("prd-game-a1-granbluefantasy.akamaized.net/assets_en/img/sp/raw.png");
    fs::create_dir_all(raw_png.parent().unwrap()).unwrap();
    fs::write(&raw_png, b"\x89PNG\r\n\x1a\nRAWDATA12345678").unwrap();

    let http_client: Client<_, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    // 1. Preview raw CDN dir
    let prev_body = serde_json::json!({
        "path": raw_dir.to_string_lossy(),
        "strategy": "newer"
    })
    .to_string();
    let req_prev = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/cache-import-preview", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::from(prev_body)))
        .unwrap();
    let resp_prev = http_client.request(req_prev).await.unwrap();
    assert_eq!(resp_prev.status(), StatusCode::OK);
    let prev_json: serde_json::Value =
        serde_json::from_slice(&resp_prev.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(prev_json["validFiles"], 1);
    assert_eq!(prev_json["newFiles"], 1);
    assert!(prev_json["format"].as_str().unwrap().contains("原始 CDN"));

    // 2. Sync merge of native dir
    let merge_sync_body = serde_json::json!({
        "path": old_native.to_string_lossy(),
        "strategy": "newer",
        "async": false
    })
    .to_string();
    let req_sync = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/cache-import-merge", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::from(merge_sync_body)))
        .unwrap();
    let resp_sync = http_client.request(req_sync).await.unwrap();
    assert_eq!(resp_sync.status(), StatusCode::OK);
    let sync_json: serde_json::Value =
        serde_json::from_slice(&resp_sync.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(sync_json["added"], 1);
    assert_eq!(sync_json["invalid"], 1);

    // 3. Async merge of raw CDN dir + poll progress
    let merge_async_body = serde_json::json!({
        "path": raw_dir.to_string_lossy(),
        "strategy": "newer",
        "async": true
    })
    .to_string();
    let req_async = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/cache-import-merge", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::from(merge_async_body)))
        .unwrap();
    let resp_async = http_client.request(req_async).await.unwrap();
    let async_json: serde_json::Value =
        serde_json::from_slice(&resp_async.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(async_json["started"], true);

    let mut done_json = serde_json::Value::Null;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let pr = http_client
            .get(
                format!("http://{}/api/cache-import-progress", adm_addr)
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        let pj: serde_json::Value =
            serde_json::from_slice(&pr.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert!(pj.get("phase2Pending").is_none());
        if pj["done"] == true {
            done_json = pj;
            break;
        }
    }
    assert_eq!(done_json["done"], true);
    assert_eq!(done_json["added"], 1);

    // 4. Detect old + cancel endpoint sanity
    let det_resp = http_client
        .get(
            format!("http://{}/api/cache-detect-old", adm_addr)
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(det_resp.status(), StatusCode::OK);
    let det_json: serde_json::Value =
        serde_json::from_slice(&det_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(det_json["candidates"].is_array());
    assert!(det_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["validFiles"] == 1));

    let req_cancel = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/cache-import-cancel", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let cancel_resp = http_client.request(req_cancel).await.unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(deprecated)]
async fn test_full_6_dimension_health_check() {
    let dir = temp_dir("health6");
    let main_host = "prd-game-a-granbluefantasy.akamaized.net";
    let upstream_srv = start_mock_https_cdn(&[main_host]).await;

    let logs = Arc::new(LogRing::new(false));
    let ln_data = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = ln_data.local_addr().unwrap();
    let ln_adm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adm_addr = ln_adm.local_addr().unwrap();

    let p = ProxyState::new(
        dir.clone(),
        dir.join("certs"),
        data_addr.to_string(),
        Duration::from_secs(3600),
        Arc::clone(&logs),
        vec![upstream_srv.ca_der.clone()],
    )
    .unwrap();
    p.set_test_upstream_addr(upstream_srv.addr);
    let app = AppState::new(Arc::clone(&p), Arc::clone(&logs), adm_addr.to_string());
    app.set_sys_override(|| SysState {
        cert_trusted: true,
        proxy_enabled: true,
        ..Default::default()
    });

    let app_srv = Arc::clone(&app);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = ln_adm.accept().await {
            let a = Arc::clone(&app_srv);
            tokio::spawn(async move {
                serve_admin_connection(a, stream, remote).await;
            });
        }
    });

    // Write 1 valid cached PNG and 1 corrupt cached PNG into active cache root
    let root = p.store.get_cache_root();
    let ok_url = "https://prd-game-a-granbluefantasy.akamaized.net/assets_en/img/sp/ok.png";
    let ok_path = cache_path(&root, ok_url);
    fs::create_dir_all(ok_path.parent().unwrap()).unwrap();
    let mut ok_buf = Vec::new();
    ok_buf.extend_from_slice(
        format!("{{\"url\":\"{}\",\"header\":{{\"Content-Type\":[\"image/png\"]}}}}\n", ok_url)
            .as_bytes(),
    );
    ok_buf.extend_from_slice(b"\x89PNG\r\n\x1a\nOKDATA1234567890");
    fs::write(&ok_path, ok_buf).unwrap();

    let bad_url = "https://prd-game-a-granbluefantasy.akamaized.net/assets_en/img/sp/corrupt.png";
    let bad_path = cache_path(&root, bad_url);
    fs::create_dir_all(bad_path.parent().unwrap()).unwrap();
    let mut bad_buf = Vec::new();
    bad_buf.extend_from_slice(
        format!("{{\"url\":\"{}\",\"header\":{{\"Content-Type\":[\"text/html\"]}}}}\n", bad_url)
            .as_bytes(),
    );
    bad_buf.extend_from_slice(b"<html>corrupt</html>");
    fs::write(&bad_path, bad_buf).unwrap();

    let http_client: Client<_, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    let req_hc = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/health-check", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp_hc = http_client.request(req_hc).await.unwrap();
    assert_eq!(resp_hc.status(), StatusCode::OK);
    let hc: serde_json::Value =
        serde_json::from_slice(&resp_hc.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(hc["badCache"], 1);
    let items = hc["items"].as_array().unwrap();
    assert_eq!(items.len(), 6);
    let keys: Vec<&str> = items.iter().map(|i| i["key"].as_str().unwrap()).collect();
    assert_eq!(keys, vec!["ports", "cert", "proxy", "upstream", "cdn", "cache"]);
    assert_eq!(items[4]["status"], "ok");
    assert_eq!(items[5]["status"], "warn");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_proxy_on_direct_mode_does_not_deadlock() {
    let dir = temp_dir("proxy_on_direct");
    let logs = Arc::new(LogRing::new(false));
    let ln_data = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = ln_data.local_addr().unwrap();
    let ln_adm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adm_addr = ln_adm.local_addr().unwrap();

    let p = ProxyState::new(
        dir.clone(),
        dir.join("certs"),
        data_addr.to_string(),
        Duration::from_secs(60),
        Arc::clone(&logs),
        Vec::new(),
    )
    .unwrap();
    let app = AppState::new(Arc::clone(&p), Arc::clone(&logs), adm_addr.to_string());
    // Set upstream mode to direct (p.get_upstream() is empty -> upstream_label() acquires cfg_mu)
    let switch_msg = app.apply_upstream_config("direct", "").await.unwrap();
    assert!(switch_msg.contains("直连回源"));

    let app_c = Arc::clone(&app);
    let res = tokio::time::timeout(Duration::from_secs(2), async move {
        tokio::task::spawn_blocking(move || app_c.finish_proxy_enable())
            .await
            .unwrap()
    })
    .await
    .expect("finish_proxy_enable must not deadlock in direct mode")
    .expect("finish_proxy_enable should succeed");

    assert!(res.contains("直连回源"), "unexpected msg: {}", res);
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_config_save_failure_reports_error_and_rolls_back_cache_dir() {
    let dir = temp_dir("cfg_save_fail");
    let logs = Arc::new(LogRing::new(false));
    let ln_data = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = ln_data.local_addr().unwrap();
    let ln_adm = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let adm_addr = ln_adm.local_addr().unwrap();

    let p = ProxyState::new(
        dir.clone(),
        dir.join("certs"),
        data_addr.to_string(),
        Duration::from_secs(60),
        Arc::clone(&logs),
        Vec::new(),
    )
    .unwrap();
    let app = AppState::new(Arc::clone(&p), Arc::clone(&logs), adm_addr.to_string());
    app.set_sys_override(|| SysState::default());

    let app_srv = Arc::clone(&app);
    tokio::spawn(async move {
        while let Ok((stream, remote)) = ln_adm.accept().await {
            let a = Arc::clone(&app_srv);
            tokio::spawn(async move {
                serve_admin_connection(a, stream, remote).await;
            });
        }
    });

    // Make dir/config.json a directory so writing/replacing config.json always fails
    fs::create_dir_all(dir.join("config.json")).unwrap();
    let custom_cache = dir.join("custom-cache-dir");
    fs::create_dir_all(&custom_cache).unwrap();

    let http_client: Client<_, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();

    let req_cache = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/set-cache-dir", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::from(
            serde_json::json!({ "path": custom_cache.to_string_lossy() }).to_string(),
        )))
        .unwrap();
    let resp_cache = http_client.request(req_cache).await.unwrap();
    let cache_json: serde_json::Value =
        serde_json::from_slice(&resp_cache.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(
        cache_json["error"].as_str().is_some_and(|e| e.contains("保存")),
        "expected save error for set-cache-dir, got: {:?}",
        cache_json
    );
    assert_eq!(
        p.store.get_cache_root(),
        dir.join("cache"),
        "cache root must roll back on config save failure"
    );

    let req_mode = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/set-access-mode", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::from(r#"{"mode":"system"}"#)))
        .unwrap();
    let resp_mode = http_client.request(req_mode).await.unwrap();
    let mode_json: serde_json::Value =
        serde_json::from_slice(&resp_mode.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(
        mode_json["error"].as_str().is_some_and(|e| e.contains("保存")),
        "expected save error for set-access-mode, got: {:?}",
        mode_json
    );

    let req_up = Request::builder()
        .method("POST")
        .uri(format!("http://{}/api/set-upstream", adm_addr))
        .header(CSRF_HEADER_NAME, "1")
        .body(Full::new(Bytes::from(r#"{"mode":"direct"}"#)))
        .unwrap();
    let resp_up = http_client.request(req_up).await.unwrap();
    let up_json: serde_json::Value =
        serde_json::from_slice(&resp_up.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(
        up_json["error"].as_str().is_some_and(|e| e.contains("保存")),
        "expected save error for set-upstream, got: {:?}",
        up_json
    );

    let _ = fs::remove_dir_all(&dir);
}
