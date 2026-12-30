//! End-to-end HTTPS integration test verifying HTTP/2 ALPN (`h2`) and HTTP/1.1
//! non-regression through a real Pingora `ProxyServer` to both HTTP/2 (`h2c`,
//! WASI P3 transport) and HTTP/1.1 (WASI P2 transport) upstreams.
//!
//! Regression coverage for `InvalidHTTPHeader: no authority for H2 upstream request`
//! when downstream clients negotiate ALPN `h2` without a `Host` header.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use common::config::ClientAuthMode;
use common::types::{AppId, GatewayRouteConfig, MtlsRequirement, RequestTransform};
use http_body_util::{BodyExt, Empty, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy::backpressure::BackpressureSignal;
use proxy::config::ProxyTimeouts;
use proxy::gateway::Gateway;
use proxy::node_table::NodeLoadTable;
use proxy::rate_limiter::RateLimiter;
use proxy::router::HostRouter;
use proxy::service::{WasmProxy, DEFAULT_MAX_BODY_SIZE_BYTES};
use proxy::tls::{parse_rfc9440_client_cert, MtlsForwardingPolicy, ProxyTlsListenerConfig};
use proxy::upstream::{UpstreamEndpoint, UpstreamRegistry};
use proxy::ProxyServer;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct TestTempDir(PathBuf);
impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wasm-cloud-{prefix}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const OID_EC_PUB: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_KU: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BC: &[u8] = &[0x55, 0x1d, 0x13];
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n <= 0xff {
        out.push(0x81);
        out.push(n as u8);
    } else {
        out.push(0x82);
        out.push((n >> 8) as u8);
        out.push((n & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn seq(items: &[&[u8]]) -> Vec<u8> {
    let mut c = Vec::new();
    for i in items {
        c.extend_from_slice(i);
    }
    tlv(0x30, &c)
}

fn int_pos(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    if bytes[0] & 0x80 != 0 {
        v.push(0);
    }
    v.extend_from_slice(bytes);
    tlv(0x02, &v)
}

fn bits(unused: u8, bytes: &[u8]) -> Vec<u8> {
    let mut c = vec![unused];
    c.extend_from_slice(bytes);
    tlv(0x03, &c)
}

fn cn_name(cn: &str) -> Vec<u8> {
    let atv = seq(&[&tlv(0x06, OID_CN), &tlv(0x0c, cn.as_bytes())]);
    let rdn = tlv(0x31, &atv);
    seq(&[&rdn])
}

fn utc_time(secs_since_epoch: u64) -> Vec<u8> {
    let days = (secs_since_epoch / 86_400) as i64;
    let rem = secs_since_epoch % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    let s = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        year % 100,
        month,
        day,
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    );
    tlv(0x17, s.as_bytes())
}

fn ext(oid: &[u8], crit: bool, val: &[u8]) -> Vec<u8> {
    let o = tlv(0x06, oid);
    let oct = tlv(0x04, val);
    if crit {
        seq(&[&o, &tlv(0x01, &[0xff]), &oct])
    } else {
        seq(&[&o, &oct])
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in STANDARD.encode(der).as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

struct CertAndKey {
    cert_der: Vec<u8>,
    key_pkcs8: Vec<u8>,
    subject_der: Vec<u8>,
    keypair: EcdsaKeyPair,
}

fn issue_cert(
    cn: &str,
    issuer: Option<&CertAndKey>,
    is_ca: bool,
    eku_oid: Option<&[u8]>,
    dns_sans: &[&str],
) -> CertAndKey {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    let subject = cn_name(cn);
    let issuer_name = issuer.map(|i| i.subject_der.as_slice()).unwrap_or(&subject);
    let signer = issuer.map(|i| &i.keypair).unwrap_or(&kp);
    let mut serial = [0u8; 8];
    rng.fill(&mut serial).unwrap();
    serial[0] = (serial[0] & 0x7f) | 0x01;

    let ver = tlv(0xa0, &int_pos(&[2]));
    let ser = int_pos(&serial);
    let alg = seq(&[&tlv(0x06, OID_ECDSA_SHA256)]);
    let val = seq(&[&utc_time(now - 60), &utc_time(now + 86_400)]);
    let spki = seq(&[
        &seq(&[&tlv(0x06, OID_EC_PUB), &tlv(0x06, OID_P256)]),
        &bits(0, kp.public_key().as_ref()),
    ]);
    let mut exts = vec![
        ext(
            OID_BC,
            true,
            &if is_ca {
                seq(&[&tlv(0x01, &[0xff])])
            } else {
                seq(&[])
            },
        ),
        ext(
            OID_KU,
            true,
            &if is_ca {
                bits(1, &[0x06])
            } else {
                bits(7, &[0x80])
            },
        ),
    ];
    if let Some(eku) = eku_oid {
        exts.push(ext(OID_EKU, false, &seq(&[&tlv(0x06, eku)])));
    }
    if !dns_sans.is_empty() {
        let san_entries: Vec<Vec<u8>> = dns_sans
            .iter()
            .map(|dns| tlv(0x82, dns.as_bytes()))
            .collect();
        let san_refs: Vec<&[u8]> = san_entries.iter().map(Vec::as_slice).collect();
        exts.push(ext(OID_SAN, false, &seq(&san_refs)));
    }
    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let exts_der = tlv(0xa3, &seq(&ext_refs));
    let tbs = seq(&[
        &ver,
        &ser,
        &alg,
        issuer_name,
        &val,
        &subject,
        &spki,
        &exts_der,
    ]);
    let sig = signer.sign(&rng, &tbs).unwrap();
    let cert_der = seq(&[&tbs, &alg, &bits(0, sig.as_ref())]);
    CertAndKey {
        cert_der,
        key_pkcs8: pkcs8.as_ref().to_vec(),
        subject_der: subject,
        keypair: kp,
    }
}

fn pick_free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn inspect_request(req: hyper::Request<hyper::body::Incoming>) -> String {
    let (parts, body) = req.into_parts();
    let body_bytes = body.collect().await.unwrap().to_bytes();
    let header_str = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    serde_json::json!({
        "method": parts.method.as_str(),
        "authority": parts.uri.authority().map(|a| a.as_str()),
        "scheme": parts.uri.scheme_str(),
        "path": parts.uri.path_and_query().map(|pq| pq.as_str()),
        "host": header_str("host"),
        "body": String::from_utf8_lossy(&body_bytes),
        "client_cert": header_str("client-cert"),
        "client_cert_chain": header_str("client-cert-chain"),
        "ssl_verify": header_str("x-ssl-client-verify"),
        "x_app_id": header_str("x-app-id"),
        "x_original_uri": header_str("x-original-uri"),
        "x_forwarded_prefix": header_str("x-forwarded-prefix"),
        "x_forwarded_proto": header_str("x-forwarded-proto"),
        "x_forwarded_host": header_str("x-forwarded-host"),
        "x_forwarded_for": header_str("x-forwarded-for"),
        "x_real_ip": header_str("x-real-ip"),
    })
    .to_string()
}

async fn spawn_echo_upstream(h2c: bool) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                    let body = inspect_request(req).await;
                    Ok::<_, std::convert::Infallible>(
                        hyper::Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                if h2c {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                }
            });
        }
    });
    addr
}

async fn wait_for_tcp(port: u16) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for proxy port {port}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn build_tls_client_config(
    ca_der: &[u8],
    alpn: &[&[u8]],
    client_identity: Option<&CertAndKey>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut cfg = match client_identity {
        Some(id) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from(id.cert_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.key_pkcs8.clone())),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

async fn send_https_h2(
    port: u16,
    authority_host: &str,
    path_and_query: &str,
    tls_cfg: Arc<ClientConfig>,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "expected HTTP/2 ALPN negotiation"
    );

    let (mut sender, conn) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(tls),
    )
    .await
    .unwrap();
    let conn_task = tokio::spawn(conn);

    // Send standard HTTP/2 request with `:authority` in URI and NO `Host` header.
    let mut builder = hyper::Request::builder()
        .method("GET")
        .uri(format!("https://{authority_host}:{port}{path_and_query}"));
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Empty::<Bytes>::new()).unwrap();
    if !extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"))
    {
        assert!(
            req.headers().get("host").is_none(),
            "test must reproduce Chromium H2 request without a Host header"
        );
    }

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    drop(sender);
    conn_task.abort();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "status={status}, non-JSON body={:?}: {e}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, json)
}

async fn send_https_h1(
    port: u16,
    authority_host: &str,
    path_and_query: &str,
    tls_cfg: Arc<ClientConfig>,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice()),
        "expected HTTP/1.1 ALPN negotiation"
    );

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(tls))
            .await
            .unwrap();
    let conn_task = tokio::spawn(conn);

    let mut builder = hyper::Request::builder()
        .method("GET")
        .uri(path_and_query)
        .header("host", format!("{authority_host}:{port}"));
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Empty::<Bytes>::new()).unwrap();

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    drop(sender);
    conn_task.abort();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "status={status}, non-JSON body={:?}: {e}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, json)
}

#[tokio::test]
async fn https_h2_alpn_and_h1_preserve_authority_and_strip_forged_mtls_headers() {
    let dir = TestTempDir::new("https-h2-alpn");
    let ca = issue_cert("test-ca", None, true, None, &[]);
    let server = issue_cert(
        "localhost",
        Some(&ca),
        false,
        Some(OID_SERVER_AUTH),
        &["localhost"],
    );
    let client = issue_cert(
        "trusted-client",
        Some(&ca),
        false,
        Some(OID_CLIENT_AUTH),
        &[],
    );

    let server_cert = dir.path().join("server.crt");
    let server_key = dir.path().join("server.key");
    let ca_cert = dir.path().join("ca.crt");
    std::fs::write(&server_cert, pem("CERTIFICATE", &server.cert_der)).unwrap();
    std::fs::write(&server_key, pem("PRIVATE KEY", &server.key_pkcs8)).unwrap();
    std::fs::write(&ca_cert, pem("CERTIFICATE", &ca.cert_der)).unwrap();

    // Spawn both an h2c upstream (WASI P3 transport) and an HTTP/1.1 upstream (WASI P2 transport).
    let h2c_upstream_addr = spawn_echo_upstream(true).await;
    let h1_upstream_addr = spawn_echo_upstream(false).await;

    let router = Arc::new(HostRouter::default());
    let upstream = Arc::new(UpstreamRegistry::default());
    let gateway = Arc::new(Gateway::new(None));

    let p3_app = AppId("agents/oidc-hub:v1".into());
    let p2_app = AppId("agents/secret-manager:v1".into());
    let prefix_app = AppId("agents/back-office:v1".into());
    let mtls_only_app = AppId("agents/mtls-protected:v1".into());

    router
        .add_route("h2-app.localhost".into(), "/".into(), p3_app.clone(), false)
        .await;
    router
        .add_route("h1-app.localhost".into(), "/".into(), p2_app.clone(), false)
        .await;
    router
        .add_route(
            "prefix.localhost".into(),
            "/api".into(),
            prefix_app.clone(),
            true,
        )
        .await;
    router
        .add_route(
            "mtls-only.localhost".into(),
            "/".into(),
            mtls_only_app.clone(),
            false,
        )
        .await;

    upstream
        .add(
            &p3_app,
            UpstreamEndpoint {
                addr: h2c_upstream_addr,
                h2c: true,
            },
        )
        .await;
    upstream
        .add(
            &p2_app,
            UpstreamEndpoint {
                addr: h1_upstream_addr,
                h2c: false,
            },
        )
        .await;
    upstream
        .add(
            &prefix_app,
            UpstreamEndpoint {
                addr: h2c_upstream_addr,
                h2c: true,
            },
        )
        .await;
    upstream
        .add(
            &mtls_only_app,
            UpstreamEndpoint {
                addr: h2c_upstream_addr,
                h2c: true,
            },
        )
        .await;

    gateway
        .set_route_config(
            &prefix_app.0,
            GatewayRouteConfig {
                transform: Some(RequestTransform {
                    path_prefix: Some("/v2".into()),
                    strip_query_params: vec!["drop".into()],
                    remove_headers: vec!["Host".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await;
    gateway
        .set_route_config(
            &mtls_only_app.0,
            GatewayRouteConfig {
                mtls: MtlsRequirement::Present,
                ..Default::default()
            },
        )
        .await;

    let proxy = WasmProxy {
        router,
        upstream,
        rate_limiter: Arc::new(RateLimiter::new(Default::default())),
        backpressure: BackpressureSignal::new(),
        node_table: Arc::new(NodeLoadTable::default()),
        local_node_id: "test-node".into(),
        metrics: None,
        gateway,
        cold_start: Arc::new(|_| Box::pin(async { None })),
        max_body_size_bytes: DEFAULT_MAX_BODY_SIZE_BYTES,
        mtls_forwarding: MtlsForwardingPolicy::default(),
        timeouts: ProxyTimeouts::default(),
        trusted_proxies: Vec::new(),
    };

    let http_port = pick_free_port();
    let https_port = pick_free_port();
    let mtls_port = pick_free_port();

    let tls_listeners = vec![
        ProxyTlsListenerConfig {
            bind_addr: "127.0.0.1".into(),
            port: https_port,
            cert_path: server_cert.to_str().unwrap().into(),
            key_path: server_key.to_str().unwrap().into(),
            client_auth: ClientAuthMode::None,
            client_ca_cert: None,
            forwarding: MtlsForwardingPolicy::default(),
        },
        ProxyTlsListenerConfig {
            bind_addr: "127.0.0.1".into(),
            port: mtls_port,
            cert_path: server_cert.to_str().unwrap().into(),
            key_path: server_key.to_str().unwrap().into(),
            client_auth: ClientAuthMode::Required,
            client_ca_cert: Some(ca_cert.to_str().unwrap().into()),
            forwarding: MtlsForwardingPolicy {
                forward_client_cert_header: true,
                ..Default::default()
            },
        },
    ];

    let (server, _reloaders) = ProxyServer::build_with_tls_listeners(
        proxy,
        http_port,
        tls_listeners,
        ProxyTimeouts::default(),
    )
    .expect("build proxy server with TLS listeners");

    std::thread::spawn(move || server.run());
    wait_for_tcp(https_port).await;
    wait_for_tcp(mtls_port).await;

    let forged_mtls = [
        ("client-cert", ":Zm9yZ2Vk:"),
        ("client-cert-chain", ":Zm9yZ2Vk:"),
        ("x-ssl-client-verify", "SUCCESS"),
        ("x-forwarded-proto", "http"),
        ("x-forwarded-host", "evil.example"),
        ("x-forwarded-for", "198.51.100.99"),
        ("x-real-ip", "198.51.100.99"),
    ];

    let h2_tls = build_tls_client_config(&ca.cert_der, &[b"h2"], None);
    let h1_tls = build_tls_client_config(&ca.cert_der, &[b"http/1.1"], None);
    let mtls_h2_tls = build_tls_client_config(&ca.cert_der, &[b"h2"], Some(&client));

    // 1. HTTPS ALPN h2 -> h2c (WASI P3) upstream: previously failed with HTTP 500
    //    "InvalidHTTPHeader: no authority for H2 upstream request".
    let (status, body) = send_https_h2(
        https_port,
        "h2-app.localhost",
        "/foo/../oidc/token?grant=cc",
        h2_tls.clone(),
        &forged_mtls,
    )
    .await;
    assert_eq!(status, 200, "ALPN h2 -> h2c must return 200, got: {body}");
    assert_eq!(
        body["authority"].as_str(),
        Some(format!("h2-app.localhost:{https_port}").as_str())
    );
    assert_eq!(body["path"].as_str(), Some("/oidc/token?grant=cc"));
    assert_eq!(body["x_app_id"].as_str(), Some("agents/oidc-hub:v1"));
    assert!(
        body["client_cert"].is_null(),
        "forged Client-Cert leaked: {body}"
    );
    assert!(
        body["client_cert_chain"].is_null(),
        "forged Client-Cert-Chain leaked: {body}"
    );
    assert!(
        body["ssl_verify"].is_null(),
        "forged X-Ssl-Client-Verify leaked: {body}"
    );
    assert_eq!(body["x_forwarded_proto"].as_str(), Some("https"));
    assert_eq!(
        body["x_forwarded_host"].as_str(),
        Some(format!("h2-app.localhost:{https_port}").as_str())
    );
    assert_eq!(body["x_forwarded_for"].as_str(), Some("127.0.0.1"));
    assert_eq!(body["x_real_ip"].as_str(), Some("127.0.0.1"));

    // 1b. RFC 9110 §7.2 case-insensitive `:authority` + RFC 9113 §8.3.1 optional matching Host header.
    let (status, body) = send_https_h2(
        https_port,
        "H2-App.Localhost",
        "/oidc/jwks",
        h2_tls.clone(),
        &[
            ("host", &format!("H2-App.Localhost:{https_port}")),
            ("client-cert", ":Zm9yZ2Vk:"),
        ],
    )
    .await;
    assert_eq!(status, 200, "mixed-case ALPN h2 must return 200: {body}");
    assert_eq!(body["x_app_id"].as_str(), Some("agents/oidc-hub:v1"));
    assert_eq!(body["x_forwarded_proto"].as_str(), Some("https"));
    assert!(body["client_cert"].is_null());

    // 1c. Multiplexed concurrent HTTP/2 streams (GET + POST with body + gateway 401 JSON with Content-Length)
    //     over a SINGLE TLS ALPN h2 connection.
    {
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", https_port))
            .await
            .unwrap();
        let tls = tokio_rustls::TlsConnector::from(h2_tls.clone())
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let (sender, conn) = hyper::client::conn::http2::handshake::<_, _, Full<Bytes>>(
            TokioExecutor::new(),
            TokioIo::new(tls),
        )
        .await
        .unwrap();
        let conn_task = tokio::spawn(conn);

        let mut s1 = sender.clone();
        let mut s2 = sender.clone();
        let mut s3 = sender.clone();

        let post_req = hyper::Request::builder()
            .method("POST")
            .uri(format!("https://h2-app.localhost:{https_port}/oidc/token"))
            .header("content-type", "application/x-www-form-urlencoded")
            .header("client-cert", ":Zm9yZ2Vk:")
            .body(Full::new(Bytes::from_static(
                b"grant_type=client_credentials",
            )))
            .unwrap();
        let get_req = hyper::Request::builder()
            .method("GET")
            .uri(format!("https://h1-app.localhost:{https_port}/secrets/v1"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let denied_req = hyper::Request::builder()
            .method("GET")
            .uri(format!("https://mtls-only.localhost:{https_port}/secure"))
            .body(Full::new(Bytes::new()))
            .unwrap();

        let (r1, r2, r3) = tokio::try_join!(
            s1.send_request(post_req),
            s2.send_request(get_req),
            s3.send_request(denied_req),
        )
        .unwrap();

        assert_eq!(r1.status().as_u16(), 200);
        let j1: Value =
            serde_json::from_slice(&r1.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(j1["method"].as_str(), Some("POST"));
        assert_eq!(j1["body"].as_str(), Some("grant_type=client_credentials"));
        assert_eq!(j1["x_forwarded_proto"].as_str(), Some("https"));
        assert!(j1["client_cert"].is_null());

        assert_eq!(r2.status().as_u16(), 200);
        let j2: Value =
            serde_json::from_slice(&r2.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(j2["x_app_id"].as_str(), Some("agents/secret-manager:v1"));
        assert_eq!(j2["x_forwarded_proto"].as_str(), Some("https"));

        // Gateway 401 JSON response over HTTP/2 must carry exact Content-Length.
        assert_eq!(r3.status().as_u16(), 401);
        let cl = r3
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            .expect("gateway error over H2 must set explicit Content-Length");
        let err_bytes = r3.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(cl, err_bytes.len());
        let err_json: Value = serde_json::from_slice(&err_bytes).unwrap();
        assert_eq!(err_json["error"].as_str(), Some("mtls_required"));

        drop(sender);
        conn_task.abort();
    }

    // 2. HTTPS ALPN h2 -> h2c with strip_prefix + path_prefix + strip_query_params + remove_headers:["Host"].
    let (status, body) = send_https_h2(
        https_port,
        "prefix.localhost",
        "/api/items?keep=1&drop=secret",
        h2_tls.clone(),
        &forged_mtls,
    )
    .await;
    assert_eq!(
        status, 200,
        "ALPN h2 transform route must return 200: {body}"
    );
    assert_eq!(
        body["authority"].as_str(),
        Some(format!("prefix.localhost:{https_port}").as_str())
    );
    assert_eq!(body["path"].as_str(), Some("/v2/items?keep=1"));
    assert_eq!(body["x_forwarded_prefix"].as_str(), Some("/api"));
    assert_eq!(
        body["x_original_uri"].as_str(),
        Some("/api/items?keep=1&drop=secret")
    );
    assert!(body["client_cert"].is_null());
    assert!(body["ssl_verify"].is_null());

    // 3. HTTPS ALPN h2 -> HTTP/1.1 (WASI P2) upstream: Host synthesized and preserved.
    let (status, body) = send_https_h2(
        https_port,
        "h1-app.localhost",
        "/secrets/v1?env=prod",
        h2_tls.clone(),
        &forged_mtls,
    )
    .await;
    assert_eq!(status, 200, "ALPN h2 -> h1 must return 200: {body}");
    assert_eq!(
        body["host"].as_str(),
        Some(format!("h1-app.localhost:{https_port}").as_str())
    );
    assert_eq!(body["path"].as_str(), Some("/secrets/v1?env=prod"));
    assert_eq!(body["x_app_id"].as_str(), Some("agents/secret-manager:v1"));
    assert!(body["client_cert"].is_null());
    assert!(body["ssl_verify"].is_null());

    // 4. Non-regression: HTTPS ALPN http/1.1 -> h2c (WASI P3) AND HTTP/1.1 (WASI P2).
    let (status, body) = send_https_h1(
        https_port,
        "h2-app.localhost",
        "/oidc/token?grant=h1",
        h1_tls.clone(),
        &forged_mtls,
    )
    .await;
    assert_eq!(status, 200, "ALPN http/1.1 -> h2c must return 200: {body}");
    assert_eq!(
        body["authority"].as_str(),
        Some(format!("h2-app.localhost:{https_port}").as_str())
    );
    assert_eq!(body["path"].as_str(), Some("/oidc/token?grant=h1"));
    assert!(body["client_cert"].is_null());
    assert!(body["ssl_verify"].is_null());

    let (status, body) = send_https_h1(
        https_port,
        "h1-app.localhost",
        "/secrets/v1",
        h1_tls.clone(),
        &forged_mtls,
    )
    .await;
    assert_eq!(status, 200, "ALPN http/1.1 -> h1 must return 200: {body}");
    assert_eq!(
        body["host"].as_str(),
        Some(format!("h1-app.localhost:{https_port}").as_str())
    );
    assert!(body["client_cert"].is_null());
    assert!(body["ssl_verify"].is_null());

    // 5. Dedicated mTLS listener over ALPN h2 -> h2c: forged Client-Cert is replaced
    //    with the authentic TLS peer certificate (RFC 9440) and X-Ssl-Client-Verify=SUCCESS.
    let (status, body) = send_https_h2(
        mtls_port,
        "h2-app.localhost",
        "/oidc/token",
        mtls_h2_tls,
        &forged_mtls,
    )
    .await;
    assert_eq!(status, 200, "mTLS ALPN h2 -> h2c must return 200: {body}");
    assert_eq!(
        body["authority"].as_str(),
        Some(format!("h2-app.localhost:{mtls_port}").as_str())
    );
    let forwarded_cert = body["client_cert"]
        .as_str()
        .expect("mTLS listener must forward authentic RFC 9440 Client-Cert");
    assert_eq!(
        parse_rfc9440_client_cert(forwarded_cert).unwrap(),
        client.cert_der
    );
    assert_eq!(body["ssl_verify"].as_str(), Some("SUCCESS"));
    assert!(body["client_cert_chain"].is_null());
}
