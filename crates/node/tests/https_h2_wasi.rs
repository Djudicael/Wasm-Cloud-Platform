//! Real WASI P3 component mounted behind a live Pingora HTTPS/mTLS `ProxyServer`,
//! exercised over explicit HTTP/2 ALPN (`h2`) and HTTP/1.1 ALPN (`http/1.1`).
//!
//! Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::Bytes;
use common::config::ClientAuthMode;
use common::types::{AppConfig, AppId, FuelQuota, MemoryPages};
use http_body_util::{BodyExt, Empty};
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
use runtime::WasmRuntime;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

fn find_p3_probe_wasm() -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "../../target".into());
    let p3_path = Path::new(&target).join("wasm32-wasip3/debug/http_p3_probe.wasm");
    if p3_path.exists() {
        return p3_path;
    }
    Path::new(&target).join("wasm32-wasip2/debug/http_p3_probe.wasm")
}

fn pick_free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn wait_for_tcp(port: u16) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for TCP port {port}"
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

fn parse_kv_body(body: &str) -> HashMap<String, String> {
    body.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

async fn send_h2(
    port: u16,
    authority_host: &str,
    path_and_query: &str,
    tls_cfg: Arc<ClientConfig>,
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let tls = tokio_rustls::TlsConnector::from(tls_cfg)
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let (mut sender, conn) = hyper::client::conn::http2::handshake::<_, _, Empty<Bytes>>(
        TokioExecutor::new(),
        TokioIo::new(tls),
    )
    .await
    .unwrap();
    let task = tokio::spawn(conn);

    let mut builder = hyper::Request::builder()
        .method("GET")
        .uri(format!("https://{authority_host}:{port}{path_and_query}"));
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Empty::<Bytes>::new()).unwrap();
    assert!(req.headers().get("host").is_none());

    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    drop(sender);
    task.abort();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

async fn send_h1(
    port: u16,
    authority_host: &str,
    path_and_query: &str,
    tls_cfg: Arc<ClientConfig>,
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let tls = tokio_rustls::TlsConnector::from(tls_cfg)
        .connect(ServerName::try_from("localhost").unwrap(), stream)
        .await
        .unwrap();
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(tls))
            .await
            .unwrap();
    let task = tokio::spawn(conn);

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
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    drop(sender);
    task.abort();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn https_h2_alpn_and_h1_to_real_wasi_p3_component() {
    let wasm_path = find_p3_probe_wasm();
    let runtime = WasmRuntime::new().unwrap();
    let artifact = runtime
        .compile(&std::fs::read(&wasm_path).unwrap())
        .unwrap();

    let app_id = AppId("test/p3-https-h2:v1".into());
    let mut config = AppConfig::default_for(app_id.clone());
    config.fuel_quota = FuelQuota(2_000_000_000);
    config.memory_limit = MemoryPages(2048);

    let wasi_port = pick_free_port();
    let wasi_addr = std::net::SocketAddr::from(([127, 0, 0, 1], wasi_port));
    let prepared = runtime.prepare(&artifact, config).unwrap();
    let wasi_server = prepared
        .spawn_http_server(vec![], wasi_addr, None, None)
        .unwrap();
    wait_for_tcp(wasi_port).await;

    let tmp = tempfile::tempdir().unwrap();
    let ca = issue_cert("wasi-test-ca", None, true, None, &[]);
    let server_cert = issue_cert(
        "localhost",
        Some(&ca),
        false,
        Some(OID_SERVER_AUTH),
        &["localhost"],
    );
    let client_cert = issue_cert(
        "wasi-test-client",
        Some(&ca),
        false,
        Some(OID_CLIENT_AUTH),
        &[],
    );

    let server_cert_path = tmp.path().join("server.crt");
    let server_key_path = tmp.path().join("server.key");
    let ca_cert_path = tmp.path().join("ca.crt");
    std::fs::write(&server_cert_path, pem("CERTIFICATE", &server_cert.cert_der)).unwrap();
    std::fs::write(&server_key_path, pem("PRIVATE KEY", &server_cert.key_pkcs8)).unwrap();
    std::fs::write(&ca_cert_path, pem("CERTIFICATE", &ca.cert_der)).unwrap();

    let router = Arc::new(HostRouter::default());
    let upstream = Arc::new(UpstreamRegistry::default());
    router
        .add_route(
            "wasi-p3.localhost".into(),
            "/".into(),
            app_id.clone(),
            false,
        )
        .await;
    upstream
        .add(
            &app_id,
            UpstreamEndpoint {
                addr: wasi_addr,
                h2c: true,
            },
        )
        .await;

    let proxy = WasmProxy {
        router,
        upstream,
        rate_limiter: Arc::new(RateLimiter::new(Default::default())),
        backpressure: BackpressureSignal::new(),
        node_table: Arc::new(NodeLoadTable::default()),
        local_node_id: "wasi-h2-test".into(),
        metrics: None,
        gateway: Arc::new(Gateway::new(None)),
        cold_start: Arc::new(|_| Box::pin(async { None })),
        max_body_size_bytes: DEFAULT_MAX_BODY_SIZE_BYTES,
        mtls_forwarding: MtlsForwardingPolicy::default(),
        timeouts: ProxyTimeouts::default(),
        trusted_proxies: Vec::new(),
    };

    let http_port = pick_free_port();
    let https_port = pick_free_port();
    let mtls_port = pick_free_port();
    let (proxy_server, _reloaders) = ProxyServer::build_with_tls_listeners(
        proxy,
        http_port,
        vec![
            ProxyTlsListenerConfig {
                bind_addr: "127.0.0.1".into(),
                port: https_port,
                cert_path: server_cert_path.to_str().unwrap().into(),
                key_path: server_key_path.to_str().unwrap().into(),
                client_auth: ClientAuthMode::None,
                client_ca_cert: None,
                forwarding: MtlsForwardingPolicy::default(),
            },
            ProxyTlsListenerConfig {
                bind_addr: "127.0.0.1".into(),
                port: mtls_port,
                cert_path: server_cert_path.to_str().unwrap().into(),
                key_path: server_key_path.to_str().unwrap().into(),
                client_auth: ClientAuthMode::Required,
                client_ca_cert: Some(ca_cert_path.to_str().unwrap().into()),
                forwarding: MtlsForwardingPolicy {
                    forward_client_cert_header: true,
                    ..Default::default()
                },
            },
        ],
        ProxyTimeouts::default(),
    )
    .expect("build proxy server");

    std::thread::spawn(move || proxy_server.run());
    wait_for_tcp(https_port).await;
    wait_for_tcp(mtls_port).await;

    let forged_mtls = [
        ("client-cert", ":Zm9yZ2Vk:"),
        ("client-cert-chain", ":Zm9yZ2Vk:"),
        ("x-ssl-client-verify", "SUCCESS"),
    ];

    // 1. HTTPS + explicit HTTP/2 ALPN to real WASI P3 component.
    let h2_tls = build_tls_client_config(&ca.cert_der, &[b"h2"], None);
    let (status, raw) = send_h2(
        https_port,
        "wasi-p3.localhost",
        "/foo/../probe/inspect?mode=h2",
        h2_tls,
        &forged_mtls,
    )
    .await;
    assert_eq!(status, 200, "ALPN h2 -> real WASI P3 failed: {raw}");
    let kv = parse_kv_body(&raw);
    assert_eq!(
        kv.get("authority").map(String::as_str),
        Some(format!("wasi-p3.localhost:{https_port}").as_str())
    );
    assert_eq!(
        kv.get("path").map(String::as_str),
        Some("/probe/inspect?mode=h2")
    );
    assert_eq!(
        kv.get("app_id").map(String::as_str),
        Some(app_id.0.as_str())
    );
    assert_eq!(kv.get("client_cert").map(String::as_str), Some("none"));
    assert_eq!(
        kv.get("client_cert_chain").map(String::as_str),
        Some("none")
    );
    assert_eq!(kv.get("ssl_verify").map(String::as_str), Some("none"));

    // 2. Non-regression: HTTPS + explicit HTTP/1.1 ALPN to the same WASI P3 component.
    let h1_tls = build_tls_client_config(&ca.cert_der, &[b"http/1.1"], None);
    let (status, raw) = send_h1(
        https_port,
        "wasi-p3.localhost",
        "/probe/inspect?mode=h1",
        h1_tls,
        &forged_mtls,
    )
    .await;
    assert_eq!(status, 200, "ALPN http/1.1 -> real WASI P3 failed: {raw}");
    let kv = parse_kv_body(&raw);
    assert_eq!(
        kv.get("authority").map(String::as_str),
        Some(format!("wasi-p3.localhost:{https_port}").as_str())
    );
    assert_eq!(
        kv.get("path").map(String::as_str),
        Some("/probe/inspect?mode=h1")
    );
    assert_eq!(kv.get("client_cert").map(String::as_str), Some("none"));
    assert_eq!(kv.get("ssl_verify").map(String::as_str), Some("none"));

    // 3. mTLS + explicit HTTP/2 ALPN to real WASI P3 component: forged headers replaced.
    let mtls_h2_tls = build_tls_client_config(&ca.cert_der, &[b"h2"], Some(&client_cert));
    let (status, raw) = send_h2(
        mtls_port,
        "wasi-p3.localhost",
        "/probe/inspect?mode=mtls-h2",
        mtls_h2_tls,
        &forged_mtls,
    )
    .await;
    assert_eq!(status, 200, "mTLS ALPN h2 -> real WASI P3 failed: {raw}");
    let kv = parse_kv_body(&raw);
    assert_eq!(
        kv.get("authority").map(String::as_str),
        Some(format!("wasi-p3.localhost:{mtls_port}").as_str())
    );
    let cert_header = kv.get("client_cert").unwrap();
    assert_eq!(
        parse_rfc9440_client_cert(cert_header).unwrap(),
        client_cert.cert_der
    );
    assert_eq!(kv.get("ssl_verify").map(String::as_str), Some("SUCCESS"));
    assert_eq!(
        kv.get("client_cert_chain").map(String::as_str),
        Some("none")
    );

    let _ = wasi_server.shutdown_tx.send(());
    assert!(wasi_server.task.await.unwrap().trap.is_none());
}
