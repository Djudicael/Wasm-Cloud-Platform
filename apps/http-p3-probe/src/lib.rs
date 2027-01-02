//! Disposable P3 transport probe. Targets are operator-controlled environment.
#[cfg(target_arch = "wasm32")]
mod guest {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Mutex, OnceLock};
    use wasip3::http::types::{ErrorCode, Request, Response};
    use wasip3::http_compat::{
        http_from_wasi_request, http_from_wasi_response, http_into_wasi_request,
        http_into_wasi_response,
    };
    static ONCE_INIT: OnceLock<u64> = OnceLock::new();
    static INIT_CALLS: AtomicU64 = AtomicU64::new(0);
    static REQ_COUNT: AtomicU64 = AtomicU64::new(0);
    static LAST_NATS_TRIGGER: OnceLock<Mutex<String>> = OnceLock::new();
    wasip3::http::service::export!(Probe);
    struct Probe;
    impl wasip3::exports::http::handler::Guest for Probe {
        async fn handle(request: Request) -> Result<Response, ErrorCode> {
            let request = http_from_wasi_request(request)?;
            let text = match request.uri().path() {
                "/probe/tcp" => {
                    use wasip3::sockets::types::{
                        IpAddressFamily, IpSocketAddress, Ipv4SocketAddress, TcpSocket,
                    };
                    let target: std::net::SocketAddrV4 = std::env::var("PROBE_TCP_TARGET")
                        .expect("TCP probe target")
                        .parse()
                        .unwrap();
                    let octets = target.ip().octets();
                    let mut count = 0;
                    for _ in 0..3 {
                        let socket = TcpSocket::create(IpAddressFamily::Ipv4).unwrap();
                        let address = IpSocketAddress::Ipv4(Ipv4SocketAddress {
                            address: (octets[0], octets[1], octets[2], octets[3]),
                            port: target.port(),
                        });
                        if socket.connect(address).await.is_err() {
                            break;
                        }
                        count += 1;
                        drop(socket);
                    }
                    format!("connected:{count}")
                }
                "/probe/http" => {
                    let target =
                        std::env::var("PROBE_HTTP_TARGET").expect("configured probe target");
                    let req = http::Request::get(target)
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                    match wasip3::http::client::send(http_into_wasi_request(req)?).await {
                        Ok(response) => {
                            let response = http_from_wasi_response(response)?;
                            let body = response.into_body().collect().await?;
                            String::from_utf8_lossy(&body.to_bytes()).into_owned()
                        }
                        Err(_) => "denied".into(),
                    }
                }
                "/probe/postgres" => {
                    let url = std::env::var("DATABASE_URL").expect("probe database");
                    let config =
                        wasi_pg_client::Config::from_uri(&url).expect("probe database URI");
                    match wasi_pg_client::Connection::connect(&config).await {
                        Ok(mut conn) => {
                            let rows = conn
                                .query("SELECT 42::int4")
                                .await
                                .expect("P3 database query");
                            let value: i32 = rows.iter().next().unwrap().get(0).unwrap();
                            conn.close().await.expect("P3 database close");
                            format!("postgres:{value}")
                        }
                        Err(_) => "denied".into(),
                    }
                }
                "/probe/trigger-identity" => request
                    .headers()
                    .get("x-trigger-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("none")
                    .into(),
                "/probe/inspect" => {
                    let authority = request
                        .uri()
                        .authority()
                        .map(|a| a.as_str())
                        .unwrap_or("none");
                    let host = request
                        .headers()
                        .get("host")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none");
                    let path = request
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str())
                        .unwrap_or("/");
                    let client_cert = request
                        .headers()
                        .get("client-cert")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none");
                    let client_cert_chain = request
                        .headers()
                        .get("client-cert-chain")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none");
                    let ssl_verify = request
                        .headers()
                        .get("x-ssl-client-verify")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none");
                    let app_id = request
                        .headers()
                        .get("x-app-id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none");
                    format!(
                        "authority={authority}\nhost={host}\npath={path}\nclient_cert={client_cert}\nclient_cert_chain={client_cert_chain}\nssl_verify={ssl_verify}\napp_id={app_id}"
                    )
                }
                "/probe/once-count" | "/_platform/triggers/once-count" => {
                    let init =
                        *ONCE_INIT.get_or_init(|| INIT_CALLS.fetch_add(1, Ordering::SeqCst) + 1);
                    let req = REQ_COUNT.fetch_add(1, Ordering::SeqCst) + 1;
                    format!("init:{init}:req:{req}")
                }
                "/probe/trap" | "/_platform/triggers/trap" => {
                    unreachable!("intentional probe trap");
                }
                "/_platform/triggers/nats-echo" => {
                    let name = request
                        .headers()
                        .get("x-trigger-name")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_string();
                    let id = request
                        .headers()
                        .get("x-trigger-id")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_string();
                    let node = request
                        .headers()
                        .get("x-trigger-node")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_string();
                    let subject = request
                        .headers()
                        .get("x-trigger-subject")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("none")
                        .to_string();
                    let body_bytes = request.into_body().collect().await?.to_bytes();
                    let payload = String::from_utf8_lossy(&body_bytes).into_owned();
                    let record = format!("{name}|{id}|{node}|{subject}|{payload}");
                    *LAST_NATS_TRIGGER
                        .get_or_init(|| Mutex::new(String::new()))
                        .lock()
                        .unwrap() = record.clone();
                    if payload == "fail-500" {
                        let response = http::Response::builder()
                            .status(500)
                            .body(Full::new(Bytes::from(record)))
                            .unwrap();
                        return http_into_wasi_response(response);
                    }
                    if payload == "bad-400" {
                        let response = http::Response::builder()
                            .status(400)
                            .body(Full::new(Bytes::from(record)))
                            .unwrap();
                        return http_into_wasi_response(response);
                    }
                    record
                }
                "/probe/last-nats-trigger" => LAST_NATS_TRIGGER
                    .get_or_init(|| Mutex::new("none".to_string()))
                    .lock()
                    .unwrap()
                    .clone(),
                "/probe/cpu" => {
                    let mut acc: u64 = 0x9e37_79b9_7f4a_7c15;
                    for i in 0..1_000_000u64 {
                        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i);
                    }
                    format!("cpu:{acc}")
                }
                "/probe/alloc-spike" => {
                    let mut buf = vec![0u8; 4 * 1024 * 1024];
                    for chunk in buf.chunks_mut(4096) {
                        chunk[0] = 0xAB;
                    }
                    let checksum: u64 = buf.iter().step_by(4096).map(|&b| u64::from(b)).sum();
                    format!("spiked:{checksum}")
                }
                _ => "platform-p3-probe".into(),
            };
            let response = http::Response::new(Full::new(Bytes::from(text)));
            http_into_wasi_response(response)
        }
    }
}
