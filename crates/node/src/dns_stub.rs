//! Embedded DNS stub for resolving `*.internal` hostnames.
//!
//! Runs as a background UDP server inside the node process.
//! Answers `A` queries for any `*.internal` domain with `127.0.0.1`.
//! All other queries receive `SERVFAIL`, allowing the host resolver to try its
//! next configured nameserver for public/operator-managed DNS.
//!
//! This removes the need for external DNS (CoreDNS) or `/etc/hosts`
//! manipulation in test environments.

use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tracing::{info, warn};

/// Start the embedded DNS stub on the given bind address.
///
/// Returns the actual bound address (useful when bind is `127.0.0.1:0`).
pub async fn start_dns_stub(bind: SocketAddr) -> Result<SocketAddr, std::io::Error> {
    let socket = UdpSocket::bind(bind).await?;
    let addr = socket.local_addr()?;
    info!(%addr, "DNS stub listening for *.internal queries");

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let mut response = Vec::with_capacity(512);
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, src)) => {
                    build_response(&buf[..len], &mut response);
                    if response.is_empty() {
                        continue;
                    }
                    if let Err(e) = socket.send_to(&response, src).await {
                        warn!(error = %e, "DNS stub send failed");
                    }
                }
                Err(e) => {
                    warn!(error = %e, "DNS stub recv failed");
                }
            }
        }
    });

    Ok(addr)
}

/// Minimal DNS response builder.
///
/// Parses a standard DNS query, checks if the queried name ends with
/// `.internal`, and returns an `A` record pointing to `127.0.0.1`.
/// Otherwise returns `SERVFAIL` so this authoritative split-DNS stub does not
/// claim that unrelated public names do not exist.
fn build_response(query: &[u8], resp: &mut Vec<u8>) {
    resp.clear();
    if query.len() < 12 {
        return;
    }

    let tx_id = [query[0], query[1]];
    let flags = u16::from_be_bytes([query[2], query[3]]);

    // Only handle standard queries (QR = 0)
    if flags & 0xf800 != 0 {
        return;
    }

    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount != 1 {
        return;
    }

    // Parse the question name
    let Some((qtype_pos, is_internal)) = question_name(query) else {
        return;
    };
    let Some(question_tail) = query.get(qtype_pos..qtype_pos + 4) else {
        return;
    };
    let answer = is_internal && question_tail == [0, 1, 0, 1];

    // Header
    resp.extend_from_slice(&tx_id); // Transaction ID
    let response_flags = (flags & 0x0100) | if answer { 0x8400 } else { 0x8002 };
    resp.extend_from_slice(&response_flags.to_be_bytes());
    resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    if answer {
        resp.extend_from_slice(&[0x00, 0x01]); // ANCOUNT = 1
    } else {
        resp.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
    }
    resp.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
    resp.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0

    // Question section (copy from query)
    resp.extend_from_slice(&query[12..qtype_pos + 4]);

    // Answer section (only for internal A queries)
    if answer {
        // Name (pointer to question name at offset 12)
        resp.push(0xC0);
        resp.push(0x0C);
        // Type A
        resp.extend_from_slice(&[0x00, 0x01]);
        // Class IN
        resp.extend_from_slice(&[0x00, 0x01]);
        // TTL
        resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]); // 60 seconds
                                                           // RDLENGTH
        resp.extend_from_slice(&[0x00, 0x04]);
        // RDATA: 127.0.0.1
        resp.extend_from_slice(&[127, 0, 0, 1]);
    }
}

// The only question begins immediately after the header, so there is no
// earlier domain name in this message that a compression pointer can refer to.
fn question_name(packet: &[u8]) -> Option<(usize, bool)> {
    let mut pos = 12;
    let mut labels = 0;
    let mut last_is_internal = false;
    loop {
        let len = usize::from(*packet.get(pos)?);
        pos += 1;
        if pos - 12 > 255 || len > 63 {
            return None;
        }
        if len == 0 {
            return Some((pos, labels >= 2 && last_is_internal));
        }
        let label = packet.get(pos..pos + len)?;
        last_is_internal = label.eq_ignore_ascii_case(b"internal");
        labels += 1;
        pos += len;
    }
}

#[cfg(test)]
mod tests {
    fn build_response(query: &[u8]) -> Vec<u8> {
        let mut response = Vec::new();
        super::build_response(query, &mut response);
        response
    }

    fn a_query(name: &str) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&[0, 1, 0, 1]);
        query
    }

    #[test]
    fn internal_a_query_resolves_to_loopback() {
        let response = build_response(&a_query("api.production.InTeRnAl"));
        assert_eq!(&response[2..4], &[0x85, 0x00]);
        assert_eq!(&response[6..8], &[0, 1]);
        assert_eq!(&response[response.len() - 4..], &[127, 0, 0, 1]);
    }

    #[test]
    fn non_internet_class_gets_no_address_and_recursion_is_not_advertised() {
        let mut query = a_query("api.internal");
        query[2] = 0;
        *query.last_mut().unwrap() = 3;
        let response = build_response(&query);
        assert_eq!(&response[2..4], &[0x80, 2]);
        assert_eq!(&response[6..8], &[0, 0]);
    }

    #[test]
    fn truncated_question_clears_previous_response() {
        let query = a_query("api.internal");
        let mut response = build_response(&query);
        super::build_response(&query[..query.len() - 1], &mut response);
        assert!(response.is_empty());
    }

    #[test]
    fn unrelated_name_returns_servfail_for_resolver_fallback() {
        let response = build_response(&a_query("example.com"));
        assert_eq!(&response[2..4], &[0x81, 0x02]);
        assert_eq!(&response[6..8], &[0, 0]);
    }

    #[tokio::test]
    async fn udp_listener_reuses_buffer_across_answer_and_servfail() {
        let addr = super::start_dns_stub(([127, 0, 0, 1], 0).into())
            .await
            .unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();
        let mut buf = [0; 512];
        for name in ["api.internal", "example.com", "api.INTERNAL"] {
            let query = a_query(name);
            client.send(&query).await.unwrap();
            let size =
                tokio::time::timeout(std::time::Duration::from_secs(2), client.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..size], build_response(&query));
        }
    }
}
