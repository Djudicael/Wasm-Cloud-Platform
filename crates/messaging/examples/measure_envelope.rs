//! Compare publication serialization with an owned or borrowed event in separate processes.
use common::protocol::MessageEnvelope;
use messaging::events::Event;
use std::{hint::black_box, time::Instant};

fn main() {
    let mode = std::env::args().nth(1).expect("supply owned or borrowed");
    let event = Event::StateSnapshot {
        for_node_id: "node-2".into(),
        bootstrap_session_id: "benchmark".into(),
        bootstrap_nonce: String::new(),
        configs: vec![],
        routes: vec![],
        encrypted_secrets: vec![],
        gateway_configs: vec![],
        api_keys: vec![],
        artifact_fetches: vec![],
        artifact_hashes: (0..4096)
            .map(|i| (format!("app-{i}"), "a".repeat(64)))
            .collect(),
    };
    let start = Instant::now();
    let mut bytes = 0;
    for _ in 0..100 {
        let payload = match mode.as_str() {
            "owned" => serde_json::to_vec(&MessageEnvelope::new("source", event.clone())),
            "borrowed" => serde_json::to_vec(&MessageEnvelope::new("source", &event)),
            _ => panic!("supply owned or borrowed"),
        }
        .unwrap();
        bytes += black_box(payload).len();
    }
    println!("{mode}: {bytes} bytes in {:?}", start.elapsed());
}
