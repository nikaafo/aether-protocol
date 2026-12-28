//! Tests for anchoring a checkpoint in an external transparency log.
//!
//! Run: `cargo test -p proof-registry --test anchor`

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use evidence_core::sign::Signer;
use proof_registry::anchor::{anchor, AnchorConfig, AnchorRequest};
use proof_registry::checkpoint::{sign as sign_checkpoint, Checkpoint};
use proof_registry::merkle::MerkleLog;

fn signer(id: &str) -> Signer {
    let mut acc: u64 = 0x9E37_79B9;
    for byte in id.bytes() {
        acc = acc.wrapping_mul(31).wrapping_add(byte as u64);
    }
    let seed = format!("{acc:016x}").repeat(4);
    Signer::from_hex_seed(id, &seed).unwrap()
}

fn checkpoint() -> Checkpoint {
    let key = signer("registry-2026");
    let mut log = MerkleLog::new();
    log.append(b"receipt-1");
    log.append(b"receipt-2");
    sign_checkpoint(log.len(), log.root(), 1_767_225_600, &key)
}

#[test]
fn the_anchor_request_is_deterministic() {
    let cp = checkpoint();
    let a = AnchorRequest::for_checkpoint(&cp);
    let b = AnchorRequest::for_checkpoint(&cp);
    assert_eq!(a.body(), b.body(), "the anchor body must be reproducible");
    assert_eq!(a.digest, cp.digest());
    assert_eq!(a.checkpoint, cp);
}

#[test]
fn anchor_posts_the_body_and_reads_the_ack() {
    let cp = checkpoint();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        // Read until the end of the request headers.
        let header_end = loop {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0, "client closed before sending headers");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let length: usize = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")
                    .and_then(|value| value.trim().parse::<usize>().ok())
            })
            .unwrap_or(0);
        let mut body = buf[header_end..].to_vec();
        while body.len() < length {
            let n = stream.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }

        let ack = b"{\"id\":\"rekor-123\",\"logged_at\":\"2026-12-21T00:00:00Z\"}";
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            ack.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(ack).unwrap();
        stream.flush().unwrap();
        body
    });

    let config = AnchorConfig {
        url: format!("http://{addr}/api/v1/log/entries"),
    };
    let ack = anchor(&cp, &config).expect("the anchor must acknowledge");
    assert_eq!(ack.id, "rekor-123");
    assert_eq!(ack.logged_at.as_deref(), Some("2026-12-21T00:00:00Z"));

    // The posted body is the deterministic anchor request and nothing else.
    let printed = server.join().unwrap();
    let sent: AnchorRequest = serde_json::from_slice(&printed).expect("request body is JSON");
    assert_eq!(sent.digest, cp.digest());
    assert_eq!(sent.checkpoint, cp);
}

#[test]
fn an_empty_ack_id_is_refused() {
    let cp = checkpoint();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = stream.read(&mut buf);
        let ack = b"{\"id\":\"\"}";
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            ack.len()
        );
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(ack);
        let _ = stream.flush();
    });

    let config = AnchorConfig {
        url: format!("http://{addr}/anchor"),
    };
    assert!(anchor(&cp, &config).is_err(), "an empty id is not an ack");
}
