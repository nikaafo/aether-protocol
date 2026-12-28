//! Tests for the Rekor adapter (hashedrekord over a signed checkpoint).
//!
//! Run: `cargo test -p proof-registry --test rekor`

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use base64::Engine;
use evidence_core::sign::Signer;
use proof_registry::checkpoint::{sign as sign_checkpoint, Checkpoint};
use proof_registry::merkle::MerkleLog;
use proof_registry::rekor::{anchor, ed25519_pem, hashedrekord_body};
use serde_json::Value;

fn signer(id: &str) -> Signer {
    let mut acc: u64 = 0x9E37_79B9;
    for byte in id.bytes() {
        acc = acc.wrapping_mul(31).wrapping_add(byte as u64);
    }
    let seed = format!("{acc:016x}").repeat(4);
    Signer::from_hex_seed(id, &seed).unwrap()
}

fn checkpoint() -> (Checkpoint, Signer) {
    let key = signer("registry-2026");
    let mut log = MerkleLog::new();
    log.append(b"receipt-1");
    log.append(b"receipt-2");
    let cp = sign_checkpoint(log.len(), log.root(), 1_767_225_600, &key);
    (cp, key)
}

#[test]
fn the_public_key_becomes_an_ed25519_spki_pem() {
    let (_, key) = checkpoint();
    let pem = ed25519_pem(&key.public_hex()).expect("pem");

    assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    assert!(pem.ends_with("\n-----END PUBLIC KEY-----\n"));
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("base64 der");
    assert_eq!(der.len(), 44, "12-byte prefix + 32-byte key");
    assert_eq!(
        &der[..12],
        &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]
    );
    assert_eq!(hex::encode(&der[12..]), key.public_hex());
}

#[test]
fn the_hashedrekord_names_the_digest_the_signature_and_the_key() {
    let (cp, key) = checkpoint();
    let body = hashedrekord_body(&cp, &key.public_hex()).expect("body");

    assert_eq!(body["kind"], "hashedrekord");
    assert_eq!(body["apiVersion"], "0.0.1");
    assert_eq!(body["spec"]["data"]["hash"]["algorithm"], "sha256");
    assert_eq!(body["spec"]["data"]["hash"]["value"], cp.digest());
    assert_eq!(body["spec"]["signature"]["content"], cp.signature);

    // The posted public key is base64 of the PEM.
    let key_b64 = body["spec"]["signature"]["publicKey"]["content"]
        .as_str()
        .unwrap();
    let pem = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(key_b64)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pem, ed25519_pem(&key.public_hex()).unwrap());
}

#[test]
fn the_hashedrekord_body_is_deterministic() {
    let (cp, key) = checkpoint();
    let a = serde_json::to_string(&hashedrekord_body(&cp, &key.public_hex()).unwrap()).unwrap();
    let b = serde_json::to_string(&hashedrekord_body(&cp, &key.public_hex()).unwrap()).unwrap();
    assert_eq!(a, b);
}

#[test]
fn anchor_posts_the_entry_and_reads_the_rekor_answer() {
    let (cp, key) = checkpoint();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            let n = stream.read(&mut chunk).unwrap();
            assert!(n > 0);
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

        // Rekor answers: { "<uuid>": { "integratedTime": <unix>, ... } }
        let ack = b"{\"1234abcd\":{\"integratedTime\":1767225600,\"logIndex\":42}}";
        let head = format!(
            "HTTP/1.1 201 Created\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            ack.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(ack).unwrap();
        stream.flush().unwrap();
        body
    });

    let url = format!("http://{addr}/api/v1/log/entries");
    let ack = anchor(&cp, &key.public_hex(), &url).expect("rekor ack");
    assert_eq!(ack.id, "1234abcd");
    assert_eq!(ack.logged_at.as_deref(), Some("1767225600"));

    let printed = server.join().unwrap();
    let posted: Value = serde_json::from_slice(&printed).unwrap();
    assert_eq!(posted["kind"], "hashedrekord");
    assert_eq!(posted["spec"]["data"]["hash"]["value"], cp.digest());
}
