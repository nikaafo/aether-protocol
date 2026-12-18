//! RFC 3161 timestamp requests. The registry stores the raw DER token; the
//! external TSA is responsible for the trusted clock. No ASN.1 reply parsing is
//! attempted yet: the token is preserved for an independent verifier.

use std::io::Read;

use base64::Engine;
use chrono::Utc;

use crate::domain::Timestamp;

#[derive(Clone, Debug)]
pub struct TimestampConfig {
    pub url: String,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl TimestampConfig {
    pub fn from_env() -> Option<Self> {
        let url = std::env::var("PLATFORM_TSA_URL")
            .ok()
            .filter(|value| !value.trim().is_empty())?;
        Some(Self {
            url,
            username: std::env::var("PLATFORM_TSA_USER").ok(),
            password: std::env::var("PLATFORM_TSA_PASSWORD").ok(),
        })
    }
}

pub fn request(digest_hex: &str, config: &TimestampConfig) -> Result<Timestamp, String> {
    let digest = hex::decode(digest_hex).map_err(|_| "digest is not hex".to_string())?;
    if digest.len() != 32 {
        return Err(format!("digest must be 32 bytes, got {}", digest.len()));
    }
    let body = timestamp_request(&digest);
    let mut request = ureq::post(&config.url)
        .set("content-type", "application/timestamp-query")
        .set("accept", "application/timestamp-reply");
    if let (Some(user), Some(password)) = (&config.username, &config.password) {
        let credentials =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        request = request.set("authorization", &format!("Basic {credentials}"));
    }
    let response = request
        .send_bytes(&body)
        .map_err(|error| format!("TSA request failed: {error}"))?;
    let mut token = Vec::new();
    response
        .into_reader()
        .read_to_end(&mut token)
        .map_err(|error| format!("TSA response: {error}"))?;
    if token.is_empty() {
        return Err("TSA returned an empty token".into());
    }
    Ok(Timestamp {
        authority: config.url.clone(),
        token: base64::engine::general_purpose::STANDARD.encode(token),
        digest: digest_hex.to_string(),
        created_at: Utc::now(),
    })
}

/// Minimal DER TimeStampReq: version, messageImprint(SHA-256, digest), nonce,
/// certReq. This is enough for a standard TSA; the reply is stored verbatim.
fn timestamp_request(digest: &[u8]) -> Vec<u8> {
    let oid_sha256: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    let null = tlv(0x05, &[]);
    let algorithm = tlv(0x30, &[oid_sha256, null.as_slice()].concat());
    let message_imprint = tlv(0x30, &[algorithm, tlv(0x04, digest)].concat());
    let version = tlv(0x02, &[0x01]);
    let nonce_bytes = uuid::Uuid::new_v4().into_bytes();
    let mut nonce = nonce_bytes.to_vec();
    if nonce[0] & 0x80 != 0 {
        nonce.insert(0, 0);
    }
    let nonce = tlv(0x02, &nonce);
    let cert_req = tlv(0x01, &[0xff]);
    tlv(0x30, &[version, message_imprint, nonce, cert_req].concat())
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else {
        let bytes = content.len().to_be_bytes();
        let first = bytes
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(bytes.len() - 1);
        let length = &bytes[first..];
        out.push(0x80 | length.len() as u8);
        out.extend_from_slice(length);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_contains_sha256_oid_and_digest() {
        let digest = [0x11u8; 32];
        let request = timestamp_request(&digest);
        assert_eq!(request[0], 0x30);
        assert!(request.windows(2).any(|window| window == [0x04, 0x20]));
        assert!(request
            .windows(3)
            .any(|window| window == [0x06, 0x09, 0x60]));
    }
}
