//! COSE_Sign1 — the SCITT Signed Statement envelope (RFC 9943 / RFC 9052 §4.4).
//!
//! The receipt is a payload format; a SCITT *Signed Statement* wraps it in a
//! `COSE_Sign1` whose payload is the **canonical receipt bytes**, unchanged. This
//! module implements the envelope with a small, dependency-free, deterministic CBOR
//! encoder and decoder, so the bytes are reproducible and the crate keeps its
//! zero-dependency property.
//!
//! Protected header (canonical map):
//!   1  alg        = -8 (EdDSA / Ed25519)
//!   4  kid        = the issuer key id (bstr)
//!   15 CWT Claims = { 1 iss, 2 sub, 3 cty, 6 iat }
//!
//! The payload's media type is carried in the CWT `cty` claim
//! (`application/aether-action-receipt+json`, as the profile proposes). The
//! envelope itself is `application/scitt-statement+cose`.
//!
//! Run: `cargo test -p evidence-core --test cose`

use crate::sign::Signer;
use ed25519_dalek::{Signature as DalekSignature, Signer as _, VerifyingKey};

/// CWT / COSE header labels we use.
const COSE_HDR_ALG: i64 = 1;
const COSE_HDR_KID: i64 = 4;
const COSE_HDR_CWT_CLAIMS: i64 = 15;
const CWT_ISS: i64 = 1;
const CWT_SUB: i64 = 2;
const CWT_CTY: i64 = 3;
const CWT_IAT: i64 = 6;
/// EdDSA (Ed25519) in the COSE algorithm registry.
const ALG_EDDSA: i64 = -8;

/// A decoded CBOR value (the subset this module needs).
#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Uint(u64),
    /// Negative integer: the stored value is `-1 - n`.
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
}

// ─── canonical CBOR encoding (RFC 8949 §4.2) ────────────────────────────────

fn put_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let m = major << 5;
    if value < 24 {
        out.push(m | value as u8);
    } else if value <= 0xFF {
        out.push(m | 24);
        out.push(value as u8);
    } else if value <= 0xFFFF {
        out.push(m | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= 0xFFFF_FFFF {
        out.push(m | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn put_int(out: &mut Vec<u8>, value: i64) {
    if value >= 0 {
        put_head(out, 0, value as u64);
    } else {
        put_head(out, 1, (-1 - value) as u64);
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_head(out, 2, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn put_text(out: &mut Vec<u8>, text: &str) {
    put_head(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

// ─── canonical CBOR decoding (the subset we produce) ────────────────────────

fn read_head(data: &[u8], at: usize) -> Result<(u8, u64, usize), String> {
    let first = *data.get(at).ok_or("CBOR: truncated head")?;
    let major = first >> 5;
    let info = first & 0x1f;
    let (value, used) = match info {
        0..=23 => (info as u64, 0usize),
        24 => (
            u8::from_be_bytes([*data.get(at + 1).ok_or("CBOR: truncated u8")?]) as u64,
            1,
        ),
        25 => {
            let b = data.get(at + 1..at + 3).ok_or("CBOR: truncated u16")?;
            (u16::from_be_bytes([b[0], b[1]]) as u64, 2)
        }
        26 => {
            let b = data.get(at + 1..at + 5).ok_or("CBOR: truncated u32")?;
            (u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64, 4)
        }
        27 => {
            let b = data.get(at + 1..at + 9).ok_or("CBOR: truncated u64")?;
            (
                u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
                8,
            )
        }
        _ => return Err("CBOR: indefinite-length items are not canonical".to_string()),
    };
    Ok((major, value, 1 + used))
}

fn decode_at(data: &[u8], at: usize) -> Result<(Cbor, usize), String> {
    let (major, value, head) = read_head(data, at)?;
    let mut cursor = at + head;
    let item = match major {
        0 => Cbor::Uint(value),
        1 => Cbor::Nint(value),
        2 => {
            let end = cursor + value as usize;
            let bytes = data.get(cursor..end).ok_or("CBOR: truncated byte string")?;
            cursor = end;
            Cbor::Bytes(bytes.to_vec())
        }
        3 => {
            let end = cursor + value as usize;
            let bytes = data.get(cursor..end).ok_or("CBOR: truncated text string")?;
            cursor = end;
            Cbor::Text(String::from_utf8(bytes.to_vec()).map_err(|_| "CBOR: text is not UTF-8")?)
        }
        4 => {
            let mut items = Vec::with_capacity(value as usize);
            for _ in 0..value {
                let (item, next) = decode_at(data, cursor)?;
                items.push(item);
                cursor = next;
            }
            Cbor::Array(items)
        }
        5 => {
            let mut entries = Vec::with_capacity(value as usize);
            for _ in 0..value {
                let (key, next) = decode_at(data, cursor)?;
                let (val, next) = decode_at(data, next)?;
                entries.push((key, val));
                cursor = next;
            }
            Cbor::Map(entries)
        }
        other => return Err(format!("CBOR: unsupported major type {other}")),
    };
    Ok((item, cursor))
}

/// Decode one CBOR item; returns it and the number of bytes consumed.
pub fn decode(data: &[u8]) -> Result<(Cbor, usize), String> {
    decode_at(data, 0)
}

// ─── array / map heads used by the COSE structures ──────────────────────────

fn put_array(out: &mut Vec<u8>, len: usize) {
    put_head(out, 4, len as u64);
}

fn put_map(out: &mut Vec<u8>, len: usize) {
    put_head(out, 5, len as u64);
}

// ─── COSE_Sign1 ─────────────────────────────────────────────────────────────

/// A decoded SCITT Signed Statement over an action receipt.
#[derive(Debug, Clone, PartialEq)]
pub struct Statement {
    /// The exact protected header bytes (re-encoded when verifying).
    pub protected: Vec<u8>,
    /// The statement payload — the canonical receipt bytes, untouched.
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
    /// CWT `iss` — the issuing org.
    pub issuer: Option<String>,
    /// CWT `sub` — the `action_id`.
    pub subject: Option<String>,
    /// CWT `cty` — the payload media type.
    pub content_type: Option<String>,
    /// CWT `iat` — issued-at, seconds since the epoch.
    pub issued_at: Option<i64>,
    /// Protected-header `kid` (the issuer key label).
    pub key_id: Option<String>,
}

/// The `Sig_structure` of RFC 9052 4.4, `Signature1` context.
pub fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_array(&mut out, 4);
    put_text(&mut out, "Signature1");
    put_bytes(&mut out, protected);
    put_bytes(&mut out, &[]); // external_aad
    put_bytes(&mut out, payload);
    out
}

/// The COSE_Sign1 array: `[protected, unprotected, payload, signature]`.
pub fn sign1(protected: &[u8], payload: &[u8], signature: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::new();
    put_array(&mut out, 4);
    put_bytes(&mut out, protected);
    put_map(&mut out, 0); // unprotected header: empty
    put_bytes(&mut out, payload);
    put_bytes(&mut out, signature);
    out
}

/// Build the protected header: `alg`, `kid` and the SCITT `CWT Claims`.
fn protected_header(
    key_id: &str,
    issuer: &str,
    subject: &str,
    content_type: &str,
    iat: i64,
) -> Vec<u8> {
    let mut cwt = Vec::new();
    put_map(&mut cwt, 4);
    put_int(&mut cwt, CWT_ISS);
    put_text(&mut cwt, issuer);
    put_int(&mut cwt, CWT_SUB);
    put_text(&mut cwt, subject);
    put_int(&mut cwt, CWT_CTY);
    put_text(&mut cwt, content_type);
    put_int(&mut cwt, CWT_IAT);
    put_int(&mut cwt, iat);

    let mut header = Vec::new();
    put_map(&mut header, 3);
    put_int(&mut header, COSE_HDR_ALG);
    put_int(&mut header, ALG_EDDSA);
    put_int(&mut header, COSE_HDR_KID);
    put_bytes(&mut header, key_id.as_bytes());
    put_int(&mut header, COSE_HDR_CWT_CLAIMS);
    header.extend_from_slice(&cwt);
    header
}

/// Sign a receipt payload as a SCITT Signed Statement (`COSE_Sign1`).
///
/// `payload` MUST be the exact canonical receipt bytes; they are copied verbatim,
/// so every existing digest and signature stays valid.
pub fn sign_statement(
    signer: &Signer,
    payload: &[u8],
    issuer: &str,
    subject: &str,
    content_type: &str,
    issued_at: i64,
) -> Vec<u8> {
    let protected = protected_header(signer.key_id(), issuer, subject, content_type, issued_at);
    let to_sign = sig_structure(&protected, payload);
    let signature = signer.key().sign(&to_sign).to_bytes();
    sign1(&protected, payload, &signature)
}

/// Verify a SCITT Signed Statement and return its claims.
///
/// An unsupported algorithm is refused (`alg` must be EdDSA), never guessed; a
/// signature that does not verify is an error, never a silent pass.
pub fn verify_statement(bytes: &[u8], key: &VerifyingKey) -> Result<Statement, String> {
    let (value, used) = decode(bytes)?;
    if used != bytes.len() {
        return Err("COSE_Sign1 has trailing bytes".to_string());
    }
    let items = match value {
        Cbor::Array(items) if items.len() == 4 => items,
        _ => return Err("COSE_Sign1 must be a 4-element array".to_string()),
    };
    let protected = as_bytes(&items[0])?;
    let payload = as_bytes(&items[2])?;
    let signature = as_signature(&items[3])?;

    let header = match decode(&protected)?.0 {
        Cbor::Map(entries) => entries,
        _ => return Err("COSE_Sign1 protected header must be a map".to_string()),
    };
    match map_get(&header, COSE_HDR_ALG) {
        Some(Cbor::Nint(n)) if -1 - (*n as i64) == ALG_EDDSA => {}
        _ => return Err("COSE_Sign1 alg must be EdDSA (-8)".to_string()),
    }

    let to_sign = sig_structure(&protected, &payload);
    let dalek = DalekSignature::from_bytes(&signature);
    key.verify_strict(&to_sign, &dalek)
        .map_err(|_| "COSE_Sign1 signature does not verify".to_string())?;

    let (issuer, subject, content_type, issued_at) = match map_get(&header, COSE_HDR_CWT_CLAIMS) {
        Some(Cbor::Map(claims)) => (
            map_get(claims, CWT_ISS).and_then(as_text),
            map_get(claims, CWT_SUB).and_then(as_text),
            map_get(claims, CWT_CTY).and_then(as_text),
            map_get(claims, CWT_IAT).and_then(as_int),
        ),
        _ => (None, None, None, None),
    };
    let key_id = map_get(&header, COSE_HDR_KID).and_then(|v| match v {
        Cbor::Bytes(b) => String::from_utf8(b.clone()).ok(),
        _ => None,
    });

    Ok(Statement {
        protected,
        payload,
        signature,
        issuer,
        subject,
        content_type,
        issued_at,
        key_id,
    })
}

// ─── small accessors ────────────────────────────────────────────────────────

fn as_bytes(item: &Cbor) -> Result<Vec<u8>, String> {
    match item {
        Cbor::Bytes(b) => Ok(b.clone()),
        _ => Err("COSE_Sign1 field must be a byte string".to_string()),
    }
}

fn as_signature(item: &Cbor) -> Result<[u8; 64], String> {
    let bytes = as_bytes(item)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("signature must be 64 bytes, got {}", bytes.len()))
}

fn as_text(item: &Cbor) -> Option<String> {
    match item {
        Cbor::Text(text) => Some(text.clone()),
        _ => None,
    }
}

fn as_int(item: &Cbor) -> Option<i64> {
    match item {
        Cbor::Uint(v) => i64::try_from(*v).ok(),
        Cbor::Nint(v) => Some(-1 - (*v as i64)),
        _ => None,
    }
}

/// Look up a map entry by an integer key.
fn map_get(entries: &[(Cbor, Cbor)], key: i64) -> Option<&Cbor> {
    let want = if key >= 0 {
        Cbor::Uint(key as u64)
    } else {
        Cbor::Nint((-1 - key) as u64)
    };
    entries.iter().find(|(k, _)| *k == want).map(|(_, v)| v)
}
