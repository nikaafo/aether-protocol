//! # TransferCode — одноразовый приватный код передачи
//!
//! `TransferCode` — короткий одноразовый токен «забрать файл»: кодируется во
//! внешнюю строку (hex) и декодируется обратно. Сам по себе не несёт контента,
//! только ссылку на `(sender, file_id)` + непредсказуемую соль релея.

use rand::RngCore;
use rand::rngs::OsRng;

/// Один файл — один неповторяемый код.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferCode {
    sender: [u8; 32],
    file_id: u32,
    salt: [u8; 4], // энтропия/соль
}

#[derive(Debug)]
pub enum TransferCodeError {
    /// Неверная длина / формат кода.
    InvalidCode(&'static str),
}

impl TransferCode {
    /// Создать код для (sender, file_id).
    pub fn new(sender: [u8; 32], file_id: u32) -> Self {
        let mut salt = [0u8; 4];
        OsRng.fill_bytes(&mut salt);
        Self {
            sender,
            file_id,
            salt,
        }
    }

    /// Закодировать во внешнюю строку (hex).
    pub fn encode(&self) -> String {
        let mut raw = Vec::with_capacity(32 + 4 + 4);
        raw.extend_from_slice(&self.sender);
        raw.extend_from_slice(&self.file_id.to_be_bytes());
        raw.extend_from_slice(&self.salt);
        hex_encode(&raw)
    }

    /// Раскодировать из hex-строки.
    pub fn decode(s: &str) -> Result<Self, TransferCodeError> {
        let raw = hex_decode(s).ok_or(TransferCodeError::InvalidCode("bad hex"))?;
        if raw.len() != 40 {
            return Err(TransferCodeError::InvalidCode("wrong length"));
        }
        let sender = raw[..32]
            .try_into()
            .map_err(|_| TransferCodeError::InvalidCode("sender"))?;
        let file_id = u32::from_be_bytes(
            raw[32..36]
                .try_into()
                .map_err(|_| TransferCodeError::InvalidCode("file_id"))?,
        );
        let salt = raw[36..40]
            .try_into()
            .map_err(|_| TransferCodeError::InvalidCode("salt"))?;
        Ok(Self {
            sender,
            file_id,
            salt,
        })
    }

    /// Отправитель.
    pub fn sender(&self) -> &[u8; 32] {
        &self.sender
    }

    /// Идентификатор файла.
    pub fn file_id(&self) -> u32 {
        self.file_id
    }
}

/// Малый hex-кодировщик (без внешних зависимостей).
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Малый hex-декодер.
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) {
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (b[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_code_encode_decode() {
        let sender = [7u8; 32];
        let c = TransferCode::new(sender, 42);
        let s = c.encode();
        let d = TransferCode::decode(&s).unwrap();
        assert_eq!(c, d);
        assert_eq!(d.file_id(), 42);
        assert_eq!(*d.sender(), sender);
    }

    #[test]
    fn transfer_code_rejects_garbage() {
        assert!(TransferCode::decode("not-a-valid-code!").is_err());
        assert!(TransferCode::decode("").is_err());
        assert!(TransferCode::decode("abc").is_err()); // нечётная длина
    }
}
