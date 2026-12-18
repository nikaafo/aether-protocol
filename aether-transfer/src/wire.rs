//! # Wire — конверт Transfer поверх Aether Framing
//!
//! Использует `aether_core::framing::Extension` с `ExtType::Transfer = 0x07`
//! (уже зарегистрирован в core) для обмена платами SLA-бонда, чанков и кода.
//! Конверт — это просто Extension с TLV-значением:
//! `tag(1) || file_id(4) || payload(...)`.

use aether_core::framing::{ExtType, Extension};

/// Тип sub-payload внутри Transfer-конверта.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferTag {
    /// Подписанное SLA-обязательство (SlaObligation).
    Sla = 0x01,
    /// Чанк файла (ciphertext).
    Chunk = 0x02,
    /// Код передачи (TransferCode).
    Code = 0x03,
}

/// Конверт поверх Aether Extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferEnvelope {
    pub tag: TransferTag,
    pub file_id: u32,
    pub payload: Vec<u8>,
}

impl TransferEnvelope {
    /// Упаковать в Aether Extension с ExtType::Transfer.
    pub fn to_aether_extension(&self) -> Extension {
        let mut value = Vec::with_capacity(1 + 4 + self.payload.len());
        value.push(self.tag as u8);
        value.extend_from_slice(&self.file_id.to_be_bytes());
        value.extend_from_slice(&self.payload);
        Extension::new(ExtType::Transfer, value)
    }

    /// Распаковать из Aether Extension (только Transfer).
    pub fn from_aether_extension(ext: &Extension) -> Option<Self> {
        if ext.ext_type != ExtType::Transfer {
            return None;
        }
        let v = &ext.value;
        if v.len() < 5 {
            return None;
        }
        let tag = match v[0] {
            0x01 => TransferTag::Sla,
            0x02 => TransferTag::Chunk,
            0x03 => TransferTag::Code,
            _ => return None,
        };
        let file_id = u32::from_be_bytes([v[1], v[2], v[3], v[4]]);
        Some(Self {
            tag,
            file_id,
            payload: v[5..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_core::framing::Frame;

    #[test]
    fn envelope_roundtrip_in_frame() {
        let env = TransferEnvelope {
            tag: TransferTag::Chunk,
            file_id: 99,
            payload: [0xDE, 0xAD, 0xBE, 0xEF].to_vec(),
        };
        let ext = env.to_aether_extension();
        assert_eq!(ext.ext_type, ExtType::Transfer);

        // Вставить в Frame (data) и обратно декодировать.
        let mut frame = Frame::data(1, 0x1, 0, vec![]);
        frame.add_extension(ext);
        let wire = frame.encode();
        let decoded = Frame::decode(&wire).unwrap();
        let ext = decoded
            .extensions
            .iter()
            .find(|e| e.ext_type == ExtType::Transfer)
            .unwrap();
        let env2 = TransferEnvelope::from_aether_extension(ext).unwrap();
        assert_eq!(env, env2);
        assert_eq!(env2.file_id, 99);
    }

    #[test]
    fn envelope_rejects_bad_tag() {
        let ext = Extension::new(ExtType::Transfer, vec![0xFF, 0, 0, 0, 1]);
        assert!(TransferEnvelope::from_aether_extension(&ext).is_none());
        // Не-transfer ext → None.
        let ext2 = Extension::new(ExtType::Priority, vec![0x01, 0, 0, 0, 1]);
        assert!(TransferEnvelope::from_aether_extension(&ext2).is_none());
    }
}
