//! Handshake Aether Protocol v0.1
//!
//! Двухфазный handshake:
//! 1. Initial (ClientHello → ServerHello) — обмен ключами, identity, capabilities
//! 2. Handshake (Finished → Finished) — подтверждение владения ключами
//!
//! После handshake соединение зашифровано AEAD.

use crate::crypto::{
    self, AeadAlgorithm, MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_KEY_LEN, PqcKeypair,
    compute_finished, derive_session_key, hybrid_shared_secret, mlkem768_generate_keypair,
    verify_finished, x25519_dh, x25519_generate_keypair,
};
use crate::error::{Error, Result};
use crate::framing::{CONTROL_STREAM_ID, Frame, FrameType};
use crate::identity::Identity;
use x25519_dalek::EphemeralSecret;

/// Максимальный размер handshake-сообщения в байтах
pub const MAX_HANDSHAKE_SIZE: usize = 4096;

/// Состояние handshake
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeState {
    /// Начальное состояние
    Initial,
    /// ClientHello отправлен, ждём ServerHello
    HelloSent,
    /// ServerHello получен, ключи вычислены
    KeysDerived,
    /// Finished отправлен и получен — handshake завершён
    Complete,
    /// Ошибка handshake
    Failed,
}

/// Возможности, объявляемые при handshake
#[derive(Debug, Clone)]
pub struct Capabilities {
    /// Поддержка multi-path
    pub multipath: bool,
    /// Максимальное количество потоков
    pub max_streams: u32,
    /// Максимальный размер данных на поток (начальное окно)
    pub max_stream_data: u64,
    /// Частота отправки Ack (каждые N пакетов)
    pub ack_frequency: u8,
    /// Таймаут бездействия в миллисекундах
    pub idle_timeout_ms: u64,
    /// Гибридный PQC handshake (ML-KEM-768 + X25519)
    pub pqc_hybrid: bool,
    /// Поддержка Realtime Stream Class (partial-order доставка, deadline, cancel)
    pub realtime_streams: bool,
    /// Битовая маска поддерживаемых Delivery Class (CoS):
    /// `0x01=Realtime`, `0x02=Guaranteed`, `0x04=BestEffort`
    pub delivery_classes: u8,
    /// Максимальный бюджет задержки на пакет (мс), `None` = без ограничения
    pub latency_budget_ms: Option<u32>,
}

impl Default for Capabilities {
    fn default() -> Self {
        Self {
            multipath: true,
            max_streams: 65536,
            max_stream_data: 1_048_576, // 1 MB
            ack_frequency: 2,
            idle_timeout_ms: 30_000,
            pqc_hybrid: true,
            realtime_streams: true,
            delivery_classes: 0x07, // Realtime | Guaranteed | BestEffort
            latency_budget_ms: None,
        }
    }
}

impl Capabilities {
    /// Поддерживается ли Delivery Class `Realtime`.
    pub fn supports_realtime(&self) -> bool {
        self.delivery_classes & 0x01 != 0
    }

    /// Поддерживается ли Delivery Class `Guaranteed`.
    pub fn supports_guaranteed(&self) -> bool {
        self.delivery_classes & 0x02 != 0
    }

    /// Поддерживается ли Delivery Class `BestEffort`.
    pub fn supports_best_effort(&self) -> bool {
        self.delivery_classes & 0x04 != 0
    }

    /// Согласовать возможности с пиром (пересечение по каждому полю).
    ///
    /// Клиент и сервер независимо вычисляют одно и то же значение из своих
    /// локальных возможностей и возможностей пира → обе стороны приходят к
    /// одинаковому `negotiated` байт-в-байт.
    pub fn negotiate(&self, peer: &Capabilities) -> Capabilities {
        Capabilities {
            multipath: self.multipath && peer.multipath,
            max_streams: self.max_streams.min(peer.max_streams),
            max_stream_data: self.max_stream_data.min(peer.max_stream_data),
            ack_frequency: peer.ack_frequency,
            idle_timeout_ms: self.idle_timeout_ms.min(peer.idle_timeout_ms),
            pqc_hybrid: self.pqc_hybrid && peer.pqc_hybrid,
            realtime_streams: self.realtime_streams && peer.realtime_streams,
            delivery_classes: self.delivery_classes & peer.delivery_classes,
            latency_budget_ms: self.latency_budget_ms.or(peer.latency_budget_ms),
        }
    }

    /// Проверить, что согласованные возможности валидны для реального
    /// транспортного сеанса. Возвращает ошибку, если связка неконсистентна
    /// (например, заявлен realtime-класс, но реального класса в маске нет).
    ///
    /// Вызывается после `negotiate()` на **обеих** сторонах — благодаря
    /// детерминированному пересечению результат совпадает.
    pub fn validate_negotiation(&self, negotiated: &Capabilities) -> Result<()> {
        if negotiated.delivery_classes == 0 {
            return Err(Error::VersionNegotiation(
                "нет согласованных delivery classes (CoS)".to_string(),
            ));
        }
        if negotiated.realtime_streams && !negotiated.supports_realtime() {
            return Err(Error::VersionNegotiation(
                "realtime_streams=true, но delivery_classes не содержит Realtime (0x01)"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Доставка по классам (CoS) в Realtime Stream Class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeliveryClass {
    /// Realtime (токены LLM, интерактив): partial-order, deadline, drop-stale.
    Realtime = 0x01,
    /// Guaranteed: надёжная доставка с приоритетом (SLA).
    Guaranteed = 0x02,
    /// BestEffort: как TCP сегодня (справедливость важнее задержки).
    BestEffort = 0x04,
}

/// ClientHello — первый пакет соединения
#[derive(Debug, Clone)]
pub struct ClientHello {
    /// Версия протокола
    pub version: u8,
    /// Случайный Connection ID клиента (64 бита)
    pub connection_id: u64,
    /// Поддерживаемые версии
    pub supported_versions: Vec<u8>,
    /// Выбранный AEAD алгоритм
    pub aead: AeadAlgorithm,
    /// X25519 эфемерный публичный ключ клиента
    pub x25519_public: [u8; 32],
    /// ML-KEM-768 эфемерный публичный ключ клиента (hybrid PQC), если включено
    pub kem_public: Option<[u8; MLKEM768_PUBLIC_KEY_LEN]>,
    /// Identity клиента
    pub identity: [u8; 32],
    /// Публичный ключ Ed25519 клиента
    pub identity_public_key: [u8; 32],
    /// Возможности клиента
    pub capabilities: Capabilities,
}

/// Безопасные примитивы чтения: сетевой вход никогда не вызывает панику.
/// Каждый выход за границы превращается в `Error::ProtocolViolation`.
fn take_bytes<'a>(data: &'a [u8], offset: &mut usize, n: usize, what: &str) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(n)
        .ok_or_else(|| Error::ProtocolViolation(format!("{what}: length overflow")))?;
    if end > data.len() {
        return Err(Error::ProtocolViolation(format!(
            "{what}: truncated at {offset}, need {n} bytes, have {}",
            data.len()
        )));
    }
    let s = &data[*offset..end];
    *offset = end;
    Ok(s)
}

fn take_u8(data: &[u8], offset: &mut usize, what: &str) -> Result<u8> {
    Ok(take_bytes(data, offset, 1, what)?[0])
}

fn take_u16(data: &[u8], offset: &mut usize, what: &str) -> Result<u16> {
    let mut b = [0u8; 2];
    b.copy_from_slice(take_bytes(data, offset, 2, what)?);
    Ok(u16::from_be_bytes(b))
}

fn take_u32(data: &[u8], offset: &mut usize, what: &str) -> Result<u32> {
    let mut b = [0u8; 4];
    b.copy_from_slice(take_bytes(data, offset, 4, what)?);
    Ok(u32::from_be_bytes(b))
}

fn take_u64(data: &[u8], offset: &mut usize, what: &str) -> Result<u64> {
    let mut b = [0u8; 8];
    b.copy_from_slice(take_bytes(data, offset, 8, what)?);
    Ok(u64::from_be_bytes(b))
}

impl ClientHello {
    /// Создать ClientHello
    pub fn new(
        connection_id: u64,
        x25519_public: [u8; 32],
        identity: &Identity,
        capabilities: Capabilities,
    ) -> Self {
        Self {
            version: crate::AETHER_VERSION,
            connection_id,
            supported_versions: vec![crate::AETHER_VERSION],
            aead: AeadAlgorithm::Aes256Gcm,
            x25519_public,
            kem_public: None,
            identity: *identity.hash(),
            identity_public_key: identity.public_key_bytes(),
            capabilities,
        }
    }

    /// Создать ClientHello с hybrid PQC (ML-KEM-768 публичный ключ).
    pub fn new_pqc(
        connection_id: u64,
        x25519_public: [u8; 32],
        kem_public: [u8; MLKEM768_PUBLIC_KEY_LEN],
        identity: &Identity,
        capabilities: Capabilities,
    ) -> Self {
        Self {
            version: crate::AETHER_VERSION,
            connection_id,
            supported_versions: vec![crate::AETHER_VERSION],
            aead: AeadAlgorithm::Aes256Gcm,
            x25519_public,
            kem_public: Some(kem_public),
            identity: *identity.hash(),
            identity_public_key: identity.public_key_bytes(),
            capabilities,
        }
    }

    /// Сериализовать в CBOR-like формат (упрощённый бинарный формат)
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);

        // Version (1 byte)
        buf.push(self.version);

        // Connection ID (8 bytes)
        buf.extend_from_slice(&self.connection_id.to_be_bytes());

        // Supported versions count + versions
        buf.push(self.supported_versions.len() as u8);
        for &v in &self.supported_versions {
            buf.push(v);
        }

        // AEAD algorithm (1 byte: 0x00 = AES-256-GCM, 0x01 = ChaCha20)
        buf.push(match self.aead {
            AeadAlgorithm::Aes256Gcm => 0x00,
            AeadAlgorithm::ChaCha20Poly1305 => 0x01,
        });

        // X25519 public key (32 bytes)
        buf.extend_from_slice(&self.x25519_public);

        // Identity hash (32 bytes)
        buf.extend_from_slice(&self.identity);

        // Identity Ed25519 public key (32 bytes)
        buf.extend_from_slice(&self.identity_public_key);

        // Capabilities (базовые)
        buf.push(if self.capabilities.multipath { 1 } else { 0 });
        buf.extend_from_slice(&self.capabilities.max_streams.to_be_bytes());
        buf.extend_from_slice(&self.capabilities.max_stream_data.to_be_bytes());
        buf.push(self.capabilities.ack_frequency);
        buf.extend_from_slice(&self.capabilities.idle_timeout_ms.to_be_bytes());

        // Capabilities (v0.2): PQC, realtime, CoS, latency budget
        buf.push(if self.capabilities.pqc_hybrid { 1 } else { 0 });
        buf.push(if self.capabilities.realtime_streams {
            1
        } else {
            0
        });
        buf.push(self.capabilities.delivery_classes);
        buf.push(if self.capabilities.latency_budget_ms.is_some() {
            1
        } else {
            0
        });
        if let Some(lb) = self.capabilities.latency_budget_ms {
            buf.extend_from_slice(&lb.to_be_bytes());
        }

        // Hybrid PQC: флаг наличия + публичный ключ ML-KEM-768
        match &self.kem_public {
            Some(pk) => {
                buf.push(0x01);
                buf.extend_from_slice(pk);
            }
            None => buf.push(0x00),
        }

        buf
    }

    /// Десериализовать из бинарного формата
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 80 {
            return Err(Error::ProtocolViolation(
                "ClientHello too short".to_string(),
            ));
        }

        let mut offset = 0;

        let version = take_u8(data, &mut offset, "ClientHello.version")?;
        let connection_id = take_u64(data, &mut offset, "ClientHello.connection_id")?;

        let versions_count = take_u8(data, &mut offset, "ClientHello.versions_count")? as usize;
        let mut supported_versions = Vec::with_capacity(versions_count);
        for _ in 0..versions_count {
            supported_versions.push(take_u8(data, &mut offset, "ClientHello.supported_version")?);
        }

        let aead = match take_u8(data, &mut offset, "ClientHello.aead")? {
            0x00 => AeadAlgorithm::Aes256Gcm,
            0x01 => AeadAlgorithm::ChaCha20Poly1305,
            _ => {
                return Err(Error::ProtocolViolation(
                    "Unknown AEAD algorithm".to_string(),
                ));
            }
        };

        let mut x25519_public = [0u8; 32];
        x25519_public.copy_from_slice(take_bytes(data, &mut offset, 32, "ClientHello.x25519")?);

        let mut identity = [0u8; 32];
        identity.copy_from_slice(take_bytes(data, &mut offset, 32, "ClientHello.identity")?);

        let mut identity_public_key = [0u8; 32];
        identity_public_key.copy_from_slice(take_bytes(
            data,
            &mut offset,
            32,
            "ClientHello.identity_public_key",
        )?);

        let multipath = take_u8(data, &mut offset, "ClientHello.multipath")? != 0;
        let max_streams = take_u32(data, &mut offset, "ClientHello.max_streams")?;
        let max_stream_data = take_u64(data, &mut offset, "ClientHello.max_stream_data")?;
        let ack_frequency = take_u8(data, &mut offset, "ClientHello.ack_frequency")?;
        let idle_timeout_ms = take_u64(data, &mut offset, "ClientHello.idle_timeout_ms")?;

        // Capabilities (v0.2): PQC, realtime, CoS, latency budget.
        // Поддерживаем оба формата: если пакет короткий (v0.1, без добавленных
        // полей) — дефолтные значения. Это даёт forward-compat со старыми пирами.
        let (mut pqc_hybrid, mut realtime_streams) = (false, false);
        let mut delivery_classes: u8 = 0x04; // BestEffort только
        let mut latency_budget_ms: Option<u32> = None;
        if data.len() >= offset + 4 {
            pqc_hybrid = data[offset] != 0;
            realtime_streams = data[offset + 1] != 0;
            delivery_classes = data[offset + 2];
            offset += 3;
            let has_lb = data[offset] != 0;
            offset += 1;
            if has_lb {
                if data.len() < offset + 4 {
                    return Err(Error::ProtocolViolation(
                        "ClientHello truncated latency budget".to_string(),
                    ));
                }
                latency_budget_ms = Some(u32::from_be_bytes([
                    data[offset],
                    data[offset + 1],
                    data[offset + 2],
                    data[offset + 3],
                ]));
                offset += 4;
            }
        }

        // Hybrid PQC public key (ML-KEM-768), если объявлен.
        let mut kem_public: Option<[u8; MLKEM768_PUBLIC_KEY_LEN]> = None;
        if data.len() > offset {
            let kem_flag = data[offset];
            offset += 1;
            if kem_flag == 0x01 {
                if data.len() < offset + MLKEM768_PUBLIC_KEY_LEN {
                    return Err(Error::ProtocolViolation(
                        "ClientHello truncated ML-KEM-768 key".to_string(),
                    ));
                }
                let mut pk = [0u8; MLKEM768_PUBLIC_KEY_LEN];
                pk.copy_from_slice(&data[offset..offset + MLKEM768_PUBLIC_KEY_LEN]);
                kem_public = Some(pk);
            }
        }

        Ok(Self {
            version,
            connection_id,
            supported_versions,
            aead,
            x25519_public,
            kem_public,
            identity,
            identity_public_key,
            capabilities: Capabilities {
                multipath,
                max_streams,
                max_stream_data,
                ack_frequency,
                idle_timeout_ms,
                pqc_hybrid,
                realtime_streams,
                delivery_classes,
                latency_budget_ms,
            },
        })
    }
}

/// ServerHello — ответ на ClientHello
#[derive(Debug, Clone)]
pub struct ServerHello {
    /// Версия протокола
    pub version: u8,
    /// Connection ID сервера
    pub source_connection_id: u64,
    /// Echo клиентского CID
    pub dest_connection_id: u64,
    /// X25519 эфемерный публичный ключ сервера
    pub x25519_public: [u8; 32],
    /// Identity сервера
    pub identity: [u8; 32],
    /// Публичный ключ Ed25519 сервера
    pub identity_public_key: [u8; 32],
    /// Подпись transcript'а (proof of identity)
    pub identity_proof: Vec<u8>,
    /// Возможности сервера (пересечение с клиентом)
    pub capabilities: Capabilities,
    /// ML-KEM-768 ciphertext (клиентский ключ), если включён hybrid PQC
    pub kem_ciphertext: Option<[u8; MLKEM768_CIPHERTEXT_LEN]>,
}

impl ServerHello {
    /// Создать ServerHello
    pub fn new(
        source_connection_id: u64,
        dest_connection_id: u64,
        x25519_public: [u8; 32],
        identity: &Identity,
        transcript: &[u8],
        capabilities: Capabilities,
    ) -> Self {
        let signature = identity.sign(transcript);
        Self {
            version: crate::AETHER_VERSION,
            source_connection_id,
            dest_connection_id,
            x25519_public,
            identity: *identity.hash(),
            identity_public_key: identity.public_key_bytes(),
            identity_proof: signature.to_bytes().to_vec(),
            capabilities,
            kem_ciphertext: None,
        }
    }

    /// Создать ServerHello с hybrid PQC (ML-KEM-768 ciphertext).
    pub fn new_pqc(
        source_connection_id: u64,
        dest_connection_id: u64,
        x25519_public: [u8; 32],
        kem_ciphertext: [u8; MLKEM768_CIPHERTEXT_LEN],
        identity: &Identity,
        transcript: &[u8],
        capabilities: Capabilities,
    ) -> Self {
        let signature = identity.sign(transcript);
        Self {
            version: crate::AETHER_VERSION,
            source_connection_id,
            dest_connection_id,
            x25519_public,
            identity: *identity.hash(),
            identity_public_key: identity.public_key_bytes(),
            identity_proof: signature.to_bytes().to_vec(),
            capabilities,
            kem_ciphertext: Some(kem_ciphertext),
        }
    }

    /// Сериализовать
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);

        buf.push(self.version);
        buf.extend_from_slice(&self.source_connection_id.to_be_bytes());
        buf.extend_from_slice(&self.dest_connection_id.to_be_bytes());
        buf.extend_from_slice(&self.x25519_public);
        buf.extend_from_slice(&self.identity);
        buf.extend_from_slice(&self.identity_public_key);

        // Proof length + proof
        buf.extend_from_slice(&(self.identity_proof.len() as u16).to_be_bytes());
        buf.extend_from_slice(&self.identity_proof);

        // Capabilities (базовые)
        buf.push(if self.capabilities.multipath { 1 } else { 0 });
        buf.extend_from_slice(&self.capabilities.max_streams.to_be_bytes());
        buf.extend_from_slice(&self.capabilities.max_stream_data.to_be_bytes());
        buf.push(self.capabilities.ack_frequency);
        buf.extend_from_slice(&self.capabilities.idle_timeout_ms.to_be_bytes());

        // Capabilities (v0.2): PQC, realtime, CoS, latency budget
        buf.push(if self.capabilities.pqc_hybrid { 1 } else { 0 });
        buf.push(if self.capabilities.realtime_streams {
            1
        } else {
            0
        });
        buf.push(self.capabilities.delivery_classes);
        buf.push(if self.capabilities.latency_budget_ms.is_some() {
            1
        } else {
            0
        });
        if let Some(lb) = self.capabilities.latency_budget_ms {
            buf.extend_from_slice(&lb.to_be_bytes());
        }

        // Hybrid PQC: флаг наличия + ciphertext ML-KEM-768
        match &self.kem_ciphertext {
            Some(ct) => {
                buf.push(0x01);
                buf.extend_from_slice(ct);
            }
            None => buf.push(0x00),
        }

        buf
    }

    /// Десериализовать
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut offset = 0;

        let version = take_u8(data, &mut offset, "ServerHello.version")?;
        let source_connection_id = take_u64(data, &mut offset, "ServerHello.source_connection_id")?;
        let dest_connection_id = take_u64(data, &mut offset, "ServerHello.dest_connection_id")?;

        let mut x25519_public = [0u8; 32];
        x25519_public.copy_from_slice(take_bytes(data, &mut offset, 32, "ServerHello.x25519")?);

        let mut identity = [0u8; 32];
        identity.copy_from_slice(take_bytes(data, &mut offset, 32, "ServerHello.identity")?);

        let mut identity_public_key = [0u8; 32];
        identity_public_key.copy_from_slice(take_bytes(
            data,
            &mut offset,
            32,
            "ServerHello.identity_public_key",
        )?);

        let proof_len = take_u16(data, &mut offset, "ServerHello.proof_len")? as usize;
        let identity_proof =
            take_bytes(data, &mut offset, proof_len, "ServerHello.identity_proof")?.to_vec();

        let multipath = take_u8(data, &mut offset, "ServerHello.multipath")? != 0;
        let max_streams = take_u32(data, &mut offset, "ServerHello.max_streams")?;
        let max_stream_data = take_u64(data, &mut offset, "ServerHello.max_stream_data")?;
        let ack_frequency = take_u8(data, &mut offset, "ServerHello.ack_frequency")?;
        let idle_timeout_ms = take_u64(data, &mut offset, "ServerHello.idle_timeout_ms")?;

        // Capabilities (v0.2): PQC, realtime, CoS, latency budget.
        // Обратная совместимость: короткий ServerHello (v0.1) → дефолты.
        let (mut pqc_hybrid, mut realtime_streams) = (false, false);
        let mut delivery_classes: u8 = 0x04; // BestEffort только
        let mut latency_budget_ms: Option<u32> = None;
        if data.len() >= offset + 4 {
            pqc_hybrid = data[offset] != 0;
            realtime_streams = data[offset + 1] != 0;
            delivery_classes = data[offset + 2];
            offset += 3;
            let has_lb = data[offset] != 0;
            offset += 1;
            if has_lb {
                if data.len() < offset + 4 {
                    return Err(Error::ProtocolViolation(
                        "ServerHello truncated latency budget".to_string(),
                    ));
                }
                latency_budget_ms = Some(u32::from_be_bytes([
                    data[offset],
                    data[offset + 1],
                    data[offset + 2],
                    data[offset + 3],
                ]));
                offset += 4;
            }
        }

        // Hybrid PQC ciphertext (ML-KEM-768), если объявлен.
        let mut kem_ciphertext: Option<[u8; MLKEM768_CIPHERTEXT_LEN]> = None;
        if data.len() > offset {
            let kem_flag = data[offset];
            offset += 1;
            if kem_flag == 0x01 {
                if data.len() < offset + MLKEM768_CIPHERTEXT_LEN {
                    return Err(Error::ProtocolViolation(
                        "ServerHello truncated ML-KEM-768 ciphertext".to_string(),
                    ));
                }
                let mut ct = [0u8; MLKEM768_CIPHERTEXT_LEN];
                ct.copy_from_slice(&data[offset..offset + MLKEM768_CIPHERTEXT_LEN]);
                kem_ciphertext = Some(ct);
            }
        }

        Ok(Self {
            version,
            source_connection_id,
            dest_connection_id,
            x25519_public,
            identity,
            identity_public_key,
            identity_proof,
            capabilities: Capabilities {
                multipath,
                max_streams,
                max_stream_data,
                ack_frequency,
                idle_timeout_ms,
                pqc_hybrid,
                realtime_streams,
                delivery_classes,
                latency_budget_ms,
            },
            kem_ciphertext,
        })
    }
}

/// Контекст handshake (состояние одной стороны)
pub struct HandshakeContext {
    /// Текущее состояние
    pub state: HandshakeState,
    /// Наш Connection ID (64 бита)
    pub our_connection_id: u64,
    /// Connection ID пира (64 бита)
    pub peer_connection_id: Option<u64>,
    /// Наш эфемерный X25519 приватный ключ
    pub x25519_secret: Option<EphemeralSecret>,
    /// Публичный ключ X25519 пира
    pub peer_x25519_public: Option<[u8; 32]>,
    /// Наш эфемерный ML-KEM-768 ключ (гибрид PQC), если создан.
    pub our_kem: Option<PqcKeypair>,
    /// ML-KEM-768 ciphertext пира (получен в ServerHello), если PQC.
    pub peer_kem_ciphertext: Option<[u8; MLKEM768_CIPHERTEXT_LEN]>,
    /// ML-KEM-768 shared secret, если этап encapsulate/decapsulate пройден.
    pub kem_shared: Option<[u8; 32]>,
    /// Transcript handshake
    pub transcript: Vec<u8>,
    /// Session key (после вычисления)
    pub session_key: Option<[u8; 32]>,
    /// Согласованные возможности
    pub capabilities: Option<Capabilities>,
    /// Identity пира
    pub peer_identity: Option<[u8; 32]>,
    /// Мы клиент?
    pub is_client: bool,
}

impl HandshakeContext {
    /// Создать контекст для клиента
    pub fn new_client(our_connection_id: u64) -> Self {
        Self {
            state: HandshakeState::Initial,
            our_connection_id,
            peer_connection_id: None,
            x25519_secret: None,
            peer_x25519_public: None,
            our_kem: None,
            peer_kem_ciphertext: None,
            kem_shared: None,
            transcript: Vec::new(),
            session_key: None,
            capabilities: None,
            peer_identity: None,
            is_client: true,
        }
    }

    /// Создать контекст для сервера
    pub fn new_server() -> Self {
        Self {
            state: HandshakeState::Initial,
            our_connection_id: 0, // будет установлен при создании ServerHello
            peer_connection_id: None,
            x25519_secret: None,
            peer_x25519_public: None,
            our_kem: None,
            peer_kem_ciphertext: None,
            kem_shared: None,
            transcript: Vec::new(),
            session_key: None,
            capabilities: None,
            peer_identity: None,
            is_client: false,
        }
    }

    /// Клиент: создать ClientHello и получить Frame для отправки
    pub fn create_client_hello(
        &mut self,
        identity: &Identity,
        capabilities: &Capabilities,
    ) -> Result<Frame> {
        // Генерируем X25519 эфемерную пару
        let (public, secret) = x25519_generate_keypair();
        self.x25519_secret = Some(secret);
        self.peer_x25519_public = None; // Пока не знаем публичный ключ сервера

        let hello = if capabilities.pqc_hybrid {
            // Hybrid PQC: локальная ML-KEM-768 пара, публичный ключ уходит в ClientHello.
            let pair = mlkem768_generate_keypair()?;
            let kem_public = pair.public_key;
            self.our_kem = Some(pair);
            ClientHello::new_pqc(
                self.our_connection_id,
                public,
                kem_public,
                identity,
                capabilities.clone(),
            )
        } else {
            ClientHello::new(
                self.our_connection_id,
                public,
                identity,
                capabilities.clone(),
            )
        };
        let hello_data = hello.encode();

        // Сохраняем наши локальные возможности — они понадобятся на этапе
        // проверки ServerHello (validation не даёт серверу добавлять классы,
        // которых у нас нет).
        self.capabilities = Some(capabilities.clone());

        // Добавляем в transcript
        self.transcript.extend_from_slice(b"ClientHello:");
        self.transcript.extend_from_slice(&hello_data);

        self.state = HandshakeState::HelloSent;

        Ok(Frame::new_long(
            FrameType::Initial,
            CONTROL_STREAM_ID,
            (self.our_connection_id >> 32) as u32, // truncated dest CID (нет пира ещё)
            self.our_connection_id,
            hello_data,
        ))
    }

    /// Сервер: обработать ClientHello и создать ServerHello
    pub fn handle_client_hello(
        &mut self,
        frame: &Frame,
        identity: &Identity,
        capabilities: &Capabilities,
    ) -> Result<Frame> {
        let hello = ClientHello::decode(&frame.payload)?;

        // Проверяем версию
        if !hello.supported_versions.contains(&crate::AETHER_VERSION) {
            return Err(Error::VersionNegotiation(format!(
                "Unsupported version: peer supports {:?}, we are v{}",
                hello.supported_versions,
                crate::AETHER_VERSION
            )));
        }

        // Сохраняем CID пира
        self.peer_connection_id = Some(hello.connection_id);
        self.our_connection_id = crypto::generate_connection_id();

        // Сохраняем публичный ключ пира
        self.peer_x25519_public = Some(hello.x25519_public);

        // Сохраняем identity пира
        self.peer_identity = Some(hello.identity);

        // Transcript
        self.transcript.extend_from_slice(b"ClientHello:");
        self.transcript.extend_from_slice(&frame.payload);

        // Генерируем X25519 эфемерную пару
        let (public, secret) = x25519_generate_keypair();
        self.x25519_secret = Some(secret);

        // Согласовываем capabilities (пересечение)
        let negotiated = capabilities.negotiate(&hello.capabilities);

        // Валидируем согласованный набор (CoS/realtime консистентность).
        // Обе стороны производят одинаковый `negotiated` → результат совпадает.
        capabilities.validate_negotiation(&negotiated)?;

        // Hybrid PQC: если клиент прислал публичный ML-KEM-768 ключ — инкапсулируем.
        let server_hello = match &hello.kem_public {
            Some(ek_pk) if negotiated.pqc_hybrid => {
                let (ct, ss) = crypto::mlkem768_encapsulate(ek_pk)?;
                self.kem_shared = Some(ss);
                ServerHello::new_pqc(
                    self.our_connection_id,
                    hello.connection_id,
                    public,
                    ct,
                    identity,
                    &self.transcript,
                    negotiated.clone(),
                )
            }
            _ => ServerHello::new(
                self.our_connection_id,
                hello.connection_id,
                public,
                identity,
                &self.transcript,
                negotiated.clone(),
            ),
        };
        let hello_data = server_hello.encode();

        // Добавляем ServerHello в transcript
        self.transcript.extend_from_slice(b"ServerHello:");
        self.transcript.extend_from_slice(&hello_data);

        // Вычисляем shared secret и session key
        self.derive_keys()?;

        self.capabilities = Some(negotiated);
        self.state = HandshakeState::KeysDerived;

        Ok(Frame::new_long(
            FrameType::Initial,
            CONTROL_STREAM_ID,
            (hello.connection_id >> 32) as u32,
            self.our_connection_id,
            hello_data,
        ))
    }

    /// Клиент: обработать ServerHello
    pub fn handle_server_hello(&mut self, frame: &Frame) -> Result<()> {
        let server_hello = ServerHello::decode(&frame.payload)?;

        // Сохраняем CID сервера
        self.peer_connection_id = Some(server_hello.source_connection_id);

        // Сохраняем публичный ключ сервера
        self.peer_x25519_public = Some(server_hello.x25519_public);

        // Сохраняем identity сервера
        self.peer_identity = Some(server_hello.identity);

        // Проверяем identity proof сервера ПЕРЕД добавлением ServerHello в transcript
        // (сервер подписал transcript без ServerHello)
        let proof_bytes: [u8; 64] = server_hello
            .identity_proof
            .as_slice()
            .try_into()
            .map_err(|_| Error::Crypto("Invalid signature length".to_string()))?;
        Identity::verify(
            &server_hello.identity_public_key,
            &self.transcript,
            &ed25519_dalek::Signature::from_bytes(&proof_bytes),
        )?;

        // Добавляем ServerHello в transcript
        self.transcript.extend_from_slice(b"ServerHello:");
        self.transcript.extend_from_slice(&frame.payload);

        // Hybrid PQC: если пришёл ciphertext — декапсулируем своим ML-KEM-768 ключом.
        if let Some(ct) = &server_hello.kem_ciphertext {
            let pair = self
                .our_kem
                .take()
                .ok_or_else(|| Error::InvalidState("No local ML-KEM key".to_string()))?;
            let ss = pair.decapsulate(ct)?;
            self.kem_shared = Some(ss);
        }

        // Вычисляем shared secret и session key
        self.derive_keys()?;

        // Согласованные возможности пришли от сервера: проверяем их на
        // согласованность тем же предикатом, что использовал сервер,
        // и убеждаемся, что сервер не изменил наш realtime-класс самовольно.
        let negotiated = &server_hello.capabilities;
        self.validate_negotiation_with(negotiated)?;

        self.capabilities = Some(server_hello.capabilities);
        self.state = HandshakeState::KeysDerived;

        Ok(())
    }

    /// Проверить согласованные возможности, полученные от сервера в ServerHello.
    /// `self.capabilities` к этому моменту — наши локальные возможности
    /// (ClientHello ещё не записан в `self.capabilities`).
    fn validate_negotiation_with(&self, negotiated: &Capabilities) -> Result<()> {
        // Предикат-проверка: realtime/CoS консистентность (та же, что на сервере).
        negotiated.validate_negotiation(negotiated)?;
        // Сервер обязан уважать наш realtime-класс: если мы просили Realtime,
        // а сервер его убрал из маски — так можно (его право), но запрещено
        // добавлять классы, которых у нас нет.
        let client_caps = &self
            .capabilities
            .as_ref()
            .ok_or_else(|| Error::InvalidState("ClientHello capabilities missing".to_string()))?;
        if negotiated.delivery_classes & !client_caps.delivery_classes != 0 {
            return Err(Error::VersionNegotiation(
                "ServerHello добавил delivery class, отсутствующий у клиента".to_string(),
            ));
        }
        Ok(())
    }

    /// Сервер: создать Finished
    pub fn create_finished(&self) -> Result<Frame> {
        let session_key = self
            .session_key
            .ok_or_else(|| Error::InvalidState("Session key not derived".to_string()))?;

        let peer_cid = self
            .peer_connection_id
            .ok_or_else(|| Error::InvalidState("Peer CID not known".to_string()))?;

        let finished = compute_finished(&session_key, &self.transcript);

        Ok(Frame::new_long(
            FrameType::Handshake,
            CONTROL_STREAM_ID,
            (peer_cid >> 32) as u32,
            self.our_connection_id,
            finished,
        ))
    }

    /// Проверить Finished от пира и создать свой Finished (клиент)
    pub fn handle_finished_and_respond(&mut self, frame: &Frame) -> Result<Frame> {
        let session_key = self
            .session_key
            .ok_or_else(|| Error::InvalidState("Session key not derived".to_string()))?;

        // Проверяем Finished пира
        verify_finished(&session_key, &self.transcript, &frame.payload)?;

        // Создаём свой Finished
        let finished = compute_finished(&session_key, &self.transcript);

        self.state = HandshakeState::Complete;

        let peer_cid = self
            .peer_connection_id
            .ok_or_else(|| Error::InvalidState("Peer CID not known".to_string()))?;

        Ok(Frame::new_long(
            FrameType::Handshake,
            CONTROL_STREAM_ID,
            (peer_cid >> 32) as u32,
            self.our_connection_id,
            finished,
        ))
    }

    /// Проверить Finished от пира (для сервера, который уже отправил свой Finished)
    pub fn verify_finished(&mut self, frame: &Frame) -> Result<()> {
        let session_key = self
            .session_key
            .ok_or_else(|| Error::InvalidState("Session key not derived".to_string()))?;

        verify_finished(&session_key, &self.transcript, &frame.payload)?;
        self.state = HandshakeState::Complete;
        Ok(())
    }

    /// Вычислить shared secret и session key
    fn derive_keys(&mut self) -> Result<()> {
        let our_secret = self
            .x25519_secret
            .take()
            .ok_or_else(|| Error::InvalidState("Our X25519 secret not set".to_string()))?;
        let peer_public = self
            .peer_x25519_public
            .ok_or_else(|| Error::InvalidState("Peer X25519 public not set".to_string()))?;

        let x25519_shared = x25519_dh(our_secret, &peer_public);

        // Hybrid PQC: если есть ML-KEM-768 shared secret — смешиваем через
        // hybrid_shared_secret (SHA-256("AETHER-hybrid-v0" ‖ x25519 ‖ kem)).
        // Иначе — классический X25519-only.
        let shared_secret: [u8; 32] = match self.kem_shared {
            Some(kem) => hybrid_shared_secret(&x25519_shared, &kem),
            None => x25519_shared,
        };

        let session_key = derive_session_key(&shared_secret, &self.transcript)?;

        self.session_key = Some(session_key);
        Ok(())
    }
}

// ────────────────────────────────────────────────────────────────────
// Tests
// ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn test_client_hello_encode_decode() {
        let id = Identity::generate();
        let hello = ClientHello::new(0xABCD, [0x42; 32], &id, Capabilities::default());

        let encoded = hello.encode();
        let decoded = ClientHello::decode(&encoded).unwrap();

        assert_eq!(decoded.version, crate::AETHER_VERSION);
        assert_eq!(decoded.connection_id, 0xABCD);
        assert_eq!(decoded.x25519_public, [0x42; 32]);
        assert_eq!(decoded.identity, *id.hash());
        assert!(decoded.capabilities.multipath);
    }

    #[test]
    fn test_server_hello_encode_decode() {
        let id = Identity::generate();
        let transcript = b"test transcript";
        let hello = ServerHello::new(
            0x1234,
            0x5678,
            [0x99; 32],
            &id,
            transcript,
            Capabilities::default(),
        );

        let encoded = hello.encode();
        let decoded = ServerHello::decode(&encoded).unwrap();

        assert_eq!(decoded.source_connection_id, 0x1234);
        assert_eq!(decoded.dest_connection_id, 0x5678);
        assert_eq!(decoded.x25519_public, [0x99; 32]);

        // Проверяем proof
        let proof_bytes: [u8; 64] = decoded
            .identity_proof
            .as_slice()
            .try_into()
            .expect("signature must be 64 bytes");
        let result = Identity::verify(
            &decoded.identity_public_key,
            transcript,
            &ed25519_dalek::Signature::from_bytes(&proof_bytes),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_full_handshake() {
        let client_id = Identity::generate();
        let server_id = Identity::generate();

        let mut client_ctx = HandshakeContext::new_client(0xAAAA);
        let mut server_ctx = HandshakeContext::new_server();

        // ClientHello
        let ch_frame = client_ctx
            .create_client_hello(&client_id, &Capabilities::default())
            .unwrap();

        // Server обрабатывает ClientHello → ServerHello
        let sh_frame = server_ctx
            .handle_client_hello(&ch_frame, &server_id, &Capabilities::default())
            .unwrap();

        // Client обрабатывает ServerHello
        client_ctx.handle_server_hello(&sh_frame).unwrap();

        // Client создаёт Finished
        let _cf_frame = client_ctx
            .handle_finished_and_respond(&Frame::new_long(
                FrameType::Handshake,
                0,
                0,
                0,
                b"dummy".to_vec(),
            ))
            .unwrap_err(); // Здесь нужен реальный Finished от сервера

        // Правильный порядок: сервер создаёт Finished
        let sf_frame = server_ctx.create_finished().unwrap();

        // Клиент проверяет Finished сервера и создаёт свой
        let cf_frame = client_ctx.handle_finished_and_respond(&sf_frame).unwrap();
        assert_eq!(client_ctx.state, HandshakeState::Complete);

        // Сервер проверяет Finished клиента
        server_ctx.verify_finished(&cf_frame).unwrap();
        assert_eq!(server_ctx.state, HandshakeState::Complete);

        // Оба имеют одинаковый session key
        assert_eq!(client_ctx.session_key, server_ctx.session_key);
    }

    #[test]
    fn test_capabilities_negotiation() {
        let client_id = Identity::generate();
        let server_id = Identity::generate();
        let mut client_ctx = HandshakeContext::new_client(0xAAAA);
        let mut server_ctx = HandshakeContext::new_server();

        let client_caps = Capabilities {
            multipath: true,
            max_streams: 1000,
            max_stream_data: 1_000_000,
            ack_frequency: 2,
            idle_timeout_ms: 60_000,
            pqc_hybrid: true,
            realtime_streams: true,
            delivery_classes: 0x07,
            latency_budget_ms: Some(200),
        };

        let server_caps = Capabilities {
            multipath: false,
            max_streams: 500,
            max_stream_data: 2_000_000,
            ack_frequency: 1,
            idle_timeout_ms: 30_000,
            pqc_hybrid: true,
            realtime_streams: false,
            delivery_classes: 0x03,
            latency_budget_ms: None,
        };

        let ch = client_ctx
            .create_client_hello(&client_id, &client_caps)
            .unwrap();
        let _sh = server_ctx
            .handle_client_hello(&ch, &server_id, &server_caps)
            .unwrap();

        let negotiated = server_ctx.capabilities.unwrap();
        assert!(!negotiated.multipath); // min(true, false)
        assert_eq!(negotiated.max_streams, 500); // min(1000, 500)
        assert_eq!(negotiated.max_stream_data, 1_000_000); // min(1M, 2M)
        assert_eq!(negotiated.idle_timeout_ms, 30_000); // min(60s, 30s)
        assert!(negotiated.pqc_hybrid); // and(true, true)
        assert!(!negotiated.realtime_streams); // and(true, false)
        assert_eq!(negotiated.delivery_classes, 0x03); // and(0x07, 0x03)
        assert_eq!(negotiated.latency_budget_ms, Some(200)); // or(Some, None)
    }

    #[test]
    fn test_negotiate_zero_delivery_classes_rejected() {
        // Сервер не поддерживает ни одного CoS класса — handshake отклоняется.
        let client_id = Identity::generate();
        let server_id = Identity::generate();
        let mut client_ctx = HandshakeContext::new_client(0xBEEF);
        let mut server_ctx = HandshakeContext::new_server();

        let ch = client_ctx
            .create_client_hello(&client_id, &Capabilities::default())
            .unwrap();

        let server_caps = Capabilities {
            delivery_classes: 0x00,
            ..Capabilities::default()
        };

        let err = server_ctx
            .handle_client_hello(&ch, &server_id, &server_caps)
            .unwrap_err();
        assert!(
            matches!(err, Error::VersionNegotiation(ref msg) if msg.contains("delivery classes")),
            "ожидали отказ из-за пустой CoS-маски, получили: {err:?}"
        );
        assert_eq!(server_ctx.state, HandshakeState::Initial);
    }

    #[test]
    fn test_negotiate_realtime_flag_without_class_rejected() {
        // reеaltime_streams=true, но бит Realtime убран из CoS-маски —
        // неконсистентный результат → отказ.
        let client_id = Identity::generate();
        let server_id = Identity::generate();
        let mut client_ctx = HandshakeContext::new_client(0xBEE1);
        let mut server_ctx = HandshakeContext::new_server();

        let client_caps = Capabilities {
            realtime_streams: true,
            ..Capabilities::default()
        };
        let server_caps = Capabilities {
            delivery_classes: 0x06, // Guaranteed | BestEffort, БЕЗ Realtime
            realtime_streams: true,
            ..Capabilities::default()
        };

        let ch = client_ctx
            .create_client_hello(&client_id, &client_caps)
            .unwrap();

        let err = server_ctx
            .handle_client_hello(&ch, &server_id, &server_caps)
            .unwrap_err();
        assert!(
            matches!(err, Error::VersionNegotiation(ref msg) if msg.contains("Realtime")),
            "ожидали отказ из-за realtime без класса, получили: {err:?}"
        );
    }

    #[test]
    fn test_client_rejects_server_adding_classes() {
        // Клиент объявляет только BestEffort; сервер в ServerHello добавляет
        // Realtime (которого у клиента нет) → клиент отклоняет.
        let client_id = Identity::generate();
        let server_id = Identity::generate();
        let mut client_ctx = HandshakeContext::new_client(0xBEE2);
        let mut server_ctx = HandshakeContext::new_server();

        let client_caps = Capabilities {
            delivery_classes: 0x04, // только BestEffort
            realtime_streams: false,
            ..Capabilities::default()
        };
        let server_caps = Capabilities {
            delivery_classes: 0x07, // Realtime | Guaranteed | BestEffort
            ..Capabilities::default()
        };

        let ch = client_ctx
            .create_client_hello(&client_id, &client_caps)
            .unwrap();
        // Сервер согласует честное пересечение (0x04) — это валидно.
        let sh = server_ctx
            .handle_client_hello(&ch, &server_id, &server_caps)
            .unwrap();
        assert_eq!(server_ctx.capabilities.unwrap().delivery_classes, 0x04);

        // Локальные возможности клиента всё ещё 0x04: злонамеренный сервер шлёт
        // маску, расширенную за пределы клиентской (negotiated = 0x07).
        let malicious = Capabilities {
            delivery_classes: 0x07,
            ..Capabilities::default()
        };
        let err = client_ctx
            .validate_negotiation_with(&malicious)
            .unwrap_err();
        assert!(
            matches!(err, Error::VersionNegotiation(ref m) if m.contains("добавил delivery class")),
            "клиент обязан отклонить расширенную сервером маску, получили: {err:?}"
        );

        // Честное пересечение (0x04) — валидно, клиент принимает ServerHello.
        client_ctx.handle_server_hello(&sh).unwrap();
    }

    #[test]
    fn test_negotiate_best_effort_only() {
        // Degradation по CoS: клиент хочет всё, сервер — только BestEffort.
        // Результат — BestEffort; это допустимый down-negotiation, не ошибка.
        let client_id = Identity::generate();
        let server_id = Identity::generate();
        let mut client_ctx = HandshakeContext::new_client(0xBEE3);
        let mut server_ctx = HandshakeContext::new_server();

        let ch = client_ctx
            .create_client_hello(&client_id, &Capabilities::default())
            .unwrap();
        let server_caps = Capabilities {
            delivery_classes: 0x04, // только BestEffort
            realtime_streams: false,
            ..Capabilities::default()
        };
        let _sh = server_ctx
            .handle_client_hello(&ch, &server_id, &server_caps)
            .unwrap();
        let negotiated = server_ctx.capabilities.unwrap();
        assert_eq!(negotiated.delivery_classes, 0x04);
        assert!(!negotiated.realtime_streams);
    }

    #[test]
    fn test_pqc_hybrid_full_handshake() {
        // Сквозной hybrid PQC handshake: обе стороны поддерживают ML-KEM-768.
        let client_id = Identity::generate();
        let server_id = Identity::generate();

        let mut client_ctx = HandshakeContext::new_client(0xAAAA);
        let mut server_ctx = HandshakeContext::new_server();

        let client_caps = Capabilities::default();
        assert!(client_caps.pqc_hybrid);

        let ch_frame = client_ctx
            .create_client_hello(&client_id, &client_caps)
            .unwrap();
        // ClientHello должен нести ML-KEM-768 публичный ключ.
        let ch = ClientHello::decode(&ch_frame.payload).unwrap();
        assert!(
            ch.kem_public.is_some(),
            "ClientHello должен нести ML-KEM-768 ключ"
        );

        let sh_frame = server_ctx
            .handle_client_hello(&ch_frame, &server_id, &client_caps)
            .unwrap();
        // ServerHello должен нести ML-KEM-768 ciphertext.
        let sh = ServerHello::decode(&sh_frame.payload).unwrap();
        assert!(
            sh.kem_ciphertext.is_some(),
            "ServerHello должен нести ML-KEM-768 ciphertext"
        );

        client_ctx.handle_server_hello(&sh_frame).unwrap();

        // Завершаем обмен Finished.
        let sf_frame = server_ctx.create_finished().unwrap();
        let cf_frame = client_ctx.handle_finished_and_respond(&sf_frame).unwrap();
        server_ctx.verify_finished(&cf_frame).unwrap();

        // Обе стороны получили одинаковый session key поверх hybrid секрета.
        assert_eq!(client_ctx.session_key, server_ctx.session_key);
        assert!(server_ctx.kem_shared.is_some());
    }

    #[test]
    fn test_version_mismatch() {
        let client_id = Identity::generate();
        let server_id = Identity::generate();
        let _client_ctx = HandshakeContext::new_client(0xAAAA);
        let mut server_ctx = HandshakeContext::new_server();

        // Создаём ClientHello с версией 5 (которую сервер не поддерживает)
        let (public, _secret) = x25519_generate_keypair();
        let mut hello = ClientHello::new(0xAAAA, public, &client_id, Capabilities::default());
        hello.version = 5;
        hello.supported_versions = vec![5];

        let hello_data = hello.encode();
        let frame = Frame::new_long(FrameType::Initial, 0, 0, 0xAAAA, hello_data);

        let result = server_ctx.handle_client_hello(&frame, &server_id, &Capabilities::default());
        assert!(result.is_err());
        match result {
            Err(Error::VersionNegotiation(_)) => {} // ожидаемо
            _ => panic!("Expected VersionNegotiation error"),
        }
    }

    // ── Regression: panic-free сетевой вход (fuzz-находка, см. REVIEW B5) ──
    // Пустой/короткий вход должен возвращать Err, а не паниковать.
    #[test]
    fn server_hello_decode_never_panics_on_short_input() {
        for bytes in [
            &b""[..],
            &[0u8][..],
            &[0u8; 10][..],
            &[0xffu8; 100][..],
            &[0x00, 0x01, 0x02][..],
        ] {
            let _ = ServerHello::decode(bytes);
        }
        assert!(ServerHello::decode(b"").is_err());
        assert!(ServerHello::decode(&[0u8; 10]).is_err());
    }

    #[test]
    fn client_hello_decode_never_panics_on_short_input() {
        for bytes in [
            &b""[..],
            &[0u8][..],
            &[0u8; 10][..],
            &[0xffu8; 100][..],
            &[0x00, 0x01, 0x02][..],
        ] {
            let _ = ClientHello::decode(bytes);
        }
        assert!(ClientHello::decode(b"").is_err());
    }

    // versions_count = 255 при фактической длине 80 байт:
    // цикл чтения версий упирается в конец — должно быть Err, а не panic
    // (до фикса — index out of bounds).
    #[test]
    fn client_hello_decode_large_versions_count_no_panic() {
        let mut input = vec![0u8; 80];
        input[0] = 0x00; // version
        input[9] = 0xff; // versions_count = 255
        assert!(ClientHello::decode(&input).is_err());

        // ServerHello: proof_len = 0xFFFF при коротком входе — Err, не panic.
        let mut sh = vec![0u8; 116];
        sh[113] = 0xff;
        sh[114] = 0xff; // proof_len = 0xFFFF
        assert!(ServerHello::decode(&sh).is_err());
    }
}
