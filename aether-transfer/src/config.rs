//! # Конфигурация Aether Transfer
//!
//! Типичная конфигурация передающего/принимающего узла Transfer.

/// Конфигурация узла Aether Transfer.
#[derive(Debug, Clone, PartialEq)]
pub struct TransferConfig {
    /// Идентификатор узла (Ed25519 public key, hex).
    pub node_id: String,
    /// Адрес relay-узла (UDP, канальный).
    pub relay_addr: String,
    /// Размер блока erasure (байт).
    pub block_size: usize,
    /// SLA по умолчанию: дедлайн (сек).
    pub default_deadline_secs: u64,
    /// SLA по умолчанию: допустимая потеря.
    pub default_loss_pct: f64,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            node_id: "aether-transfer-default".into(),
            relay_addr: "127.0.0.1:9000".into(),
            block_size: 64 * 1024,
            default_deadline_secs: 30,
            default_loss_pct: 0.30,
        }
    }
}
