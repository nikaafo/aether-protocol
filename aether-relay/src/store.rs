//! # Store & Forward (Aether Relay)
//!
//! Репозиторий чанков Aether Transfer на релейной роли: operator-релеи и
//! вспомогательные узлы хранят **только ciphertext** (Transfer-чанки), чтобы
//! переживать разрывы и многолучевые повторы. После успешной доставки чанк
//! освобождается; независимо — выводится по TTL.
//!
//! Здесь живёт *store-функция*, а сам L7 Transfer sdk — в отдельном
//! `aether-transfer` (легко переиспользовать роль реле независимой).

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// ссылка на хранящийся shard/чанк (TransferShardId)
pub type ShardRef = u64;

/// 64-битный идентификатор переданного чанка: верхние 32 бита — file_id,
/// нижние — ordinal (slice_idx) внутри файла
pub type TransferShardId = u64;

/// собрать TransferShardId из (file_id, slice_idx)
pub fn transfer_shard_id(file_id: u32, slice_idx: u32) -> u64 {
    ((file_id as u64) << 32) | (slice_idx as u64)
}

/// Эта запись store содержит один чанк (ciphertext) файла Transfer
#[derive(Debug, Clone)]
pub struct ShardEntry {
    /// идентификатор чанка (TransferShardId)
    pub id: u64,
    /// ciphertext-контент (полезная нагрузка Transfer-чанка)
    pub data: Vec<u8>,
    /// монотонный Unix-момент, когда запись была сохранена (сек)
    pub stored_at: u64,
}

/// store & forward-репозиторий
pub struct Store {
    entries: HashMap<u64, ShardEntry>,
    /// TTL в секундах: после него запись убирается
    ttl_secs: u64,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Store {
    /// создать пустой store с TTL-выдержкой
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            entries: HashMap::new(),
            ttl_secs,
        }
    }

    /// положить чанк в store; перезаписывает по id, возвращает ShardRef
    pub fn put(&mut self, id: u64, data: Vec<u8>) -> ShardRef {
        let now = now_unix_secs();
        self.entries.insert(
            id,
            ShardEntry {
                id,
                data,
                stored_at: now,
            },
        );
        id
    }

    /// получить чанк по id без удаления (None — нет записи)
    pub fn peek(&self, id: u64) -> Option<&ShardEntry> {
        self.entries.get(&id)
    }

    /// забрать чанк и удалить его (None — нет записи)
    pub fn take(&mut self, id: u64) -> Option<ShardEntry> {
        self.entries.remove(&id)
    }

    /// количество хранящихся чанков
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// вывести записи, старше TTL, из store; возвращает сколько удалено
    pub fn evict_expired(&mut self) -> u64 {
        let now = now_unix_secs();
        let expired: Vec<u64> = self
            .entries
            .keys()
            .filter(|id| {
                self.entries
                    .get(id)
                    .map(|e| now.saturating_sub(e.stored_at) > self.ttl_secs)
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        let removed = expired.len() as u64;
        for id in expired {
            self.entries.remove(&id);
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_peek_take() {
        let mut s = Store::new(3600);
        let id = transfer_shard_id(7, 0);
        let shard_ref = s.put(id, [0xAAu8, 0xBB, 0xCC].to_vec());
        assert_eq!(shard_ref, id);
        assert_eq!(s.count(), 1);
        assert_eq!(s.peek(id).unwrap().data, [0xAA, 0xBB, 0xCC]);
        let taken = s.take(id).unwrap();
        assert_eq!(taken.data, [0xAA, 0xBB, 0xCC]);
        assert_eq!(s.count(), 0);
        assert!(s.peek(id).is_none());
    }

    #[test]
    fn ttl_evicts() {
        let mut s = Store::new(1);
        let id = transfer_shard_id(1, 2);
        s.put(id, vec![0x00, 0x01]);
        // TTL=1 сек; подход — принудительно «состарить» запись,
        // используя приватное поле stored_at в пределах модуля.
        s.entries.get_mut(&id).unwrap().stored_at = now_unix_secs() - 10; // устарела
        let removed = s.evict_expired();
        assert_eq!(removed, 1);
        assert_eq!(s.count(), 0);
    }
}
