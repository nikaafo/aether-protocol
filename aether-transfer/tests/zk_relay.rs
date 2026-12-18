//! # Zero-knowledge relay: релей видит только шифротекст
//!
//! Конформанс §11.1: дамп хранилища релея не содержит открытого текста.
//! Проверяем всю цепочку «как есть»: E2EKey (X25519+AES-256-GCM) → чанк
//! шифротекста → store & forward релея → wire-конверт EXT_TRANSFER (0x07).
//! Ни на одном шаге релей не получает ни file_key, ни открытый текст.

use aether_core::framing::{ExtType, Frame};
use aether_relay::store::{Store, transfer_shard_id};
use aether_transfer::crypto::E2EKey;
use aether_transfer::wire::{TransferEnvelope, TransferTag};
use sha2::{Digest, Sha256};

fn chunk_hash(ct: &[u8]) -> [u8; 32] {
    Sha256::digest(ct).into()
}

/// Шифротекст ≠ открытый текст; расшифровка возвращает исходные байты.
#[test]
fn ciphertext_hides_plaintext_but_decrypts() {
    let key = E2EKey::generate();
    let plaintext: Vec<u8> = (0..64 * 1024).map(|i| (i % 253) as u8).collect();

    let ct = key.encrypt(&plaintext);
    assert_ne!(&ct[..], &plaintext[..], "шифротекст обязан отличаться");
    assert_ne!(
        &ct[12..44],
        &plaintext[..32],
        "нет открытого текста даже в начале"
    );

    let back = key.decrypt(&ct).expect("расшифровка своим ключом");
    assert_eq!(back, plaintext);
}

/// Чужой ключ не расшифровывает: relay/посторонний не читает содержимое.
#[test]
fn foreign_key_cannot_decrypt() {
    let owner = E2EKey::generate();
    let stranger = E2EKey::generate();
    let ct = owner.encrypt(b"aether zero-knowledge assertion");

    match stranger.decrypt(&ct) {
        None => {} // GCM отверг тег — ожидаемо
        Some(other) => assert_ne!(other, b"aether zero-knowledge assertion".to_vec()),
    }
}

/// Полный путь релея: хранит только ciphertext + hash, отдаёт по id.
#[test]
fn relay_store_keeps_only_ciphertext() {
    let key = E2EKey::generate();
    let plaintext = b"file-chunk-0-payload".to_vec();
    let ct = key.encrypt(&plaintext);
    let hash = chunk_hash(&ct);

    let mut store = Store::new(3600);
    let id = transfer_shard_id(77, 0);
    let reference = store.put(id, ct.clone());

    assert_eq!(reference, id);
    assert_eq!(store.count(), 1);

    // То, что лежит в store — это шифротекст и его хэш, но не открытый текст.
    let entry = store.peek(id).expect("чанк в store");
    assert_eq!(entry.data, ct);
    assert_eq!(chunk_hash(&entry.data), hash, "hash шифротекста стабилен");
    assert!(
        !entry.data.starts_with(b"file-chunk"),
        "открытого текста нет"
    );

    // Получатель забирает и расшифровывает.
    let taken = store.take(id).expect("забрали по коду");
    assert_eq!(key.decrypt(&taken.data).unwrap(), plaintext);
    assert_eq!(store.count(), 0, "после доставки чанк освобождён");
}

/// Wire-слой: конверт Transfer несёт только шифротекст внутри EXT_TRANSFER.
#[test]
fn wire_envelope_carries_ciphertext_only() {
    let key = E2EKey::generate();
    let plaintext = b"envelope-payload".to_vec();
    let ct = key.encrypt(&plaintext);

    let envelope = TransferEnvelope {
        tag: TransferTag::Chunk,
        file_id: 99,
        payload: ct.clone(),
    };

    // Вкладываем конверт в Aether-кадр и читаем обратно.
    let ext = envelope.to_aether_extension();
    assert_eq!(ext.ext_type, ExtType::Transfer);

    let mut frame = Frame::data(1, 0x1, 0, vec![]);
    frame.add_extension(ext);
    let decoded_frame = Frame::decode(&frame.encode()).unwrap();

    let ext2 = decoded_frame
        .extensions
        .iter()
        .find(|e| e.ext_type == ExtType::Transfer)
        .expect("EXT_TRANSFER в кадре");
    let round = TransferEnvelope::from_aether_extension(ext2).expect("конверт распознан");

    assert_eq!(round.tag, TransferTag::Chunk);
    assert_eq!(round.file_id, 99);
    assert_eq!(round.payload, ct, "по проводу идёт ровно шифротекст");
    assert_ne!(round.payload, plaintext, "и никогда — открытый текст");

    // Чужой extension-тип не выдаётся за Transfer (анти-spoof).
    let alien = TransferEnvelope::from_aether_extension(&aether_core::framing::Extension::new(
        ExtType::Priority,
        vec![1, 0, 0, 0, 1],
    ));
    assert!(alien.is_none());
}
