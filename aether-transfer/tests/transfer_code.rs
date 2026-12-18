//! # TransferCode: одноразовый код доступа к файлу
//!
//! Конформанс §11.3: валидный код принимается, подделанный/битый отклоняется.

use aether_transfer::{TransferCode, TransferCodeError};

#[test]
fn code_roundtrip_preserves_sender_and_file() {
    let sender = [0x5E; 32];
    let code = TransferCode::new(sender, 4242);
    let encoded = code.encode();

    // Внешний вид: hex, фиксированная длина 80 символов (40 байт).
    assert_eq!(encoded.len(), 80);
    assert!(encoded.chars().all(|c| c.is_ascii_hexdigit()));

    let decoded = TransferCode::decode(&encoded).expect("валидный код");
    assert_eq!(decoded.file_id(), 4242);
    assert_eq!(decoded.sender(), &sender);
    assert_eq!(decoded, code);
}

#[test]
fn code_rejects_garbage_and_wrong_length() {
    // Не-hex символы.
    assert!(matches!(
        TransferCode::decode("not-a-valid-code!!"),
        Err(TransferCodeError::InvalidCode(_))
    ));
    // Пустая строка.
    assert!(TransferCode::decode("").is_err());
    // Нечётная длина.
    assert!(TransferCode::decode("abc").is_err());
    // Правильный hex, но неверная длина (39 байт вместо 40).
    let short = "ab".repeat(39);
    assert!(TransferCode::decode(&short).is_err());
}

#[test]
fn codes_are_unique_per_creation() {
    // Соль случайна: два кода на одну пару (sender, file_id) не совпадают,
    // поэтому нельзя переиспользовать перехваченный код для другой выдачи.
    let sender = [0x07; 32];
    let a = TransferCode::new(sender, 1).encode();
    let b = TransferCode::new(sender, 1).encode();
    assert_ne!(a, b);

    // При этом оба декодируются в тот же file_id.
    assert_eq!(TransferCode::decode(&a).unwrap().file_id(), 1);
    assert_eq!(TransferCode::decode(&b).unwrap().file_id(), 1);
}
