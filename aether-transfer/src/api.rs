//! # API — REST-заглушки (без внешних серверов)
//!
//! Демо-эндпоинты Aether Transfer: `POST /send`, `POST /receive`,
//! `GET /status`. Всё в памяти, без HTTP-фреймворка — только сигнатуры,
//! чтобы крейт был чистым для тестов и доказывал конфигурацию API.

use crate::code::TransferCode;
use crate::config::TransferConfig;
use crate::sla::Sla;

/// Тело запроса `POST /send`.
#[derive(Debug, Clone, PartialEq)]
pub struct SendRequest {
    pub file_id: u32,
    pub data: Vec<u8>,
    pub sla: Sla,
}

/// Тело ответа `POST /send`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendResponse {
    pub code: TransferCode,
}

/// «Провести» передачу: в демо — просто закодировать TransferCode.
/// Возвращает одноразовый код доступа к файлу.
pub fn api_send(req: &SendRequest, cfg: &TransferConfig) -> SendResponse {
    let _ = cfg;
    let code = TransferCode::new([0u8; 32], req.file_id);
    SendResponse { code }
}

/// Заглушка `POST /receive` — просто возвращает подтверждение.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveResponse {
    pub ok: bool,
    pub file_id: u32,
}

pub fn api_receive(code: &TransferCode) -> ReceiveResponse {
    ReceiveResponse {
        ok: true,
        file_id: code.file_id(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TransferConfig;

    #[test]
    fn api_send_returns_code() {
        let cfg = TransferConfig::default();
        let req = SendRequest {
            file_id: 1,
            data: vec![0xAB; 64 * 1024],
            sla: Sla::new(60, 0.2),
        };
        let resp = api_send(&req, &cfg);
        assert_eq!(resp.code.file_id(), 1);
    }

    #[test]
    fn api_receive_ok() {
        let code = TransferCode::new([1u8; 32], 42);
        let resp = api_receive(&code);
        assert!(resp.ok);
        assert_eq!(resp.file_id, 42);
    }
}
