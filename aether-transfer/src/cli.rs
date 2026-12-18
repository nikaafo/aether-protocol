//! # CLI — командная строка Aether Transfer
//!
//! `aether-transferd` — простой CLI для демо:
//! - `send <file_id> <deadline> <loss>` — запустить передачу под SLA;
//! - `recv <code>` — получить файл по одноразовому коду;
//! - `status` — статус узла.

use crate::api::{ReceiveResponse, SendRequest, api_receive};
use crate::config::TransferConfig;
use crate::sla::Sla;

/// Обработать CLI-команду; возвращает строку для печати.
pub fn handle(cmd: &str, args: &[String], cfg: &TransferConfig) -> String {
    match cmd {
        "send" => {
            if args.len() < 3 {
                return "usage: send <file_id> <deadline_secs> <loss_pct>".to_string();
            }
            let file_id: u32 = args[0].parse().unwrap_or(0);
            let deadline: u64 = args[1].parse().unwrap_or(cfg.default_deadline_secs);
            let loss: f64 = args[2].parse().unwrap_or(cfg.default_loss_pct);
            let sla = Sla::new(deadline, loss);
            let req = SendRequest {
                file_id,
                data: vec![0u8; 1024],
                sla,
            };
            let resp = crate::api::api_send(&req, cfg);
            format!("send ok: file {} code {}", file_id, resp.code.encode())
        }
        "recv" => {
            if args.is_empty() {
                return "usage: recv <file_id>".to_string();
            }
            let file_id: u32 = args[0].parse().unwrap_or(0);
            let code = crate::code::TransferCode::new([0u8; 32], file_id);
            let ReceiveResponse { ok, .. } = api_receive(&code);
            format!("recv {}: ok={}", file_id, ok)
        }
        "status" => format!("node {} @ {}", cfg.node_id, cfg.relay_addr),
        _ => "usage: send|recv|status".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_send() {
        let cfg = TransferConfig::default();
        let out = handle("send", &["1".into(), "3600".into(), "0.2".into()], &cfg);
        assert!(out.starts_with("send ok"), "got: {out}");
    }

    #[test]
    fn cli_recv_and_status() {
        let cfg = TransferConfig::default();
        let out = handle("recv", &["7".into()], &cfg);
        assert!(out.contains("ok=true"), "got: {out}");
        let s = handle("status", &[], &cfg);
        assert!(s.contains("aether-transfer"), "got: {s}");
    }
}
