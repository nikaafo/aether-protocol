//! # Aether Transfer Daemon — CLI-бин
//!
//! `aether-transferd` — автономный демон защищённой доставки под SLA:
//! релей подписывает `SlaObligation`, гоняет через кодированный канал (`duct` +
//! erasure) и сверяет факт доставки с обязательством.
//!
//! Команды:
//! - `send <file_id> <deadline_secs> <loss_pct>` — передать файл под SLA;
//! - `recv <code>` — получить файл по коду;
//! - `status` — состояние узла.
//!
//! Пример:
//! ```text
//! aether-transferd send 1 60 0.3
//! ```

use std::process::exit;

use aether_transfer::cli;
use aether_transfer::config::TransferConfig;

/// Точка входа: разобрать argv, делегировать CLI, напечатать результат.
fn main() {
    let cfg = TransferConfig::default();
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.is_empty() {
        eprintln!("usage: aether-transferd <send|recv|status>");
        exit(2);
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    let out = cli::handle(cmd, rest, &cfg);
    println!("{out}");
}
