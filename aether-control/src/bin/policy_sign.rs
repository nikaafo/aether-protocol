//! Подписать (или проверить) policy bundle.
//!
//! ```bash
//! cargo run -p aether-control --bin aether-policy-sign -- \
//!   --key <64 hex seed> --key-id acme-policy-2026 --in bundle.json --out signed.json
//!
//! cargo run -p aether-control --bin aether-policy-sign -- \
//!   --verify --public-key <64 hex> --in signed.json
//! ```
//!
//! Секрет читается из аргумента или `CONTROL_POLICY_SIGNING_KEY`, чтобы не
//! тащить ключ в историю шелла. Ничего не печатает, кроме результата.

use std::process::exit;

use aether_control::policy_bundle::PolicyBundle;
use aether_control::receipt::{parse_public_key, ReceiptSigner};

fn usage() -> ! {
    eprintln!(
        "usage:\n  aether-policy-sign --key <64 hex> --key-id <id> --in <bundle.json> [--out <file>]\n  \
         aether-policy-sign --verify --public-key <64 hex> --in <bundle.json>"
    );
    exit(2)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut key: Option<String> = std::env::var("CONTROL_POLICY_SIGNING_KEY").ok();
    let mut key_id: Option<String> = std::env::var("CONTROL_POLICY_SIGNING_KEY_ID").ok();
    let mut public_key: Option<String> = std::env::var("CONTROL_POLICY_PUBLIC_KEY").ok();
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut verify = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--key" => key = args.next(),
            "--key-id" => key_id = args.next(),
            "--public-key" => public_key = args.next(),
            "--in" => input = args.next(),
            "--out" => output = args.next(),
            "--verify" => verify = true,
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown argument {other}");
                usage();
            }
        }
    }

    let input = input.unwrap_or_else(|| usage());
    let bundle = match PolicyBundle::load(&input) {
        Ok(bundle) => bundle,
        Err(error) => {
            eprintln!("error: {input}: {error}");
            exit(1);
        }
    };

    if verify {
        let hex_key = public_key.unwrap_or_else(|| {
            eprintln!("error: --verify needs --public-key <64 hex>");
            exit(2);
        });
        let key = match parse_public_key(&hex_key) {
            Ok(key) => key,
            Err(error) => {
                eprintln!("error: {error}");
                exit(2);
            }
        };
        match bundle.verify(&key) {
            Ok(()) => {
                println!(
                    "OK policy bundle {} v{} ({} policies, key_id {})",
                    bundle.org_id,
                    bundle.version,
                    bundle.policies.len(),
                    bundle.key_id().unwrap_or("-")
                );
            }
            Err(error) => {
                eprintln!("FAIL policy bundle: {error}");
                exit(1);
            }
        }
        return;
    }

    let hex_seed = key.unwrap_or_else(|| {
        eprintln!("error: --key <64 hex seed> или CONTROL_POLICY_SIGNING_KEY");
        exit(2);
    });
    let key_id = key_id.unwrap_or_else(|| {
        eprintln!("error: --key-id <published key id>");
        exit(2);
    });
    let signer = match ReceiptSigner::from_hex(key_id, &hex_seed) {
        Ok(signer) => signer,
        Err(error) => {
            eprintln!("error: {error}");
            exit(2);
        }
    };
    let signed = bundle.sign(&signer);
    let body = serde_json::to_string_pretty(&signed).expect("bundle serializes");
    match output {
        Some(path) => {
            if let Err(error) = std::fs::write(&path, body + "\n") {
                eprintln!("error: {path}: {error}");
                exit(1);
            }
            println!(
                "signed {path} (key_id {}, public key {})",
                signer.key_id,
                signer.public_hex()
            );
        }
        None => println!("{body}"),
    }
}
