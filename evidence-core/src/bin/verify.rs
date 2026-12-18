//! `evidence-verify` — the offline verifier.
//!
//! ```bash
//! evidence-verify --receipt receipt.json --key <64 hex> [--key-id k1] [--require-signature] [--json]
//! ```
//!
//! Exit codes (`spec/errors-v1.md` §2.5): `0` no problems, `1` at least one
//! problem, `2` usage error. No network, no account, no vendor.

use std::process::ExitCode;

use evidence_core::{check_json, CheckOptions};

const USAGE: &str = "\
usage: evidence-verify --receipt <path|-> [--key <64 hex>] [--key-id <id>]
                       [--require-signature] [--json]

  --receipt <path>      receipt file, or - for stdin
  --key <hex>           issuer Ed25519 public key (64 hex chars)
  --key-id <id>         expected signature.key_id
  --require-signature   fail when the receipt is unsigned
  --json                machine-readable report
  -h, --help            this text

exit: 0 accepted, 1 refused, 2 usage error. Codes: spec/errors-v1.md";

struct Args {
    receipt: Option<String>,
    key: Option<String>,
    key_id: Option<String>,
    require_signature: bool,
    json: bool,
    help: bool,
}

fn parse(args: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut parsed = Args {
        receipt: None,
        key: None,
        key_id: None,
        require_signature: false,
        json: false,
        help: false,
    };
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => parsed.help = true,
            "--json" => parsed.json = true,
            "--require-signature" => parsed.require_signature = true,
            "--receipt" => {
                parsed.receipt = Some(args.next().ok_or("--receipt needs a value")?);
            }
            "--key" => parsed.key = Some(args.next().ok_or("--key needs a value")?),
            "--key-id" => parsed.key_id = Some(args.next().ok_or("--key-id needs a value")?),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(parsed)
}

fn main() -> ExitCode {
    let args = match parse(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{error}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if args.help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let Some(path) = args.receipt.as_deref() else {
        eprintln!("--receipt is required\n\n{USAGE}");
        return ExitCode::from(2);
    };

    let raw = match read_receipt(path) {
        Ok(raw) => raw,
        Err(error) => {
            eprintln!("cannot read {path}: {error}");
            return ExitCode::from(2);
        }
    };

    let options = CheckOptions {
        public_key_hex: args.key.as_deref(),
        expected_key_id: args.key_id.as_deref(),
        require_signature: args.require_signature,
        ..CheckOptions::default()
    };
    let report = check_json(&raw, &options);

    if args.json {
        let problems: Vec<_> = report
            .problems
            .iter()
            .map(|problem| {
                serde_json::json!({
                    "code": problem.code.as_str(),
                    "message": problem.message,
                    "path": problem.path,
                })
            })
            .collect();
        let document = serde_json::json!({
            "ok": report.ok(),
            "spec": report.spec,
            "digest": report.digest,
            "problems": problems,
        });
        println!("{}", serde_json::to_string_pretty(&document).expect("json"));
    } else if report.ok() {
        println!("accepted");
        if let Some(digest) = &report.digest {
            println!("digest {digest}");
        }
    } else {
        for problem in &report.problems {
            eprintln!("{problem}");
        }
    }

    if report.ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn read_receipt(path: &str) -> std::io::Result<String> {
    use std::io::Read;
    if path == "-" {
        let mut buffer = String::new();
        std::io::stdin().read_to_string(&mut buffer)?;
        return Ok(buffer);
    }
    std::fs::read_to_string(path)
}
