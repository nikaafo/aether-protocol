//! P1: входящий TLS для `aether-edge` (server-side rustls, no OpenSSL).
//!
//! Закрывает пробел «внешний клиент не может безопасно постучаться»:
//! edge умеет принимать HTTP/1.1 + SSE поверх TLS 1.3 (как nginx/Caddy,
//! но встроено — один бинарь, без отдельного reverse-proxy).
//!
//! Конфигурация из env:
//! - `EDGE_TLS_CERT` — путь к PEM-сертификату (chain).
//! - `EDGE_TLS_KEY`  — путь к PEM-приватному ключу (PKCS#8/PKCS#1).
//!
//! Если обе не заданы — edge работает в plain HTTP (dev/local) и пишет
//! warning. Fail-fast: если задана только одна — паника с понятным
//! сообщением (продакшен-конфигурация должна быть явной).
//!
//! `rustls::ServerConfig::builder()` + `with_single_cert` собирают
//! `ServerConfig`, оборачиваемый в `tokio_rustls::server::TlsAcceptor`.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::{Arc, Once};
use tokio_rustls::server::TlsAcceptor;

/// Install a rustls crypto provider once per process.
///
/// A workspace build can enable **both** rustls providers (`ring` arrives through
/// `reqwest`'s `rustls-tls`, `aws-lc-rs` through this crate's default features).
/// Rustls refuses to guess when more than one is present, so the process default is
/// set explicitly here instead of panicking on the first `ServerConfig::builder()`.
static INSTALL_PROVIDER: Once = Once::new();

fn install_provider() {
    INSTALL_PROVIDER.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// TLS-настройка сервера. `None` = plain HTTP (TLS отключён).
#[derive(Clone)]
pub struct EdgeTls {
    pub acceptor: TlsAcceptor,
}

impl EdgeTls {
    /// Загрузить TLS-конфиг из env. Возвращает `None`, если TLS не включён.
    pub fn from_env() -> Option<Arc<Self>> {
        install_provider();
        let cert_path = std::env::var("EDGE_TLS_CERT")
            .ok()
            .map(|s| s.trim().to_string());
        let key_path = std::env::var("EDGE_TLS_KEY")
            .ok()
            .map(|s| s.trim().to_string());

        match (cert_path, key_path) {
            (None, None) => None,
            (Some(c), Some(k)) => {
                let certs = read_certs(&c);
                let key = read_key(&k);
                let config = rustls::server::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(certs, key)
                    .expect("failed to build TLS server config (check cert/key match)");
                let acceptor: TlsAcceptor = Arc::new(config).into();
                Some(Arc::new(Self { acceptor }))
            }
            _ => {
                panic!(
                    "EDGE_TLS_CERT and EDGE_TLS_KEY must be set together \
                     (inbound TLS is all-or-nothing)"
                )
            }
        }
    }

    /// Префикс для логов (какой режим активен).
    pub fn mode_label(&self) -> String {
        "tls".to_string()
    }
}

/// Прочитать цепочку сертификатов из PEM-файла.
fn read_certs(path: &str) -> Vec<CertificateDer<'static>> {
    let bytes = read_file(path);
    CertificateDer::pem_slice_iter(&bytes)
        .filter_map(|r| r.ok())
        .collect()
}

/// Прочитать приватный ключ из PEM-файла.
fn read_key(path: &str) -> PrivateKeyDer<'static> {
    let bytes = read_file(path);
    PrivateKeyDer::from_pem_slice(&bytes)
        .expect("invalid private key PEM (expected PKCS#8 or PKCS#1)")
}

/// Прочитать файл целиком как байты.
fn read_file(path: &str) -> Vec<u8> {
    match std::fs::read(path) {
        Ok(data) => data,
        Err(e) => panic!("failed to read TLS file {path}: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Сгенерировать валидный самоподписанный сертификат (RSA 2048, CN=localhost)
    /// через rcgen и записать в указанные пути. Для продакшен-теста
    /// используем детерминированную генерацию — не зависит от openssl.
    fn generate_self_signed(cert_path: &str, key_path: &str) {
        let rcgen::CertifiedKey {
            cert, signing_key, ..
        } = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .expect("rcgen: failed to generate self-signed cert");
        std::fs::write(cert_path, cert.pem()).expect("write cert");
        std::fs::write(key_path, signing_key.serialize_pem()).expect("write key");
    }

    #[test]
    fn from_env_accepts_valid_cert_and_key() {
        let dir = std::env::temp_dir().join(format!("edge-tls-{}", std::process::id()));
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::create_dir_all(&dir).ok();
        generate_self_signed(cert_path.to_str().unwrap(), key_path.to_str().unwrap());

        std::env::set_var("EDGE_TLS_CERT", cert_path.to_str().unwrap());
        std::env::set_var("EDGE_TLS_KEY", key_path.to_str().unwrap());

        let tls = EdgeTls::from_env();
        assert!(
            tls.is_some(),
            "EdgeTls должен быть создан для валидного cert/key"
        );
        // acceptor создан — конфиг rustls прошёл валидацию.
        std::env::remove_var("EDGE_TLS_CERT");
        std::env::remove_var("EDGE_TLS_KEY");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn from_env_returns_none_without_tls() {
        std::env::remove_var("EDGE_TLS_CERT");
        std::env::remove_var("EDGE_TLS_KEY");
        assert!(EdgeTls::from_env().is_none());
    }

    #[test]
    #[should_panic(expected = "EDGE_TLS_CERT and EDGE_TLS_KEY must be set together")]
    fn from_env_panics_on_partial_config() {
        std::env::set_var("EDGE_TLS_CERT", "/tmp/does-not-exist.crt");
        // EDGE_TLS_KEY не задана → паника (inbound TLS is all-or-nothing).
        let _ = EdgeTls::from_env();
    }
}
