//! LLM-провайдер: OpenAI/Polza-совместимый `chat/completions` (stream).
//!
//! Читает env-контракт `LLM_*` (см. `.env.example`):
//!   LLM_PROVIDER   — строка-провайдер (openai/polza/...), прозрачная.
//!   LLM_MODEL      — обязательна (например deepseek/deepseek-v4-flash).
//!   LLM_API_KEY    — обязателен; НЕ логируется и не Display никогда.
//!   LLM_BASE_URL   — по умолчанию https://api.openai.com/v1.
//!   LLM_MAX_TOKENS — по умолчанию 4096.
//!   LLM_TEMPERATURE— по умолчанию 0.3.
//!
//! Транспорт (std-only на http://, опциональный TLS на https://):
//! - `http://`  — mini HTTP/1.1 поверх tokio::net::TcpStream (localhost/mock).
//! - `https://` — тот же mini HTTP/1.1 поверх **TLS** (tokio-rustls +
//!   webpki-roots), если компилировать с фичефлагом `tls`
//!   (`cargo build --features tls`). Без него возвращается ошибка
//!   `LlmError::TlsDisabled` с подсказкой.
//!
//! Для реальных боевых LLM-провайдеров (OpenAI/Polza) **нужен `tls`**.
//!
//! ## По-токенный (token-level) доступ
//!
//! Помимо «собрать всё сразу» (`LlmClient::chat` → `LlmStream`) есть
//! pull-based итератор `TokenStream`: каждый токен читается отдельным
//! `next_token().await`, что позволяет edge-гейтвею прогонять токены через
//! `StreamPipeline` по-одному (deadline-budget anti-HOL) и обнаруживать
//! «тихий обрыв» между токенами.

use std::env;
use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

#[cfg(feature = "tls")]
use std::sync::Arc;

/// Общая абстракция установленного соединения: либо plain TCP, либо TLS.
/// Позволяет одному mini-HTTP клиенту работать с обоими транспортами.
#[derive(Debug)]
pub enum StreamConn {
    /// Plain TCP (http://).
    Plain(tokio::net::TcpStream),
    /// TLS-туннель (https://), только с feature `tls`.
    #[cfg(feature = "tls")]
    Tls(Box<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>),
}

impl AsyncRead for StreamConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for StreamConn {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(feature = "tls")]
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            Self::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Ошибка LLM-вызова.
#[derive(Debug)]
pub enum LlmError {
    /// Отсутствует/некорректна переменная окружения.
    Env(String),
    /// Сетевой/IO сбой (включая TLS-handshake).
    Io(io::Error),
    /// HTTP-статус не 2xx.
    Http(u16, String),
    /// Некорректный SSE/JSON ответ.
    Parse(String),
    /// `https://` без фичефлага `tls`.
    TlsDisabled(String),
}

impl std::fmt::Display for LlmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LlmError::Env(m) => write!(f, "env: {m}"),
            LlmError::Io(e) => write!(f, "io: {e}"),
            LlmError::Http(c, b) => write!(f, "http {c}: {}", preview(b, 160)),
            LlmError::Parse(m) => write!(f, "parse: {m}"),
            LlmError::TlsDisabled(m) => write!(f, "tls disabled: {m}"),
        }
    }
}

impl std::error::Error for LlmError {}

fn preview(s: &str, n: usize) -> String {
    let t: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        format!("{t}…")
    } else {
        t
    }
}

/// Конфигурация LLM из окружения (единый env-контракт).
#[derive(Clone)]
pub struct LlmConfig {
    pub provider: String,
    pub model: String,
    /// Ключ хранится отдельно и не участвует в Debug/Display.
    pub api_key_secret: String,
    pub base_url: String,
    pub max_tokens: u32,
    pub temperature: f32,
}

impl LlmConfig {
    /// Загрузить из окружения. `LLM_MODEL` и `LLM_API_KEY` обязательны.
    pub fn from_env() -> Result<Self, LlmError> {
        let model = require_env("LLM_MODEL")?;
        let api_key_secret = require_env("LLM_API_KEY")?;
        let base_url =
            env::var("LLM_BASE_URL").unwrap_or_else(|_| "https://api.openai.com/v1".into());
        let max_tokens = env::var("LLM_MAX_TOKENS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(4096);
        let temperature = env::var("LLM_TEMPERATURE")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0.3);
        Ok(Self {
            provider: env::var("LLM_PROVIDER").unwrap_or_else(|_| "openai".into()),
            model,
            api_key_secret,
            base_url,
            max_tokens,
            temperature,
        })
    }

    /// Per-request override модели (для многомодельных шлюзов).
    ///
    /// Копирует конфиг, заменяя `model`. Используется edge-гейтвеем, когда
    /// клиент указал `model` в теле `POST /v1/chat/completions`; `LLM_MODEL`
    /// при этом остаётся лишь дефолтом, а не единственной моделью.
    pub fn with_model(&self, model: &str) -> Self {
        let mut c = self.clone();
        c.model = model.to_string();
        c
    }

    /// Орedacted описания без ключа (первые 4 символа для отладки).
    pub fn masked(&self) -> String {
        let k = &self.api_key_secret;
        let shown = k.get(..4).unwrap_or("(empty)");
        format!(
            "provider={} model={} base_url={} key={}… max_tokens={} temperature={}",
            self.provider, self.model, self.base_url, shown, self.max_tokens, self.temperature
        )
    }
}

impl std::fmt::Debug for LlmConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmConfig")
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("api_key_secret", &"****")
            .field("base_url", &self.base_url)
            .field("max_tokens", &self.max_tokens)
            .field("temperature", &self.temperature)
            .finish()
    }
}

fn require_env(name: &str) -> Result<String, LlmError> {
    env::var(name).map_err(|_| LlmError::Env(format!("{name} не задан(а)")))
}

/// Тело запроса `chat/completions` (stream) в стиле ChatGPT.
pub fn chat_completions_body(cfg: &LlmConfig, prompt: &str) -> String {
    serde_json::json!({
        "model": cfg.model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": true,
        "max_tokens": cfg.max_tokens,
        "temperature": cfg.temperature,
    })
    .to_string()
}

/// Нормализовать base_url (добавляет http:// если нет схемы).
pub fn split_base(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

/// Хост из полного URL (`https://api.openai.com/v1` → `api.openai.com`).
/// Используется только TLS-путём (feature `tls`).
#[cfg(feature = "tls")]
fn extract_host(base: &str) -> String {
    base.split_once("://")
        .map(|(_, r)| r.split('/').next().unwrap_or("").to_string())
        .unwrap_or_default()
}

/// Порт из полного URL (если указан) — `https://host:8443/v1` → Some(8443).
/// Используется только TLS-путём (feature `tls`).
#[cfg(feature = "tls")]
fn extract_port(base: &str) -> Option<u16> {
    let host = extract_host(base);
    host.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

/// Один SSE-эвент из `data:`.
#[derive(Debug, Clone)]
pub struct SseChunk {
    pub json: String,
    pub token: Option<String>,
}

/// Разобрать строку SSE `data: ...` на чанк (токен из `delta.content`).
pub fn parse_sse_line(line: &str) -> Option<SseChunk> {
    let body = line.trim().strip_prefix("data:")?.trim();
    if body.is_empty() || body == "[DONE]" {
        return None;
    }
    let token = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("choices")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|c| c.get("delta"))
                .and_then(|d| d.get("content"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string())
        });
    Some(SseChunk {
        json: body.to_string(),
        token,
    })
}

/// Ответ LLM-потока: накопленный текст + первый токен + счётчик чанков.
#[derive(Debug, Default)]
pub struct LlmStream {
    pub text: String,
    pub first_token: Option<String>,
    pub chunks: usize,
}

/// Клиент OpenAI-совместимого `/chat/completions` (stream).
pub struct LlmClient {
    pub cfg: LlmConfig,
}

impl LlmClient {
    pub fn new(cfg: LlmConfig) -> Self {
        Self { cfg }
    }

    /// Открыть соединение к `base_url`.
    ///
    /// - `http://` — plain TCP (localhost/mock, работает без фичефлага).
    /// - `https://` — TLS-туннель (только с фичефлагом `tls`); без него
    ///   возвращается `LlmError::TlsDisabled`.
    pub async fn connect(&self) -> Result<StreamConn, LlmError> {
        let base = split_base(&self.cfg.base_url);

        // https:// требует фичефлага tls.
        if base.starts_with("https://") {
            #[cfg(feature = "tls")]
            {
                let host = extract_host(&base);
                let port = extract_port(&base).unwrap_or(443);
                let addr = format!("{host}:{port}");
                let tcp = tokio::net::TcpStream::connect(&addr)
                    .await
                    .map_err(LlmError::Io)?;
                // Отключаем алгоритм Нейгла: для интерактивного стриминга LLM
                // маленькие TLS-записи должны уходить сразу, без задержки
                // накопления (иначе TTFT страдает на медленных каналах).
                tcp.set_nodelay(true).map_err(LlmError::Io)?;
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let config = rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                let connector: tokio_rustls::TlsConnector = Arc::new(config).into();
                let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                    .map_err(|e| LlmError::Env(format!("неверное имя хоста {host}: {e}")))?;
                let tls = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(LlmError::Io)?;
                return Ok(StreamConn::Tls(Box::new(tls)));
            }
            #[cfg(not(feature = "tls"))]
            {
                return Err(LlmError::TlsDisabled(
                    "https:// требует --features tls (cargo build --features tls). \
                     Для локального http://-мока можно использовать без TLS."
                        .into(),
                ));
            }
        }

        // http:// — plain TCP.
        let host_port = base
            .strip_prefix("http://")
            .and_then(|rest| rest.split_once('/').map(|(h, _)| h))
            .unwrap_or(base.strip_prefix("http://").unwrap_or(""));
        let addr = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        let tcp = tokio::net::TcpStream::connect(&addr)
            .await
            .map_err(LlmError::Io)?;
        Ok(StreamConn::Plain(tcp))
    }

    /// Полный stream-запрос к LLM: установить соединение (TCP или TLS)
    /// и собрать ответ до конца SSE-стрима. Высокоуровневый прод-путь.
    pub async fn chat(&self, prompt: &str) -> Result<LlmStream, LlmError> {
        let conn = self.connect().await?;
        collect_stream(conn, &self.cfg, prompt).await
    }

    /// Открыть по-токенный SSE-стрим к LLM.
    ///
    /// Возвращает pull-based итератор `TokenStream`, из которого каждый токен
    /// читается отдельным `next_token().await`. Это позволяет потребителю
    /// (edge-гейтвею) прогонять токены через `StreamPipeline` по-одному —
    /// с deadline-бюджетом и детекцией «тихого обрыва» между токенами.
    pub async fn open_token_stream(&self, prompt: &str) -> Result<TokenStream, LlmError> {
        let conn = self.connect().await?;
        TokenStream::open(conn, &self.cfg, prompt).await
    }
}

/// По-токенный (token-level) SSE-итератор поверх одного соединения.
///
/// Стиль — pull-based: потребитель сам решает, когда читать следующий токен
/// (и сколько ждать). Внутри — тот же mini HTTP/1.1 + SSE-парсер, что и
/// `collect_stream`, но без накопления всего текста: `next_token()` отдаёт
/// ровно один `delta.content`.
pub struct TokenStream {
    /// Соединение к upstream (TCP или TLS).
    stream: StreamConn,
    /// Буфер неразобранных байт (после заголовков и между строками).
    leftover: Vec<u8>,
    /// Признак конца стрима (`[DONE]` или EOF).
    done: bool,
}

impl TokenStream {
    /// Открыть соединение, отправить `chat/completions` (stream) и прочитать
    /// HTTP-заголовки. Оставшиеся байты (обычно первый SSE-чанк) сохраняются
    /// в `leftover`.
    pub async fn open(
        mut stream: StreamConn,
        cfg: &LlmConfig,
        prompt: &str,
    ) -> Result<Self, LlmError> {
        let base = split_base(&cfg.base_url);
        let path = if let Some((_scheme, rest)) = base.split_once("://") {
            format!(
                "/{}/chat/completions",
                rest.split_once('/').map(|(_, p)| p).unwrap_or("")
            )
        } else {
            format!("/{}/chat/completions", base.trim_start_matches('/'))
        };
        let host = base
            .split_once("://")
            .map(|(_, r)| r.split_once('/').map(|(h, _)| h).unwrap_or(r))
            .unwrap_or(&base);
        let host = host.split(':').next().unwrap_or(host);

        let body = chat_completions_body(cfg, prompt);
        let headers = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Authorization: Bearer {}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Accept: text/event-stream\r\n\
             Connection: close\r\n\r\n",
            cfg.api_key_secret,
            body.len()
        );

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // ВАЖНО: Content-Length обещает `body`, поэтому тело обязано идти
        // сразу за заголовками. Раньше слали только headers — сервер ждал
        // тело и молчал (см. tls_http_probe: 208B уходили, ответа нет пока
        // не дошло тело целиком).
        let full_request = headers + &body;
        stream
            .write_all(full_request.as_bytes())
            .await
            .map_err(LlmError::Io)?;
        // TLS-транспорт буферизует исходящие данные: явный flush гарантирует,
        // что запрос реально ушёл на сервер до чтения ответа.
        stream.flush().await.map_err(LlmError::Io)?;

        // Читаем заголовки до CRLFCRLF.
        let mut buf = [0u8; 4096];
        let mut head: Vec<u8> = Vec::new();
        loop {
            let n = stream.read(&mut buf).await.map_err(LlmError::Io)?;
            if n == 0 {
                break;
            }
            head.extend_from_slice(&buf[..n]);
            if let Some(pos) = find_subsequence(&head, b"\r\n\r\n") {
                let rest = head.split_off(pos + 4);
                parse_status(&head[..pos])?;
                return Ok(Self {
                    stream,
                    leftover: rest,
                    done: false,
                });
            }
            if head.len() > 8192 {
                return Err(LlmError::Parse("слишком большой HTTP-заголовок".into()));
            }
        }
        Err(LlmError::Parse("не получены HTTP-заголовки".into()))
    }
    /// Прочитать следующий токен (`delta.content`) или `None` в конце стрима.
    ///
    /// Внутренне дочитывает из сокета по строкам; пустые/комментарии и
    /// `[DONE]` пропускаются. Возвращает `Err` только при реальном I/O-сбое.
    pub async fn next_token(&mut self) -> Result<Option<String>, LlmError> {
        use tokio::io::AsyncReadExt;

        if self.done {
            return Ok(None);
        }

        // Сначала разбираем уже буферизованные строки.
        while let Some(tok) = self.drain_one_line() {
            if tok.is_some() {
                return Ok(tok);
            }
        }

        // Дочитываем из сокета.
        let mut buf = [0u8; 4096];
        loop {
            let n = self.stream.read(&mut buf).await.map_err(LlmError::Io)?;
            if n == 0 {
                // EOF — конец стрима.
                self.done = true;
                return Ok(None);
            }
            self.leftover.extend_from_slice(&buf[..n]);
            while let Some(tok) = self.drain_one_line() {
                if tok.is_some() {
                    return Ok(tok);
                }
            }
        }
    }

    /// Собрать оставшиеся токены в `LlmStream` (для совместимости/телеметрии).
    pub async fn collect(mut self) -> Result<LlmStream, LlmError> {
        let mut out = LlmStream::default();
        while let Some(tok) = self.next_token().await? {
            out.chunks += 1;
            out.text.push_str(&tok);
            if out.first_token.is_none() {
                out.first_token = Some(tok);
            }
        }
        Ok(out)
    }

    /// Разобрать одну строку из `leftover`. Возвращает:
    /// - `Some(Some(tok))` — найден токен;
    /// - `Some(None)` — найдена не-токеновая строка (пустая/комментарий/[DONE]);
    /// - `None` — строк в буфере больше нет (нужно дочитать из сокета).
    fn drain_one_line(&mut self) -> Option<Option<String>> {
        let pos = find_subsequence(&self.leftover, b"\n")?;
        let buf = self.leftover.drain(..=pos).collect::<Vec<_>>();
        // Убираем завершающий \n (и возможный \r).
        let line_bytes = &buf[..buf
            .len()
            .saturating_sub(if buf.ends_with(b"\n") { 1 } else { 0 })];
        let line_str = String::from_utf8_lossy(line_bytes).to_string();
        // `data: [DONE]` — сигнал конца стрима.
        if line_str.trim() == "data: [DONE]" {
            self.done = true;
            return Some(None);
        }
        // Пустая строка — разделитель SSE-событий (между `data:`-строками):
        // пропускаем, но НЕ считаем концом стрима (`[DONE]` придёт отдельно).
        let chunk = parse_sse_line(&line_str);
        Some(chunk.and_then(|c| c.token))
    }
}

/// Отправить stream-запрос на уже открытое соединение и собрать `LlmStream`,
/// накапливая токены по мере прихода (SSE). Работает поверх `StreamConn`
/// (TCP или TLS).
pub async fn collect_stream(
    mut stream: StreamConn,
    cfg: &LlmConfig,
    prompt: &str,
) -> Result<LlmStream, LlmError> {
    let base = split_base(&cfg.base_url);
    let path = if let Some((_scheme, rest)) = base.split_once("://") {
        // rest = "host[:port]/v1"
        format!(
            "/{}/chat/completions",
            rest.split_once('/').map(|(_, p)| p).unwrap_or("")
        )
    } else {
        format!("/{}/chat/completions", base.trim_start_matches('/'))
    };
    let host = base
        .split_once("://")
        .map(|(_, r)| r.split_once('/').map(|(h, _)| h).unwrap_or(r))
        .unwrap_or(&base);
    let host = host.split(':').next().unwrap_or(host);

    let body = chat_completions_body(cfg, prompt);
    let headers = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Authorization: Bearer {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Accept: text/event-stream\r\n\
         Connection: close\r\n\r\n",
        cfg.api_key_secret,
        body.len()
    );

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // ВАЖНО: Content-Length обещает `body` — шлём его сразу за заголовками
    // (раньше только headers: сервер ждал тело и молчал).
    let full_request = headers + &body;
    stream
        .write_all(full_request.as_bytes())
        .await
        .map_err(LlmError::Io)?;
    // TLS-транспорт буферизует: flush проталкивает запрос до чтения ответа.
    stream.flush().await.map_err(LlmError::Io)?;

    // Читаем заголовки до CRLFCRLF.
    let mut buf = [0u8; 4096];
    let mut head: Vec<u8> = Vec::new();
    loop {
        let n = stream.read(&mut buf).await.map_err(LlmError::Io)?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
        if let Some(pos) = find_subsequence(&head, b"\r\n\r\n") {
            let rest = head.split_off(pos + 4);
            parse_status(&head[..pos])?;
            return read_sse(stream, rest).await;
        }
        if head.len() > 8192 {
            return Err(LlmError::Parse("слишком большой HTTP-заголовок".into()));
        }
    }
    Err(LlmError::Parse("не получены HTTP-заголовки".into()))
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_status(head: &[u8]) -> Result<(), LlmError> {
    let s = String::from_utf8_lossy(head);
    let line = s.lines().next().unwrap_or("");
    let code: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| LlmError::Parse(format!("нет HTTP-статуса: {line}")))?;
    if !(200..300).contains(&code) {
        return Err(LlmError::Http(code, s.into_owned()));
    }
    Ok(())
}

async fn read_sse(mut stream: StreamConn, mut leftover: Vec<u8>) -> Result<LlmStream, LlmError> {
    use tokio::io::AsyncReadExt;

    let mut out = LlmStream::default();
    // Сначала обработать уже буферизованные данные (обычно весь SSE уже тут),
    // затем дочитывать из сокета.
    drain_lines(&mut leftover, &mut out);
    use tokio::time::timeout as ttimeout;
    loop {
        let mut buf = [0u8; 4096];
        let read_fut = stream.read(&mut buf);
        let n = match ttimeout(Duration::from_secs(10), read_fut).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(LlmError::Io(e)),
            Err(_) => break, // таймаут на «тишину» — считаем стрим завершённым
        };
        if n == 0 {
            break;
        }
        leftover.extend_from_slice(&buf[..n]);
        drain_lines(&mut leftover, &mut out);
    }
    Ok(out)
}

fn drain_lines(leftover: &mut Vec<u8>, out: &mut LlmStream) {
    while let Some(pos) = find_subsequence(leftover, b"\n") {
        let buf = leftover.drain(..=pos).collect::<Vec<_>>();
        // Убираем завершающий \n (и возможный \r).
        let line_bytes = &buf[..buf
            .len()
            .saturating_sub(if buf.ends_with(b"\n") { 1 } else { 0 })];
        let line_str = String::from_utf8_lossy(line_bytes).to_string();
        if let Some(chunk) = parse_sse_line(&line_str)
            && let Some(t) = chunk.token
        {
            out.chunks += 1;
            out.text.push_str(&t);
            if out.first_token.is_none() {
                out.first_token = Some(t);
            }
        }
        if leftover.is_empty() {
            break;
        }
    }
}
