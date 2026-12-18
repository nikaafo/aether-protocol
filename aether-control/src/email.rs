//! Minimal billing email sender. Postmark when configured; structured log otherwise.

pub fn send(to: &str, subject: &str, body: &str) {
    let token = std::env::var("CONTROL_POSTMARK_TOKEN")
        .ok()
        .filter(|value| !value.trim().is_empty());
    let from = std::env::var("CONTROL_EMAIL_FROM")
        .unwrap_or_else(|_| "Aether <no-reply@aether.local>".into());
    let Some(token) = token else {
        tracing::info!(%to, %subject, "billing email (log sender)");
        return;
    };
    let payload = serde_json::json!({
        "From": from,
        "To": to,
        "Subject": subject,
        "TextBody": body,
        "MessageStream": "outbound"
    });
    if let Err(error) = ureq::post("https://api.postmarkapp.com/email")
        .set("X-Postmark-Server-Token", &token)
        .set("Accept", "application/json")
        .send_json(payload)
    {
        tracing::warn!(%error, %to, %subject, "billing email failed");
    }
}
