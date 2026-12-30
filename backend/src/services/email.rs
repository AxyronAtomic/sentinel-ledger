use crate::config::EmailConfig;
use serde_json::json;

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Envía un correo vía API compatible con Resend. Devuelve false y registra el
/// error si el proveedor falla, para no romper la operación comercial.
pub async fn send_email(
    http: &reqwest::Client,
    config: &EmailConfig,
    to: &str,
    subject: &str,
    text: &str,
    html: &str,
) -> bool {
    let endpoint = format!("{}/emails", config.api_base.trim_end_matches('/'));
    let response = http
        .post(endpoint)
        .bearer_auth(&config.api_key)
        .json(&json!({
            "from": config.from,
            "to": [to],
            "subject": subject,
            "text": text,
            "html": html
        }))
        .send()
        .await;
    match response {
        Ok(response) if response.status().is_success() => {
            tracing::info!(to, subject, "correo enviado");
            true
        }
        Ok(response) => {
            let status = response.status();
            let body = match response.text().await {
                Ok(body) => body,
                Err(err) => {
                    tracing::warn!(error = %err, "no se pudo leer la respuesta del proveedor de correo");
                    String::new()
                }
            };
            tracing::error!(%status, body = %body, "proveedor de correo rechazó el envío");
            false
        }
        Err(err) => {
            tracing::error!(error = %err, "no se pudo contactar con el proveedor de correo");
            false
        }
    }
}

pub async fn send_invitation(
    http: &reqwest::Client,
    config: &EmailConfig,
    to: &str,
    invite_url: &str,
    role: &str,
) -> bool {
    let text = format!(
        "Te invitaron a Sentinel Ledger con el rol {role}. Acepta la invitación (válida 7 días): {invite_url}"
    );
    let html = format!(
        "<p>Te invitaron a <strong>Sentinel Ledger</strong> con el rol {role}.</p><p><a href=\"{}\">Aceptar invitación</a> (válida 7 días).</p>",
        escape_html(invite_url)
    );
    send_email(
        http,
        config,
        to,
        "Invitación a Sentinel Ledger",
        &text,
        &html,
    )
    .await
}

pub async fn send_password_reset(
    http: &reqwest::Client,
    config: &EmailConfig,
    to: &str,
    reset_url: &str,
) -> bool {
    let text = format!(
        "Recibimos una solicitud para restablecer tu contraseña. El enlace vence en 1 hora: {reset_url}"
    );
    let html = format!(
        "<p>Recibimos una solicitud para restablecer tu contraseña.</p><p><a href=\"{}\">Restablecer contraseña</a> (válido 1 hora).</p>",
        escape_html(reset_url)
    );
    send_email(
        http,
        config,
        to,
        "Recuperación de contraseña — Sentinel Ledger",
        &text,
        &html,
    )
    .await
}
