use crate::error::{AppError, AppResult};
use regex::Regex;
use std::sync::OnceLock;

const BCRYPT_COST: u32 = 10;

pub fn validate_email(email: &str) -> AppResult<String> {
    static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
    let regex = EMAIL_RE
        .get_or_init(|| Regex::new(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$").unwrap());
    let normalized = email.trim().to_ascii_lowercase();
    if normalized.len() > 254 || !regex.is_match(&normalized) {
        return Err(AppError::bad_request("email inválido"));
    }
    Ok(normalized)
}

pub fn validate_password(password: &str) -> AppResult<()> {
    if password.len() < 8 {
        return Err(AppError::bad_request(
            "la contraseña debe tener al menos 8 caracteres",
        ));
    }
    if password.len() > 72 {
        return Err(AppError::bad_request(
            "la contraseña no puede superar 72 caracteres",
        ));
    }
    Ok(())
}

pub async fn hash_password(password: String) -> AppResult<String> {
    validate_password(&password)?;
    tokio::task::spawn_blocking(move || bcrypt::hash(password, BCRYPT_COST))
        .await
        .map_err(|_| AppError::internal("error al procesar contraseña"))?
        .map_err(|err| {
            tracing::error!(error = %err, "bcrypt hash error");
            AppError::internal("error al procesar contraseña")
        })
}

pub async fn verify_password(password: String, hash: String) -> AppResult<bool> {
    tokio::task::spawn_blocking(move || bcrypt::verify(password, &hash))
        .await
        .map_err(|_| AppError::internal("error al verificar contraseña"))?
        .map_err(|err| {
            tracing::error!(error = %err, "bcrypt verify error");
            AppError::internal("error al verificar contraseña")
        })
}
