use crate::{
    config::S3Config,
    error::{AppError, AppResult},
    AppState,
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn encode_path(value: &str) -> String {
    value
        .split('/')
        .map(|segment| {
            segment
                .bytes()
                .map(|byte| {
                    if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                        (byte as char).to_string()
                    } else {
                        format!("%{byte:02X}")
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn amz_dates() -> (String, String) {
    let secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs(),
        Err(err) => {
            tracing::warn!(error = %err, "reloj del sistema anterior a UNIX_EPOCH");
            0
        }
    };
    let dt = chrono::DateTime::from_timestamp(secs as i64, 0).unwrap_or_else(chrono::Utc::now);
    (
        dt.format("%Y%m%dT%H%M%SZ").to_string(),
        dt.format("%Y%m%d").to_string(),
    )
}

fn signed_request_with_extra(
    config: &S3Config,
    method: &str,
    key: &str,
    body: &[u8],
    extra: &[(String, String)],
) -> AppResult<(String, Vec<(String, String)>)> {
    let endpoint = reqwest::Url::parse(&config.endpoint)
        .map_err(|_| AppError::internal("S3_ENDPOINT inválido"))?;
    let host = endpoint
        .host_str()
        .ok_or_else(|| AppError::internal("S3_ENDPOINT sin host"))?
        .to_string();
    let host_with_port = match endpoint.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    let base_path = endpoint.path().trim_end_matches('/');
    let canonical_uri = format!(
        "{}/{}/{}",
        base_path,
        encode_path(&config.bucket),
        encode_path(key.trim_start_matches('/'))
    );
    let url = format!("{}{}", config.endpoint.trim_end_matches('/'), canonical_uri);
    let (amz_date, date) = amz_dates();
    let payload_hash = sha256_hex(body);
    let mut all_headers = vec![
        ("host".to_string(), host_with_port),
        ("x-amz-content-sha256".to_string(), payload_hash.clone()),
        ("x-amz-date".to_string(), amz_date.clone()),
    ];
    for (name, value) in extra {
        all_headers.push((name.to_lowercase(), value.clone()));
    }
    all_headers.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical_headers: String = all_headers
        .iter()
        .map(|(name, value)| {
            format!(
                "{name}:{}
",
                value.trim()
            )
        })
        .collect();
    let signed_headers = all_headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{method}
{canonical_uri}

{canonical_headers}
{signed_headers}
{payload_hash}"
    );
    let scope = format!("{date}/{}/s3/aws4_request", config.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256
{amz_date}
{scope}
{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac(
        format!("AWS4{}", config.secret_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac(&k_date, config.region.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        config.access_key
    );
    let mut headers = vec![
        ("x-amz-date".to_string(), amz_date),
        ("x-amz-content-sha256".to_string(), payload_hash),
        ("authorization".to_string(), authorization),
    ];
    headers.extend(extra.iter().cloned());
    Ok((url, headers))
}

fn signed_request(
    config: &S3Config,
    method: &str,
    key: &str,
    body: &[u8],
) -> AppResult<(String, Vec<(String, String)>)> {
    signed_request_with_extra(config, method, key, body, &[])
}

pub async fn put_object(state: &AppState, key: &str, bytes: &[u8]) -> AppResult<()> {
    if let Some(config) = state.config.s3.as_ref() {
        let (url, headers) = signed_request(config, "PUT", key, bytes)?;
        let mut request = state.http.put(url).body(bytes.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|err| {
            tracing::error!(error = %err, "falló subida a S3");
            AppError::service_unavailable("no se pudo subir el archivo a S3")
        })?;
        if !response.status().is_success() {
            tracing::error!(status = %response.status(), "S3 rechazó la subida");
            return Err(AppError::service_unavailable("S3 rechazó el archivo"));
        }
        return Ok(());
    }
    let path = std::path::Path::new(&state.config.storage_dir).join(key);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|err| {
            tracing::error!(error = %err, "no se pudo crear directorio de archivos");
            AppError::internal("no se pudo almacenar el archivo")
        })?;
    }
    tokio::fs::write(&path, bytes).await.map_err(|err| {
        tracing::error!(error = %err, "no se pudo escribir archivo");
        AppError::internal("no se pudo almacenar el archivo")
    })
}

pub async fn put_worm_object(
    state: &AppState,
    key: &str,
    bytes: &[u8],
    retain_until: &str,
    mode: &str,
) -> AppResult<Option<String>> {
    if let Some(config) = state.config.s3.as_ref() {
        let extra = vec![
            ("x-amz-object-lock-mode".to_string(), mode.to_string()),
            (
                "x-amz-object-lock-retain-until-date".to_string(),
                retain_until.to_string(),
            ),
        ];
        let (url, headers) = signed_request_with_extra(config, "PUT", key, bytes, &extra)?;
        let mut request = state.http.put(url).body(bytes.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|err| {
            tracing::error!(error = %err, "falló sellado WORM en S3");
            AppError::service_unavailable("no se pudo sellar el manifiesto en S3")
        })?;
        if !response.status().is_success() {
            tracing::error!(status = %response.status(), "S3 rechazó el sellado WORM");
            return Err(AppError::service_unavailable(
                "S3 rechazó el sellado WORM (verifica Object Lock en el bucket)",
            ));
        }
        return Ok(Some(format!(
            "s3://{}/{}",
            config.bucket,
            key.trim_start_matches('/')
        )));
    }
    let path = std::path::Path::new(&state.config.storage_dir).join(key);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|err| {
            tracing::error!(error = %err, "no se pudo crear directorio forense");
            AppError::internal("no se pudo almacenar el sello forense")
        })?;
    }
    tokio::fs::write(&path, bytes).await.map_err(|err| {
        tracing::error!(error = %err, "no se pudo escribir sello forense");
        AppError::internal("no se pudo almacenar el sello forense")
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) =
            tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).await
        {
            tracing::warn!(error = %err, path = %path.display(), "no se pudo marcar sello forense como solo lectura");
        }
    }
    Ok(None)
}

pub async fn get_object(state: &AppState, key: &str) -> AppResult<Vec<u8>> {
    if let Some(config) = state.config.s3.as_ref() {
        let (url, headers) = signed_request(config, "GET", key, &[])?;
        let mut request = state.http.get(url);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|err| {
            tracing::error!(error = %err, "falló descarga desde S3");
            AppError::service_unavailable("no se pudo descargar el archivo desde S3")
        })?;
        if !response.status().is_success() {
            return Err(AppError::not_found("archivo no disponible"));
        }
        let bytes = response.bytes().await.map_err(|err| {
            tracing::error!(error = %err, "respuesta S3 inválida");
            AppError::internal("no se pudo leer el archivo")
        })?;
        return Ok(bytes.to_vec());
    }
    let path = std::path::Path::new(&state.config.storage_dir).join(key);
    tokio::fs::read(&path).await.map_err(|err| {
        tracing::error!(error = %err, "no se pudo leer archivo local");
        AppError::not_found("archivo no disponible")
    })
}

pub async fn delete_object(state: &AppState, key: &str) -> AppResult<()> {
    if let Some(config) = state.config.s3.as_ref() {
        let (url, headers) = signed_request(config, "DELETE", key, &[])?;
        let mut request = state.http.delete(url);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|err| {
            tracing::error!(error = %err, "falló borrado en S3");
            AppError::service_unavailable("no se pudo borrar el archivo en S3")
        })?;
        let status = response.status();
        if !status.is_success() && status != reqwest::StatusCode::NOT_FOUND {
            return Err(AppError::service_unavailable("S3 rechazó el borrado"));
        }
        return Ok(());
    }
    let path = std::path::Path::new(&state.config.storage_dir).join(key);
    match tokio::fs::remove_file(&path).await {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            tracing::error!(error = %err, "no se pudo borrar archivo local");
            Err(AppError::internal("no se pudo borrar el archivo"))
        }
        _ => Ok(()),
    }
}

pub async fn purge_deleted_objects(state: &AppState) -> AppResult<u64> {
    let paths: Vec<String> = sqlx::query_scalar(
        "SELECT storage_path FROM storage_deletions ORDER BY created_at LIMIT 500",
    )
    .fetch_all(&state.pool)
    .await?;
    let mut purged = 0;
    for path in paths {
        if delete_object(state, &path).await.is_err() {
            sqlx::query("UPDATE storage_deletions SET created_at = NOW() WHERE storage_path = $1")
                .bind(&path)
                .execute(&state.pool)
                .await?;
            continue;
        }
        sqlx::query("DELETE FROM storage_deletions WHERE storage_path = $1")
            .bind(&path)
            .execute(&state.pool)
            .await?;
        purged += 1;
    }
    Ok(purged)
}
