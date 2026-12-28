use chrono::{TimeZone, Utc};
use sqlx::PgPool;
use std::sync::OnceLock;

fn demo_password_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| bcrypt::hash("DemoPass123!", 10).expect("bcrypt demo hash"))
}

fn ts(value: &str) -> chrono::DateTime<Utc> {
    chrono::DateTime::parse_from_rfc3339(value)
        .expect("valid seed timestamp")
        .with_timezone(&Utc)
}

/// Inserta el conjunto sintético de la demo local. Es idempotente y no
/// sobrescribe datos existentes. En producción debe permanecer desactivado.
pub async fn seed_demo_data(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let existing: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM companies")
        .fetch_one(pool)
        .await?;
    if existing > 0 {
        return Ok(false);
    }

    let hash = demo_password_hash();
    let mut tx = pool.begin().await?;

    for (id, name) in [
        ("ACME-001", "ACME Facturación"),
        ("GLOBAL-002", "Global Finanzas"),
    ] {
        sqlx::query("INSERT INTO companies (id, name, created_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(id)
            .bind(name)
            .bind(ts("2026-11-20T00:00:00Z"))
            .execute(&mut *tx)
            .await?;
    }

    for (id, company_id, name, role, email) in [
        (
            "USR-ACME-ANALYST",
            "ACME-001",
            "Analista ACME",
            "analista",
            "analista@acme.test",
        ),
        (
            "USR-GLOBAL-VIEWER",
            "GLOBAL-002",
            "Lector Global",
            "lector",
            "lector@global.test",
        ),
        (
            "USR-ACME-ADMIN",
            "ACME-001",
            "Administrador ACME",
            "administrador",
            "admin@acme.test",
        ),
        (
            "USR-ACME-APPROVER",
            "ACME-001",
            "Aprobador ACME",
            "aprobador",
            "aprobador@acme.test",
        ),
    ] {
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, role, company_id, name, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(email)
        .bind(hash)
        .bind(role)
        .bind(company_id)
        .bind(name)
        .bind(ts("2026-11-20T00:00:00Z"))
        .execute(&mut *tx)
        .await?;
    }

    for (id, company_id, title, severity, status, summary, created_at) in [
        (
            "INC-001",
            "ACME-001",
            "Acceso no autorizado en servidor de facturación",
            "alta",
            "abierto",
            "Se detectó un intento de acceso desde una IP externa desconocida al servidor de facturación durante el fin de semana.",
            "2026-11-30T08:15:00Z",
        ),
        (
            "INC-002",
            "ACME-001",
            "Filtrado de credenciales en repositorio público",
            "media",
            "en_revision",
            "Un desarrollador subió accidentalmente una clave de API a un repositorio público de GitHub.",
            "2026-12-02T14:30:00Z",
        ),
        (
            "INC-003",
            "GLOBAL-002",
            "Phishing dirigido al departamento de finanzas",
            "alta",
            "cerrado",
            "Varios empleados recibieron correos de suplantación solicitando credenciales de acceso al portal financiero.",
            "2026-11-25T09:45:00Z",
        ),
    ] {
        let created = ts(created_at);
        sqlx::query(
            "INSERT INTO incidents (id, company_id, title, severity, status, summary, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $7) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(company_id)
        .bind(title)
        .bind(severity)
        .bind(status)
        .bind(summary)
        .bind(created)
        .execute(&mut *tx)
        .await?;
    }

    for (id, incident_id, kind, description, content) in [
        (
            "EV-001",
            "INC-001",
            "log",
            "Logs de acceso del servidor de facturación (2026-11-30)",
            "IP 203.0.113.45 intentó autenticación repetidamente contra /api/billing entre las 08:10 y las 08:30 UTC.",
        ),
        (
            "EV-002",
            "INC-001",
            "captura",
            "Captura de pantalla de alerta del firewall",
            "Alerta del firewall: bloqueo de tráfico entrante desde 203.0.113.0/24 por regla de país bloqueado.",
        ),
        (
            "EV-003",
            "INC-002",
            "commit",
            "Commit que expone la clave de API",
            "Commit a1b2c3d en repo acme/billing-sdk agregó la línea `API_KEY=sk_live_xxx...` al archivo .env commiteado.",
        ),
        (
            "EV-004",
            "INC-003",
            "correo",
            "Correo de phishing recibido por finanzas",
            "Asunto: 'Urgente: verifique su cuenta bancaria'. Remitente suplantado: soporte@banco-finanzas.com (falso).",
        ),
    ] {
        sqlx::query(
            "INSERT INTO evidences (id, incident_id, kind, description, content, created_at)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(incident_id)
        .bind(kind)
        .bind(description)
        .bind(content)
        .bind(ts("2026-11-30T09:00:00Z"))
        .execute(&mut *tx)
        .await?;
    }

    for (id, incident_id, reviewer, status, notes, created_at) in [
        (
            "RV-001",
            "INC-001",
            "analista.seguridad@acme.com",
            "pendiente",
            "Requiere revisión de los logs del firewall antes de cerrar.",
            "2026-11-30T10:00:00Z",
        ),
        (
            "RV-002",
            "INC-002",
            "analista.seguridad@acme.com",
            "en_progreso",
            "Se está rotando la clave expuesta y revisando accesos posteriores.",
            "2026-12-02T15:00:00Z",
        ),
        (
            "RV-003",
            "INC-003",
            "analista.seguridad@global.com",
            "completada",
            "Se bloqueó el dominio del remitente y se capacitó al departamento.",
            "2026-11-25T11:00:00Z",
        ),
    ] {
        sqlx::query(
            "INSERT INTO reviews (id, incident_id, reviewer_id, status, notes, created_at)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(incident_id)
        .bind(reviewer)
        .bind(status)
        .bind(notes)
        .bind(ts(created_at))
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "INSERT INTO proposals (id, incident_id, company_id, title, scope, expected_impact, status, execution_disabled)
         VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE) ON CONFLICT DO NOTHING",
    )
    .bind("PROP-001")
    .bind("INC-001")
    .bind("ACME-001")
    .bind("Revisión reforzada del servidor de facturación")
    .bind("Únicamente documentación y revisión sintética del caso INC-001.")
    .bind("Puede mejorar la trazabilidad sin modificar equipos reales.")
    .bind("pendiente")
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO subscriptions (id, company_id, plan, status, seats, period_start, period_end, cancel_at_period_end)
         VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE) ON CONFLICT DO NOTHING",
    )
    .bind("SUB-ACME-001")
    .bind("ACME-001")
    .bind("SENTINEL-LEDGER-EQUIPO")
    .bind("activa")
    .bind(10_i32)
    .bind(ts("2026-12-01T00:00:00Z"))
    .bind(Utc.with_ymd_and_hms(2099, 12, 31, 23, 59, 59).unwrap())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO subscriptions (id, company_id, plan, status, seats, period_start, period_end, cancel_at_period_end)
         VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE) ON CONFLICT DO NOTHING",
    )
    .bind("SUB-GLOBAL-002")
    .bind("GLOBAL-002")
    .bind("SENTINEL-LEDGER-EQUIPO")
    .bind("activa")
    .bind(10_i32)
    .bind(ts("2026-12-01T00:00:00Z"))
    .bind(Utc.with_ymd_and_hms(2099, 12, 31, 23, 59, 59).unwrap())
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO invoices (id, company_id, amount_usd, status, issued_at, due_date, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
    )
    .bind("INV-ACME-001")
    .bind("ACME-001")
    .bind(99_i64)
    .bind("pendiente")
    .bind(ts("2026-12-01T00:00:00Z"))
    .bind(Utc.with_ymd_and_hms(2099, 12, 31, 23, 59, 59).unwrap())
    .bind(ts("2026-12-01T00:00:00Z"))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(true)
}
