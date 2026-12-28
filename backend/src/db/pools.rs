use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::time::Duration;

pub async fn create_pool(database_url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(10))
        .connect(database_url)
        .await
}

pub async fn create_pool_with_schema(
    database_url: &str,
    schema: &str,
) -> Result<PgPool, sqlx::Error> {
    let separator = if database_url.contains('?') { '&' } else { '?' };
    let encoded_options = format!("-c%20search_path%3D{}", schema);
    let url = format!("{database_url}{separator}options={encoded_options}");
    PgPoolOptions::new().max_connections(4).connect(&url).await
}

pub async fn run_migrations(pool: &PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    sqlx::migrate!("./migrations").run(pool).await
}

pub async fn check_health(pool: &PgPool) -> bool {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(pool)
        .await
        .is_ok()
}
