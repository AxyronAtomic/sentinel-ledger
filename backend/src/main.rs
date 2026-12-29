use backend::{
    config::Config,
    db::{pools, seed},
    AppState,
};
use std::net::SocketAddr;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(message) => {
            eprintln!("Configuración inválida: {message}");
            std::process::exit(1);
        }
    };

    init_tracing(&config);

    let pool = match pools::create_pool(&config.database_url).await {
        Ok(pool) => pool,
        Err(err) => {
            eprintln!("No se pudo conectar a PostgreSQL: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = pools::run_migrations(&pool).await {
        eprintln!("Error ejecutando migraciones: {err}");
        std::process::exit(1);
    }

    if std::env::args().any(|arg| arg == "--migrate") {
        println!("Migraciones aplicadas correctamente.");
        return;
    }

    if config.seed_demo_data {
        match seed::seed_demo_data(&pool).await {
            Ok(true) => tracing::info!("datos sintéticos de demo insertados"),
            Ok(false) => tracing::info!("datos de demo omitidos (base no vacía)"),
            Err(err) => tracing::error!(error = %err, "no se pudieron insertar datos de demo"),
        }
    }

    let addr_text = config.addr.clone();
    let addr: SocketAddr = addr_text
        .parse()
        .unwrap_or_else(|_| panic!("SENTINEL_LEDGER_ADDR inválida: {addr_text}"));
    let state = AppState::new(pool, config);
    if let Some(listen) = state.config.netflow_listen.clone() {
        backend::handlers::secops_collectors::spawn_netflow_listener(state.clone(), listen);
    }
    if let Some(listen) = state.config.syslog_udp_listen.clone() {
        backend::handlers::secops_syslog::spawn_syslog_udp_listener(state.clone(), listen);
    }
    if let Some(listen) = state.config.syslog_tcp_listen.clone() {
        backend::handlers::secops_syslog::spawn_syslog_tcp_listener(state.clone(), listen);
    }
    if let Some(listen) = state.config.sflow_listen.clone() {
        backend::handlers::secops_collectors::spawn_sflow_listener(state.clone(), listen);
    }
    if let Some(listen) = state.config.snmp_trap_listen.clone() {
        backend::handlers::secops_collectors::spawn_snmp_trap_listener(state.clone(), listen);
    }
    spawn_background_worker(state.clone());

    tracing::info!(%addr, "Sentinel Ledger backend escuchando");
    println!("Sentinel Ledger backend escuchando en http://{}", addr);
    if let Err(err) = backend::run(addr, state).await {
        tracing::error!(error = %err, "el servidor terminó con error");
        eprintln!("El servidor terminó con error: {}", err);
    }
}

fn init_tracing(config: &Config) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("sentinel_backend=info,tower_http=info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if config.log_json {
        let _ = builder.json().try_init();
    } else {
        let _ = builder.try_init();
    }
}

fn spawn_background_worker(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        let mut shutdown_rx = state.shutdown.subscribe();
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        tracing::info!("worker de jobs detenido por apagado ordenado");
                        break;
                    }
                }
                _ = interval.tick() => {
            for job_type in [
                "export.run",
                "webhook.retry",
                "maintenance.cleanup",
                "reports.due",
                "security.detect",
                "monitoring.run",
                "hunts.run",
                "threat_intel.feeds",
                "ueba.analyze",
                "snmp.poll",
            ] {
                if let Err(err) =
                    backend::handlers::jobs::enqueue_if_absent(&state.pool, job_type).await
                {
                    tracing::error!(error = %err, job_type, "no se pudo encolar job");
                }
            }
                    match backend::handlers::jobs::process_jobs(&state, 20).await {
                        Ok(0) => {}
                        Ok(count) => tracing::info!(count, "jobs procesados"),
                        Err(err) => tracing::error!(error = %err, "falló el worker de jobs"),
                    }
                }
            }
        }
    });
}
