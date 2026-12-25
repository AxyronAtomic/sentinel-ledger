use backend::{run, AppState, Store};
use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
};

#[tokio::main]
async fn main() {
    let state: AppState = Arc::new(RwLock::new(Store::synthetic()));
    let addr_text =
        std::env::var("SENTINEL_LEDGER_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_string());
    let addr: SocketAddr = addr_text
        .parse()
        .unwrap_or_else(|_| panic!("SENTINEL_LEDGER_ADDR inválida: {addr_text}"));

    println!("Sentinel Ledger backend escuchando en http://{}", addr);
    if let Err(err) = run(addr, state).await {
        eprintln!("El servidor terminó con error: {}", err);
    }
}
