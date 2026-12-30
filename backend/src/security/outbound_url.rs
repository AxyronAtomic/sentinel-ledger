use crate::{
    error::{AppError, AppResult},
    security::network::is_public_ip,
};
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    redirect::Policy,
    Url,
};
use std::{net::IpAddr, sync::Arc, time::Duration};

pub fn validate(url: &str, production: bool) -> AppResult<Url> {
    let parsed = Url::parse(url.trim()).map_err(|_| AppError::bad_request("URL inválida"))?;
    let secure = parsed.scheme() == "https" || (!production && parsed.scheme() == "http");
    if !secure {
        return Err(AppError::bad_request(
            "la URL debe usar https (http solo fuera de producción)",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::bad_request("URL sin host"))?;
    if production && is_internal_host(host) {
        return Err(AppError::bad_request(
            "no se permiten destinos internos o privados en producción",
        ));
    }
    Ok(parsed)
}

fn is_internal_host(host: &str) -> bool {
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    match host.parse::<IpAddr>() {
        Ok(ip) => !is_public_ip(ip),
        Err(_) => host == "localhost" || host.ends_with(".localhost"),
    }
}

struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addresses: Vec<_> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if addresses.iter().any(|addr| !is_public_ip(addr.ip())) {
                return Err("el host resuelve a una dirección interna".into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

pub fn client(production: bool) -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(Policy::none());
    if production {
        builder = builder.no_proxy().dns_resolver(Arc::new(PublicResolver));
    }
    builder
        .build()
        .expect("configuración válida del cliente HTTP saliente")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_internal_destinations_in_production() {
        for url in [
            "https://localhost./",
            "https://127.1/",
            "https://169.254.169.254/",
            "https://10.0.0.5/",
            "https://[::1]/",
            "http://example.com/",
        ] {
            assert!(validate(url, true).is_err(), "{url}");
        }
        assert!(validate("https://example.com/hook", true).is_ok());
    }
}
