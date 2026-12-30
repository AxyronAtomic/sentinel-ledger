use crate::{security::network::IpNetwork, AppState};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue},
    middleware::Next,
    response::Response,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

const RESOLVED_HEADER: &str = "x-sentinel-client-ip";

pub async fn resolve_client_ip(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let ip = resolve(peer, req.headers(), &state.config.trusted_proxies);
    if let Ok(value) = HeaderValue::from_str(&ip.to_string()) {
        req.headers_mut().insert(RESOLVED_HEADER, value);
    }
    next.run(req).await
}

fn resolve(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNetwork]) -> IpAddr {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|network| network.contains(ip));
    let mut current = peer.to_canonical();
    if !is_trusted(current) {
        return current;
    }
    let forwarded: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .collect();
    for hop in forwarded.iter().rev() {
        let Ok(ip) = hop.trim().parse::<IpAddr>() else {
            break;
        };
        current = ip.to_canonical();
        if !is_trusted(current) {
            break;
        }
    }
    current
}

pub fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get(RESOLVED_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forwarded(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", value.parse().unwrap());
        headers
    }

    #[test]
    fn ignores_forwarded_header_from_untrusted_peer() {
        let peer = "198.51.100.1".parse().unwrap();
        assert_eq!(resolve(peer, &forwarded("203.0.113.9"), &[]), peer);
    }

    #[test]
    fn takes_the_first_untrusted_hop_from_the_right() {
        let trusted = IpNetwork::parse_list("10.0.0.0/8").unwrap();
        let ip = resolve(
            "10.0.0.2".parse().unwrap(),
            &forwarded("127.0.0.1, 203.0.113.9, 10.0.0.3"),
            &trusted,
        );
        assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }
}
