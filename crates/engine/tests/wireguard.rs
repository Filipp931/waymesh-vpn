use std::net::{Ipv4Addr, UdpSocket};

use base64::prelude::*;
use secrecy::ExposeSecret;
use serde_json::json;
use waymesh_engine::{ClientConfig, Egress, Protocol, ServerConfig, generate_pair_for};

fn pair() -> (ClientConfig, ServerConfig) {
    let addr = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    generate_pair_for(Protocol::Wireguard, addr, addr).unwrap()
}

#[test]
fn peer_identity_is_independent_of_the_endpoint() {
    let (a, _) = pair();
    let mut b = a.clone();
    b.endpoint.set_port(if a.endpoint.port() == 51820 {
        51821
    } else {
        51820
    });
    b.validate().unwrap();
    assert!(a.shares_wireguard_peer(&b));
    assert!(!a.shares_wireguard_peer(&pair().0));
    let tls = waymesh_engine::generate_pair(a.endpoint, a.endpoint)
        .unwrap()
        .0;
    assert!(!a.shares_wireguard_peer(&tls));
    assert!(!tls.shares_wireguard_peer(&tls));
}

#[test]
fn separate_private_keys_and_no_external_routes_or_tls() {
    let (client, server) = pair();
    let mut c = serde_json::to_value(&client).unwrap();
    let mut s = serde_json::to_value(&server).unwrap();
    let key = c["wireguard"]["private_key"].as_str().unwrap();
    let peer = s["wireguard"]["private_key"].as_str().unwrap();
    assert!(key != peer);
    let server_json = server.config_json().unwrap();
    let client_json = client.config_json().unwrap();
    assert!(!server_json.expose_secret().contains(key));
    assert!(!client_json.expose_secret().contains(peer));
    assert!(!format!("{client:?}").contains(key));
    assert!(!format!("{server:?}").contains(peer));
    assert!(c.get("ca_pem").is_none() && c.get("server_name").is_none());
    assert!(s.get("certificate_pem").is_none() && s.get("key_pem").is_none());

    let keys = c["wireguard"].clone();
    let zero = BASE64_STANDARD.encode([0u8; 32]);
    let invalid = [
        json!(null),
        json!([key, keys["peer_public_key"]]),
        json!({"private_key":key,"peer_public_key":keys["peer_public_key"],"allowed_ips":["0.0.0.0/0"]}),
        json!({"private_key":key,"peer_public_key":s["wireguard"]["peer_public_key"]}),
        json!({"private_key":key,"peer_public_key":zero}),
        json!({"private_key":zero,"peer_public_key":keys["peer_public_key"]}),
        json!({"private_key":key,"peer_public_key":"incomplete"}),
    ];
    for field in invalid {
        c["wireguard"] = field;
        assert!(ClientConfig::from_json(&serde_json::to_vec(&c).unwrap()).is_err());
    }
    c["wireguard"] = keys;
    c["ca_pem"] = json!("not a certificate");
    s["key_pem"] = json!("not a key");
    assert!(ClientConfig::from_json(&serde_json::to_vec(&c).unwrap()).is_err());
    assert!(ServerConfig::from_json(&serde_json::to_vec(&s).unwrap()).is_err());
}

#[tokio::test]
async fn each_direction_requires_the_configured_peer() {
    let (client, server) = pair();
    let client =
        ClientConfig::from_json(client.config_json().unwrap().expose_secret().as_bytes()).unwrap();
    let server =
        ServerConfig::from_json(server.config_json().unwrap().expose_secret().as_bytes()).unwrap();
    let relay = server.start(Egress::ProbesOnly).await.unwrap();
    for _ in 0..3 {
        let (tcp, udp) = client.measure_probe().await.unwrap();
        assert!(tcp.is_some() && udp.is_some());
    }
    let other = serde_json::to_value(pair().0).unwrap();
    let swapped = |field: &str| {
        let mut modified = serde_json::to_value(&client).unwrap();
        modified["wireguard"][field] = other["wireguard"][field].clone();
        ClientConfig::from_json(&serde_json::to_vec(&modified).unwrap()).unwrap()
    };
    let wrong_client = swapped("private_key");
    let wrong_relay = swapped("peer_public_key");
    let (unauthorized, untrusted) =
        tokio::join!(wrong_client.measure_probe(), wrong_relay.measure_probe());
    assert_eq!(unauthorized.unwrap(), (None, None));
    assert_eq!(untrusted.unwrap(), (None, None));
    client.probe().await.unwrap();
    relay.stop().await.unwrap();
}

#[tokio::test]
async fn exact_listener_is_reserved_at_start_and_released_on_stop() {
    let (_, server) = pair();
    let occupied = UdpSocket::bind(server.listen).unwrap();
    assert!(server.validate().is_ok());
    assert!(server.start(Egress::ProbesOnly).await.is_err());
    drop(occupied);
    let relay = server.start(Egress::ProbesOnly).await.unwrap();
    assert!(UdpSocket::bind(server.listen).is_err());
    #[cfg(target_os = "linux")]
    assert!(UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), server.listen.port())).is_ok());
    relay.stop().await.unwrap();
    assert!(UdpSocket::bind(server.listen).is_ok());
}
