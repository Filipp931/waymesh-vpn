use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    time::Duration,
};

use sail_netstack::{emit_udp_packet, parse_ip_packet, parse_udp_datagram};
use secrecy::ExposeSecret;
use tokio::time::timeout;
use waymesh_engine::{
    ClientConfig, Egress, Protocol, ServerConfig, Transport, compiled_features, generate_pair,
    generate_pair_for,
};
use waymesh_link::{PROBE_ADDR, PROBE_LEN, desktop::TUN_IP};

fn pair() -> (ClientConfig, ServerConfig) {
    let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    generate_pair(addr, addr).unwrap()
}

fn managed(protocol: Protocol) -> (ClientConfig, ServerConfig) {
    let local = (Ipv4Addr::LOCALHOST, 0);
    let addr = match protocol.transport() {
        Transport::Tcp => TcpListener::bind(local).unwrap().local_addr().unwrap(),
        Transport::Udp => UdpSocket::bind(local).unwrap().local_addr().unwrap(),
    };
    generate_pair_for(protocol, addr, addr).unwrap_or_else(|e| panic!("generating {protocol}: {e}"))
}

#[test]
fn legacy_vless_json_is_byte_identical() {
    let (client, server) = pair();
    let expected_client = format!(
        r#"{{"endpoint":"{}","uuid":"{}","server_name":"{}","ca_pem":{}}}"#,
        client.endpoint,
        client.uuid,
        client.server_name,
        serde_json::to_string(&client.ca_pem).unwrap(),
    );
    let expected_server = format!(
        r#"{{"listen":"{}","uuid":"{}","certificate_pem":{},"key_pem":{}}}"#,
        server.listen,
        server.uuid,
        serde_json::to_string(&server.certificate_pem).unwrap(),
        serde_json::to_string(server.key_pem.expose_secret()).unwrap(),
    );
    assert!(client.config_json().unwrap().expose_secret() == expected_client);
    assert!(server.config_json().unwrap().expose_secret() == expected_server);
}

#[test]
fn each_managed_pair_has_one_strict_credential_shape() {
    for protocol in Protocol::ALL {
        assert_eq!(protocol.as_str().parse::<Protocol>().unwrap(), protocol);
        assert_eq!(
            protocol.transport().as_str().parse::<Transport>().unwrap(),
            protocol.transport()
        );
        let (client, server) = managed(protocol);
        let mut c = serde_json::to_value(&client).unwrap();
        let mut s = serde_json::to_value(&server).unwrap();
        let debug = format!("{client:?} {server:?}");
        let has_secret = !matches!(
            protocol,
            Protocol::Vless | Protocol::Vmess | Protocol::Wireguard
        );
        assert_eq!(c.get("auth").is_some(), has_secret);
        assert_eq!(s.get("auth").is_some(), has_secret);
        if has_secret {
            assert!(s["auth"] == c["auth"]);
            assert!(!debug.contains(c["auth"].as_str().unwrap()));
            let mut missing = c.clone();
            missing.as_object_mut().unwrap().remove("auth");
            assert!(ClientConfig::from_json(&serde_json::to_vec(&missing).unwrap()).is_err());
        }
        for invalid in [
            serde_json::Value::Null,
            "".into(),
            "wrong".into(),
            "A".repeat(43).into(),
        ] {
            c["auth"] = invalid.clone();
            s["auth"] = invalid;
            assert!(ClientConfig::from_json(&serde_json::to_vec(&c).unwrap()).is_err());
            assert!(ServerConfig::from_json(&serde_json::to_vec(&s).unwrap()).is_err());
        }
        let mut mismatched = server;
        mismatched.key_pem = pair().1.key_pem;
        assert!(
            mismatched.validate().is_err(),
            "{protocol} accepted an unrelated leaf key"
        );
    }
    for value in [
        "",
        "VLESS",
        "hysteria",
        "direct",
        " socks",
        "socks5",
        "shadowtls",
    ] {
        assert!(value.parse::<Protocol>().is_err());
    }
}

#[test]
fn invalid_pem_names_and_untyped_inputs_never_reach_the_engine() {
    let (client, server) = pair();
    for ca in [
        "/tmp/relay.crt".to_owned(),
        format!("{}extra", client.ca_pem),
        format!("{}{}", client.ca_pem, client.ca_pem),
        client.ca_pem.replace("-----END", "AAAA\n-----END"),
        server.certificate_pem.clone(),
        "-----BEGIN CERTIFICATE-----\nZg==\n-----END CERTIFICATE-----".into(),
    ] {
        let mut invalid = client.clone();
        invalid.ca_pem = ca;
        assert!(invalid.validate().is_err());
    }
    for name in ["localhost", "127.0.0.1", "*.invalid", "a..b", "a b.invalid"] {
        let mut invalid = client.clone();
        invalid.server_name = name.into();
        assert!(invalid.validate().is_err());
    }
    for protocol in [serde_json::json!({"vless":null}), "direct".into(), 1.into()] {
        let mut invalid = serde_json::to_value(&client).unwrap();
        invalid["protocol"] = protocol;
        assert!(ClientConfig::from_json(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }
    assert!(ServerConfig::from_json(&[b' '; 4097]).is_err());
    assert!(ClientConfig::from_json(b"[]").is_err());
}

async fn authenticated_pair(protocol: Protocol) {
    let (client, server) = managed(protocol);
    let client =
        ClientConfig::from_json(client.config_json().unwrap().expose_secret().as_bytes()).unwrap();
    let server =
        ServerConfig::from_json(server.config_json().unwrap().expose_secret().as_bytes()).unwrap();
    assert_eq!(client.protocol, protocol);
    assert_eq!(server.protocol, protocol);
    let running = server.start(Egress::ProbesOnly).await.unwrap();
    let (tcp, udp) = client.measure_probe().await.unwrap();
    assert!(tcp.is_some(), "{protocol} TCP failed");
    assert!(udp.is_some(), "{protocol} UDP failed");
    let other = managed(protocol).0;
    let mut wrong = client.clone();
    wrong.ca_pem = other.ca_pem.clone();
    assert_eq!(
        wrong.measure_probe().await.unwrap(),
        (None, None),
        "{protocol} trusted another CA"
    );
    let mut wrong = client.clone();
    wrong.server_name = "unexpected.invalid".into();
    assert_eq!(
        wrong.measure_probe().await.unwrap(),
        (None, None),
        "{protocol} ignored the SAN"
    );
    let mut wrong = other;
    wrong.ca_pem = client.ca_pem.clone();
    wrong.server_name = client.server_name.clone();
    wrong.endpoint = client.endpoint;
    assert_eq!(
        wrong.measure_probe().await.unwrap(),
        (None, None),
        "{protocol} accepted another credential"
    );
    client.probe().await.unwrap();
    running.stop().await.unwrap();
}

macro_rules! check_pairs {
    ($($name:ident => $protocol:ident),* $(,)?) => {$(
        #[tokio::test]
        async fn $name() {
            authenticated_pair(Protocol::$protocol).await;
        }
    )*};
}

check_pairs! {
    trojan_tls => Trojan,
    vmess_tls => Vmess,
    hysteria2_quic => Hysteria2,
    tuic_quic => Tuic,
    anytls => Anytls,
    sail_tls => Sail,
    http_connect_tls_uot => Http,
    socks5_tls_uot => Socks,
}

#[test]
fn build_has_protocols_and_packet_stack_without_remote_control() {
    let features = compiled_features();
    for feature in [
        "inbound-vless",
        "outbound-vless",
        "tls",
        "inbound-tun",
        "inbound-shadowsocks",
        "outbound-shadowsocks",
        "inbound-trojan",
        "outbound-trojan",
        "inbound-vmess",
        "outbound-vmess",
        "quic",
        "wireguard",
    ] {
        assert!(features.contains(&feature), "missing {feature}");
    }
    for feature in [
        "api",
        "clash-api",
        "outbound-provider",
        "auto-reload",
        "http-client",
    ] {
        assert!(!features.contains(&feature));
    }
}

#[test]
fn credentials_are_strict_separate_and_redacted() {
    let (client, server) = pair();
    let client_json = client.config_json().unwrap();
    let server_json = server.config_json().unwrap();
    let debug = format!("{client:?} {server:?}");
    assert!(!debug.contains(&client.uuid.to_string()));
    assert!(!debug.contains("PRIVATE KEY"));
    assert!(!client_json.expose_secret().contains("PRIVATE KEY"));
    assert_eq!(
        ClientConfig::from_json(client_json.expose_secret().as_bytes())
            .unwrap()
            .uuid,
        server.uuid
    );
    assert_eq!(
        ServerConfig::from_json(server_json.expose_secret().as_bytes())
            .unwrap()
            .uuid,
        client.uuid
    );
    assert!(ClientConfig::from_json(server_json.expose_secret().as_bytes()).is_err());
    assert!(ServerConfig::from_relay_json(server_json.expose_secret().as_bytes()).is_err());
    let mut json = serde_json::to_value(&client).unwrap();
    json["insecure"] = true.into();
    assert!(ClientConfig::from_json(&serde_json::to_vec(&json).unwrap()).is_err());
    let mut invalid = client.clone();
    invalid.ca_pem.push_str(&client.ca_pem);
    assert!(invalid.validate().is_err());
    let mut invalid = client.clone();
    invalid.uuid = uuid::Uuid::nil();
    assert!(invalid.validate().is_err());
    let mut invalid = server;
    invalid.key_pem = pair().1.key_pem;
    assert!(invalid.validate().is_err());
}

#[tokio::test]
async fn vless_tls_and_xudp_verify_the_server_name_ca_and_uuid() {
    let (client, server) = pair();
    let running = server.start(Egress::ProbesOnly).await.unwrap();
    assert!(running.is_running());
    client.probe().await.unwrap();
    let (tcp, xudp) = client.measure_probe().await.unwrap();
    assert!(tcp.is_some() && xudp.is_some());

    let mut wrong = client.clone();
    wrong.ca_pem = pair().0.ca_pem;
    assert!(wrong.probe().await.is_err());
    let mut wrong = client.clone();
    wrong.server_name = "wrong.invalid".to_owned();
    assert!(wrong.probe().await.is_err());
    assert_eq!(wrong.measure_probe().await.unwrap(), (None, None));
    let mut wrong = client.clone();
    wrong.uuid = uuid::Uuid::new_v4();
    assert!(wrong.probe().await.is_err());

    client.probe().await.unwrap();
    running.stop().await.unwrap();
}

#[tokio::test]
async fn dynamic_packet_tunnel_carries_tcp_and_udp_without_an_os_adapter() {
    for protocol in Protocol::ALL {
        packet_tunnel(protocol).await;
    }
}

async fn packet_tunnel(protocol: Protocol) {
    let (config, server) = managed(protocol);
    let server = server.start(Egress::ProbesOnly).await.unwrap();
    let client = config.start().await.unwrap();
    assert!(client.is_running());
    assert!(client.attach_tun(1400, 0).await.is_err());
    let mut flow = client.attach_tun(1400, 8).await.unwrap();
    let source = SocketAddr::from((TUN_IP, 31000));
    let bytes = [42; PROBE_LEN];
    flow.uplink
        .send(emit_udp_packet(source, PROBE_ADDR, &bytes, 64, 1).unwrap())
        .await
        .unwrap();
    let packet = timeout(Duration::from_secs(5), flow.downlink.recv())
        .await
        .unwrap_or_else(|_| panic!("missing UDP return packet for {protocol}"))
        .unwrap();
    let reply = parse_udp_datagram(parse_ip_packet(&packet, true).unwrap(), true).unwrap();
    assert_eq!(reply.source, PROBE_ADDR);
    assert_eq!(reply.destination, source);
    assert_eq!(reply.payload, bytes);
    timeout(
        Duration::from_secs(5),
        tcp_exchange(&mut flow, source, &bytes),
    )
    .await
    .unwrap_or_else(|_| panic!("missing TCP return packet for {protocol}"));
    client.detach_tun().await.unwrap();
    assert!(flow.downlink.recv().await.is_none());
    assert!(flow.uplink.send(vec![0x45]).await.is_err());
    client.stop().await.unwrap();
    server.stop().await.unwrap();
}

async fn tcp_exchange(
    flow: &mut waymesh_engine::TunPacketFlow,
    source: SocketAddr,
    challenge: &[u8],
) {
    use sail_netstack::{SendControl, SeqNumber, TcpFlags, emit_tcp_segment, parse_tcp_segment};

    let syn = SendControl {
        sequence: SeqNumber::new(700),
        acknowledgment: SeqNumber::new(0),
        flags: TcpFlags::SYN,
        window: 32_000,
    };
    flow.uplink
        .send(emit_tcp_segment(source, PROBE_ADDR, syn, &[], 64, 2).unwrap())
        .await
        .unwrap();
    let packet = flow.downlink.recv().await.unwrap();
    let segment = parse_tcp_segment(parse_ip_packet(&packet, true).unwrap(), true).unwrap();
    assert!(segment.meta.flags.contains(TcpFlags::SYN));
    assert_eq!(segment.meta.acknowledgment, Some(SeqNumber::new(701)));
    let ack = SendControl {
        sequence: SeqNumber::new(701),
        acknowledgment: segment.meta.sequence.wrapping_add(1),
        flags: TcpFlags::ACK,
        window: 32_000,
    };
    flow.uplink
        .send(emit_tcp_segment(source, PROBE_ADDR, ack, challenge, 64, 3).unwrap())
        .await
        .unwrap();
    loop {
        let packet = flow.downlink.recv().await.unwrap();
        let reply = parse_tcp_segment(parse_ip_packet(&packet, true).unwrap(), true).unwrap();
        assert_eq!(reply.source, PROBE_ADDR);
        assert_eq!(reply.destination, source);
        if !reply.payload.is_empty() {
            assert_eq!(reply.payload, challenge);
            return;
        }
    }
}
