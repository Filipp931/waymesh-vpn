use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener},
    time::Duration,
};

use sail_netstack::{emit_udp_packet, parse_ip_packet, parse_udp_datagram};
use secrecy::ExposeSecret;
use tokio::time::timeout;
use waymesh_engine::{ClientConfig, Egress, ServerConfig, compiled_features, generate_pair};
use waymesh_link::{PROBE_ADDR, PROBE_LEN, desktop::TUN_IP};

fn pair() -> (ClientConfig, ServerConfig) {
    let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap();
    generate_pair(addr, addr).unwrap()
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
    let (config, server) = pair();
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
        .unwrap()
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
    .unwrap();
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
