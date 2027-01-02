//! A generated SOCKS5 pair accepts only authenticated CONNECT inside TLS.
use std::{net::Ipv4Addr, time::Duration};

use sail::{
    config::model::CertificateStore,
    transport::tls::{TlsClient, roots::Roots},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use waymesh_engine::{ClientConfig, Egress, Protocol, generate_pair_for};

async fn secured(config: &ClientConfig) -> impl AsyncRead + AsyncWrite + Unpin {
    let roots = Roots::of(CertificateStore::None).unwrap();
    let tls = TlsClient::new(&[], Some(&config.ca_pem), false, None, &roots).unwrap();
    let socket = TcpStream::connect(config.endpoint).await.unwrap();
    tls.connect(&config.server_name, socket, None, None)
        .await
        .unwrap()
}

#[tokio::test]
async fn socks_rejects_plaintext_anonymous_and_separate_udp_relays() {
    let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let (client, server) = generate_pair_for(Protocol::Socks, addr, addr).unwrap();
    let server = server.start(Egress::ProbesOnly).await.unwrap();
    let result = timeout(Duration::from_secs(5), async {
        // A plaintext greeting must never receive a SOCKS5 response.
        let mut plain = TcpStream::connect(addr).await.unwrap();
        plain.write_all(&[5, 1, 2]).await.unwrap();
        let _ = plain.shutdown().await;
        if let Ok(first) = plain.read_u8().await {
            assert_ne!(first, 5);
        }

        let mut anonymous = secured(&client).await;
        anonymous.write_all(&[5, 1, 0]).await.unwrap();
        let mut reply = [0; 2];
        anonymous.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0xff]);

        let mut stream = secured(&client).await;
        stream.write_all(&[5, 1, 2]).await.unwrap();
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 2]);
        let fixture = serde_json::to_value(&client).unwrap();
        let secret = fixture["auth"].as_str().unwrap().as_bytes();
        let mut auth = b"\x01\x06device".to_vec();
        auth.push(u8::try_from(secret.len()).unwrap());
        auth.extend_from_slice(secret);
        stream.write_all(&auth).await.unwrap();
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [1, 0]);
        stream
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 7]);
        client.probe().await.unwrap();
    })
    .await;
    server.stop().await.unwrap();
    result.unwrap();
}
