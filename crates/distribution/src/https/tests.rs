use super::*;
use crate::{Directory, Endpoint, MAX_LIFETIME, Node, Trust};
use ed25519_dalek::SigningKey;
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn directory(version: u64) -> Directory {
    Directory {
        network_id: Uuid::from_u128(123),
        group: "family".into(),
        version,
        issued_at: 10,
        expires_at: 100,
        mirrors: vec![
            "https://a.example/dir".into(),
            "https://b.example/dir".into(),
        ],
        nodes: vec![Node {
            id: "entry".into(),
            active: Endpoint {
                generation: 1,
                address: "192.0.2.1:443".parse().unwrap(),
                identity: [1; 32],
            },
            replacement: Some(Endpoint {
                generation: 2,
                address: "192.0.2.2:443".parse().unwrap(),
                identity: [2; 32],
            }),
        }],
    }
}

fn bootstrap() -> Trust {
    let dir = directory(1);
    Trust {
        network_id: dir.network_id,
        group: dir.group,
        issuer: signer().verifying_key().to_bytes(),
        mirrors: dir.mirrors,
        minimum: None,
    }
}

fn signed(version: u64) -> Vec<u8> {
    directory(version).sign(&signer()).unwrap()
}

#[test]
fn rejects_bad_mirrors_and_anchors() {
    for bad in [
        "http://c.example/x",
        "https://user:pass@c.example/x",
        "https://@c.example/x",
        "https://c.example/x?token=secret",
        "https://c.example/x#fragment",
        "https://c.example/%2f",
        "https://c.example:0",
        "https://b.example:8443/different",
        "https://b.example./",
    ] {
        let mut trust = bootstrap();
        trust.mirrors[0] = bad.into();
        assert!(matches!(Cache::new(trust), Err(Error::Mirrors)), "{bad}");
    }
    let mut trust = bootstrap();
    trust.mirrors.pop();
    assert!(matches!(Cache::new(trust), Err(Error::Mirrors)));
    let mut trust = bootstrap();
    trust.issuer = [0; 32];
    assert!(matches!(Cache::new(trust), Err(Error::Trust)));
}

#[test]
fn issuer_group_network_time_and_exact_bytes_are_bound() {
    let mut cache = Cache::new(bootstrap()).unwrap();
    let mut other = directory(1);
    other.group = "other".into();
    assert_eq!(
        cache.accept(&other.sign(&signer()).unwrap(), 10),
        Err(Error::Scope)
    );
    let mut other = directory(1);
    other.network_id = Uuid::from_u128(456);
    assert_eq!(
        cache.accept(&other.sign(&signer()).unwrap(), 10),
        Err(Error::Scope)
    );
    let fake = directory(1)
        .sign(&SigningKey::from_bytes(&[27; 32]))
        .unwrap();
    assert_eq!(cache.accept(&fake, 10), Err(Error::Signature));
    let mut changed = signed(1);
    changed.push(b' ');
    assert_eq!(cache.accept(&changed, 10), Err(Error::Signature));
    changed[64] ^= 1;
    assert_eq!(cache.accept(&changed, 10), Err(Error::Invalid));
    assert_eq!(cache.accept(&[0; 8], 10), Err(Error::Invalid));
    assert_eq!(
        cache.accept(&vec![0; MAX_BYTES + 1], 10),
        Err(Error::Invalid)
    );
    assert_eq!(cache.accept(&signed(1), 9), Err(Error::Time));
    assert_eq!(cache.accept(&signed(1), 100), Err(Error::Time));
    assert_eq!(cache.current(10), Err(Error::Unavailable));
    assert_eq!(cache.trust(), &bootstrap());
}

#[test]
fn rejects_ambiguous_nodes_and_unbounded_lifetimes() {
    let mut dir = directory(1);
    dir.nodes.push(dir.nodes[0].clone());
    assert_eq!(dir.sign(&signer()), Err(Error::Invalid));
    let mut dir = directory(1);
    dir.nodes[0].active.identity = [2; 32];
    assert_eq!(dir.sign(&signer()), Err(Error::Invalid));
    let mut dir = directory(1);
    dir.nodes[0].active.generation = 2;
    assert_eq!(dir.sign(&signer()), Err(Error::Invalid));
    let mut dir = directory(1);
    dir.expires_at = dir.issued_at + MAX_LIFETIME + 1;
    assert_eq!(dir.sign(&signer()), Err(Error::Invalid));
}

#[test]
fn newest_valid_version_wins_in_any_order_and_rolls_mirrors() {
    let mut next = directory(200);
    next.mirrors[0] = "https://new.example/dir".into();
    let mut fake = signed(201);
    fake[1] ^= 1;
    let mut bodies = vec![signed(1), fake, next.sign(&signer()).unwrap(), signed(2)];
    for _ in 0..2 {
        let mut cache = Cache::new(bootstrap()).unwrap();
        assert_eq!(cache.select(bodies.clone(), 20), Ok(Source::Mirror));
        assert_eq!(cache.current(20), Ok(&next));
        assert_eq!(cache.trust().mirrors, next.mirrors);
        assert_eq!(cache.select(vec![signed(199)], 99), Ok(Source::Cached));
        assert_eq!(cache.select(vec![], 100), Err(Error::Time));
        bodies.reverse();
    }
}

#[test]
fn offline_restart_requires_fresh_signed_snapshot_at_trusted_floor() {
    let mut cache = Cache::new(bootstrap()).unwrap();
    cache.accept(&signed(30), 10).unwrap();
    let saved = serde_json::to_string(cache.trust()).unwrap();
    let snapshot = cache.snapshot().unwrap();
    let mut restored = Cache::new(serde_json::from_str(&saved).unwrap()).unwrap();
    assert_eq!(restored.accept(&signed(29), 11), Err(Error::Rollback));
    assert_eq!(restored.select(vec![], 11), Err(Error::Unavailable));
    restored.accept(snapshot, 11).unwrap();
    assert_eq!(restored.select(vec![], 99), Ok(Source::Cached));
    assert_eq!(restored.current(100), Err(Error::Time));
    assert_eq!(restored.accept(snapshot, 100), Err(Error::Time));
}

#[test]
fn signed_fork_quarantines_version_across_restart_until_a_newer_release() {
    let mut cache = Cache::new(bootstrap()).unwrap();
    cache.accept(&signed(9), 10).unwrap();
    let mut fork = directory(10);
    fork.mirrors[0] = "https://other.example/dir".into();
    let conflicting = fork.sign(&signer()).unwrap();
    assert_eq!(
        cache.select(vec![conflicting.clone(), signed(10)], 10),
        Err(Error::Fork)
    );
    assert_eq!(cache.trust().mirrors, bootstrap().mirrors);
    assert!(cache.snapshot().is_none());
    let mut restored = Cache::new(cache.trust().clone()).unwrap();
    assert_eq!(restored.accept(&signed(9), 11), Err(Error::Rollback));
    assert_eq!(restored.accept(&signed(10), 11), Err(Error::Fork));
    assert_eq!(restored.accept(&conflicting, 11), Err(Error::Fork));
    assert_eq!(restored.current(11), Err(Error::Fork));
    restored.accept(&signed(20), 11).unwrap();
    assert_eq!(restored.current(11), Ok(&directory(20)));
}

fn local_pair() -> (Client, TlsAcceptor) {
    let names = vec!["127.0.0.1".to_string(), "localhost".to_string()];
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(names).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let server = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
    (
        client(roots).unwrap(),
        TlsAcceptor::from(std::sync::Arc::new(server)),
    )
}

async fn serve_once(tls: TlsAcceptor, host: &str, headers: &str, body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let head = format!("HTTP/1.1 {headers}\r\nConnection: close\r\n\r\n");
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let Ok(mut stream) = tls.accept(stream).await else {
            return;
        };
        let mut req = [0u8; 2048];
        let mut n = 0;
        while n < req.len() && !req[..n].ends_with(b"\r\n\r\n") {
            match stream.read(&mut req[n..]).await {
                Ok(0) | Err(_) => return,
                Ok(len) => n += len,
            }
        }
        if !req[..n].starts_with(b"GET /dir HTTP/1.1\r\n") {
            return;
        }
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(&body).await;
        let _ = stream.shutdown().await;
    });
    format!("https://{host}:{port}/dir")
}

#[tokio::test]
async fn polls_independent_https_mirrors_and_replaces_stale_primary() {
    let (client, tls) = local_pair();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut dir = directory(3);
    dir.issued_at = now;
    dir.expires_at = now + 3600;
    let stale = serve_once(
        tls.clone(),
        "localhost",
        "200 OK",
        dir.sign(&signer()).unwrap(),
    )
    .await;
    dir.version = 15;
    let fresh = serve_once(tls, "127.0.0.1", "200 OK", dir.sign(&signer()).unwrap()).await;
    let mut trust = bootstrap();
    trust.mirrors = vec![stale, fresh];
    let mut cache = Cache::new(trust).unwrap();
    assert_eq!(cache.refresh_with(client).await, Ok(Source::Mirror));
    assert_eq!(cache.current(now), Ok(&dir));
    assert_eq!(cache.trust().mirrors, dir.mirrors);
}

#[tokio::test]
async fn rejects_untrusted_tls_redirects_and_oversized_streams() {
    let (client, tls) = local_pair();
    let host = "127.0.0.1";
    let target = serve_once(tls.clone(), host, "200 OK", signed(1)).await;
    let redirect = serve_once(
        tls.clone(),
        host,
        &format!("302 Found\r\nLocation: {target}"),
        vec![],
    )
    .await;
    let oversized = serve_once(tls.clone(), host, "200 OK", vec![0; MAX_BYTES + 1]).await;
    let (untrusted, _) = local_pair();
    let wrong = serve_once(tls, host, "200 OK", signed(1)).await;
    for url in [redirect, oversized] {
        assert!(
            get(client.clone(), Url::parse(&url).unwrap())
                .await
                .is_none()
        );
    }
    assert!(get(untrusted, Url::parse(&wrong).unwrap()).await.is_none());
    // The redirect target must still have its single response available.
    assert_eq!(
        get(client, Url::parse(&target).unwrap()).await,
        Some(signed(1))
    );
}

#[test]
fn rejects_aliases_and_invalid_sail_addresses() {
    for address in [
        "[::ffff:192.0.2.1]:443",
        "[::ffff:0.0.0.0]:443",
        "[::ffff:224.0.0.1]:443",
        "255.255.255.255:443",
        "[fe80::1%12]:443",
        "192.0.2.2:0",
    ] {
        let mut dir = directory(1);
        dir.nodes[0].replacement.as_mut().unwrap().address = address.parse().unwrap();
        assert_eq!(dir.sign(&signer()), Err(Error::Invalid), "{address}");
    }
}

#[test]
fn persisted_generation_floors_reject_stale_candidates_and_retargeting() {
    let mut cache = Cache::new(bootstrap()).unwrap();
    cache.accept(&signed(1), 10).unwrap();
    let mut changed = directory(2);
    changed.nodes[0].replacement.as_mut().unwrap().address = "192.0.2.99:443".parse().unwrap();
    assert_eq!(
        cache.accept(&changed.sign(&signer()).unwrap(), 10),
        Err(Error::Rollback)
    );
    let mut promoted = directory(3);
    promoted.nodes[0].active = promoted.nodes[0].replacement.take().unwrap();
    cache
        .accept(&promoted.sign(&signer()).unwrap(), 10)
        .unwrap();
    let mut absent = directory(4);
    absent.nodes[0].id = "spare".into();
    cache.accept(&absent.sign(&signer()).unwrap(), 10).unwrap();
    let mut restored = Cache::new(cache.trust().clone()).unwrap();
    assert_eq!(restored.accept(&signed(99), 10), Err(Error::Rollback));
    let mut rollback = directory(100);
    rollback.nodes[0].replacement = None;
    rollback.nodes[0].active.generation = 3;
    restored
        .accept(&rollback.sign(&signer()).unwrap(), 10)
        .unwrap();
    assert_eq!(restored.current(10), Ok(&rollback));
}

#[test]
fn fork_after_restart_reverts_to_prior_mirrors_even_if_conflict_is_expired() {
    let mut cache = Cache::new(bootstrap()).unwrap();
    let mut rotated = directory(2);
    rotated.mirrors[0] = "https://new.example/dir".into();
    rotated.expires_at = 200;
    cache.accept(&rotated.sign(&signer()).unwrap(), 10).unwrap();
    let mut restored = Cache::new(cache.trust().clone()).unwrap();
    restored.accept(cache.snapshot().unwrap(), 11).unwrap();
    assert_eq!(restored.select(vec![signed(2)], 101), Err(Error::Fork));
    assert_eq!(restored.trust().mirrors, bootstrap().mirrors);
}

#[tokio::test]
async fn backup_alone_delivers_a_signed_directory_when_primary_fails() {
    let (client, tls) = local_pair();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut dir = directory(16);
    dir.issued_at = now;
    dir.expires_at = now + 3600;
    let down = serve_once(tls.clone(), "localhost", "503 Unavailable", vec![]).await;
    let backup = serve_once(tls, "127.0.0.1", "200 OK", dir.sign(&signer()).unwrap()).await;
    let trust = Trust {
        mirrors: vec![down, backup],
        ..bootstrap()
    };
    let mut cache = Cache::new(trust).unwrap();
    assert_eq!(cache.refresh_with(client).await, Ok(Source::Mirror));
    assert_eq!(cache.current(now), Ok(&dir));
}

#[test]
fn neither_half_of_a_signed_fork_can_advance_generation_history() {
    let mut invalid = directory(3);
    invalid.nodes[0].replacement.as_mut().unwrap().generation = u64::MAX;
    let mut bodies = vec![invalid.sign(&signer()).unwrap(), signed(3)];
    for _ in 0..2 {
        let mut cache = Cache::new(bootstrap()).unwrap();
        cache.accept(&signed(1), 10).unwrap();
        assert_eq!(cache.select(bodies.clone(), 10), Err(Error::Fork));
        cache.accept(&signed(4), 10).unwrap();
        assert_eq!(cache.current(10), Ok(&directory(4)));
        bodies.reverse();
    }
}

#[test]
fn latest_candidate_cannot_be_dropped_or_retargeted_during_a_version_jump() {
    let mut changed = directory(20);
    changed.nodes[0].replacement = None;
    let mut bodies = vec![signed(2), changed.sign(&signer()).unwrap()];
    for _ in 0..2 {
        let mut cache = Cache::new(bootstrap()).unwrap();
        assert_eq!(cache.select(bodies.clone(), 10), Ok(Source::Mirror));
        assert_eq!(cache.current(10), Ok(&directory(2)));
        bodies.reverse();
    }
}
