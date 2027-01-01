use super::*;
use crate::tests::desktop::release;
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

fn response(body: Option<Vec<u8>>) -> CopyFromOrigin {
    CopyFromOrigin {
        body,
        tag: "\"synthetic\"".into(),
    }
}

#[test]
fn revalidation_is_bound_to_prior_bytes_and_cannot_extend_the_deadline() {
    let now = 1_767_308_401;
    let fresh = || response(Some(release().into_bytes()));
    let unchanged = || response(None);
    let (old, hints) = agree(None, fresh(), fresh(), now).unwrap();
    assert!(hints.is_some());
    let expiry = old.index.expires_at();
    let refresh = |a, b| agree(Some(&old), a, b, now + 1);
    let (next, hints) = refresh(unchanged(), unchanged()).unwrap();
    assert!(hints.is_none());
    assert_eq!(next.index.expires_at(), expiry);
    assert_eq!(next.index.checked_at(), now + 1);
    assert_eq!(refresh(fresh(), unchanged()).unwrap().0.index, next.index);
    let mismatch = || response(Some(b"different".to_vec()));
    assert!(matches!(
        refresh(fresh(), mismatch()),
        Err(Error::Disagreement)
    ));
    assert!(matches!(
        refresh(mismatch(), unchanged()),
        Err(Error::Disagreement)
    ));
    assert!(matches!(
        agree(Some(&old), unchanged(), unchanged(), expiry),
        Err(Error::Time)
    ));
    assert!(matches!(
        agree(None, unchanged(), unchanged(), now),
        Err(Error::Source)
    ));
}

// The only listener used by the tests is isolated loopback.
async fn serve(status: &str, prior: &str) -> Result<CopyFromOrigin, Error> {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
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
    let tls = TlsAcceptor::from(std::sync::Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/fixture", listener.local_addr().unwrap());
    let reply = format!("HTTP/1.1 {status}");
    let test = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tls.accept(stream).await.unwrap();
        let mut request = Vec::new();
        while request.len() < 2048 && !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        stream.write_all(reply.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        String::from_utf8(request).unwrap().to_ascii_lowercase()
    });
    let result = get(&client(roots).unwrap(), &url, prior).await;
    let request = test.await.unwrap();
    assert_eq!(
        request.contains("if-none-match: \"test\""),
        !prior.is_empty()
    );
    result
}

#[tokio::test]
async fn local_tls_requires_a_valid_revalidation_or_a_bounded_full_response() {
    let ok = serve(
        "200 OK\r\nContent-Length: 3\r\nETag: \"test\"\r\n\r\nabc",
        "",
    )
    .await
    .unwrap();
    assert_eq!(ok.body.unwrap(), b"abc");
    assert_eq!(ok.tag, "\"test\"");
    let unchanged = "304 Not Modified\r\nETag: \"test\"\r\n\r\n";
    assert!(serve(unchanged, "\"test\"").await.unwrap().body.is_none());
    assert!(matches!(serve(unchanged, "").await, Err(Error::Source)));
    assert!(matches!(
        serve("304 Not Modified\r\nETag: \"other\"\r\n\r\n", "\"test\"").await,
        Err(Error::Source)
    ));
    let large = format!("200 OK\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1);
    assert!(matches!(serve(&large, "").await, Err(Error::Size)));
    for bad in [
        "302 Found\r\nLocation: /wrong\r\n\r\n",
        "206 Partial Content\r\n\r\n",
        "200 OK\r\nContent-Encoding: gzip\r\n\r\n",
        "200 OK\r\nContent-Length: 3\r\n\r\nab",
    ] {
        assert!(matches!(serve(bad, "").await, Err(Error::Source)));
    }
}
