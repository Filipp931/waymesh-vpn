use crate::{
    Error, GeoRu, GeoStore, Registrations, registry,
    store::{Snapshot, valid_tag},
};
use reqwest::{
    Client, StatusCode,
    header::{CONTENT_ENCODING, ETAG, IF_NONE_MATCH},
};
use ring::digest::{SHA256, digest};
use rustls::{ClientConfig, RootCertStore, crypto::ring as tls_ring};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::spawn_blocking;

const RIPE: &str = "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest";
const MIRROR: &str = "https://ftp.apnic.net/stats/ripe-ncc/delegated-ripencc-latest";
const MAX_BODY: usize = 16 * 1024 * 1024;

#[expect(
    deprecated,
    reason = "Use the same explicit MSVC-compatible TLS provider as waymesh-distribution"
)]
fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    tls_ring::default_provider().into()
}

fn client(roots: RootCertStore) -> Result<Client, Error> {
    let tls = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Source)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .no_decompression()
        .connect_timeout(Duration::from_secs(5))
        .read_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| Error::Source)
}

struct CopyFromOrigin {
    body: Option<Vec<u8>>,
    tag: String,
}

async fn get(client: &Client, url: &str, prior: &str) -> Result<CopyFromOrigin, Error> {
    let mut request = client.get(url);
    if !prior.is_empty() {
        request = request.header(IF_NONE_MATCH, prior);
    }
    let mut response = request.send().await.map_err(|_| Error::Source)?;
    let tag = response
        .headers()
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .filter(|text| valid_tag(text))
        .unwrap_or_default()
        .to_owned();
    if response.status() == StatusCode::NOT_MODIFIED && !prior.is_empty() && prior == tag {
        return Ok(CopyFromOrigin { body: None, tag });
    }
    if response.status() != StatusCode::OK || response.headers().contains_key(CONTENT_ENCODING) {
        return Err(Error::Source);
    }
    let size = response.content_length().unwrap_or_default();
    if size > MAX_BODY as u64 {
        return Err(Error::Size);
    }
    let mut bytes = Vec::with_capacity(size as usize);
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Source)? {
        if chunk.len() > MAX_BODY - bytes.len() {
            return Err(Error::Size);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(CopyFromOrigin {
        body: Some(bytes),
        tag,
    })
}

fn agree(
    old: Option<&Snapshot>,
    a: CopyFromOrigin,
    b: CopyFromOrigin,
    now: u64,
) -> Result<(Snapshot, Option<Registrations>), Error> {
    let tags = [a.tag, b.tag];
    let (index, hints) = match (a.body, b.body) {
        (Some(left), Some(right)) if left == right => {
            let hash = digest(&SHA256, &left);
            let (index, hints) = registry::parse(&left, hash.as_ref().try_into().unwrap(), now)?;
            (index, Some(hints))
        }
        (Some(_), Some(_)) => return Err(Error::Disagreement),
        (left, right) => {
            let mut cached = old.ok_or(Error::Source)?.index.clone();
            if let Some(full) = left.or(right)
                && digest(&SHA256, &full).as_ref() != cached.digest
            {
                return Err(Error::Disagreement);
            }
            if !cached.is_fresh(now) {
                return Err(Error::Time);
            }
            cached.checked = now;
            (cached, None)
        }
    };
    Ok((Snapshot { index, tags }, hints))
}

impl GeoStore {
    /// Check both fixed HTTPS origins. A failed refresh never authorizes new
    /// ranges. Requires a Tokio runtime with networking and timers.
    pub async fn refresh(&self) -> Result<GeoRu, Error> {
        self.refresh_after(None).await
    }

    /// Keep the caller's last authenticated snapshot as a second baseline if
    /// the cache was reset or restored during this session.
    pub async fn refresh_after(&self, previous: Option<GeoRu>) -> Result<GeoRu, Error> {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let client = client(roots)?;
        let store = self.clone();
        let (writer, old) =
            spawn_blocking(move || Ok::<_, Error>((store.writer()?, store.read()?)))
                .await
                .map_err(|_| Error::Storage)??;
        let tags = old
            .as_ref()
            .filter(|s| previous.as_ref().is_none_or(|p| p == &s.index))
            .map_or(["", ""], |s| [s.tags[0].as_str(), s.tags[1].as_str()]);
        let (a, b) = tokio::try_join!(get(&client, RIPE, tags[0]), get(&client, MIRROR, tags[1]))?;
        let store = self.clone();
        spawn_blocking(move || {
            let _guard = writer;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::Time)?
                .as_secs();
            let (next, hints) = agree(old.as_ref(), a, b, now)?;
            let index = store.commit(old.as_ref(), previous.as_ref(), next)?;
            // Metadata is optional. Its absence cannot block a routing update
            // or trigger another download. Keep it outside the worker frame.
            if let Some(hints) = hints {
                let _ = store.save_registrations(&hints);
            }
            Ok(index)
        })
        .await
        .map_err(|_| Error::Storage)?
    }
}

#[cfg(test)]
mod tests;
