use super::{Cache, Error, MAX_BYTES, SIGNATURE_LEN, Source, urls};
use reqwest::{Client, StatusCode, Url};
use rustls::{ClientConfig, RootCertStore, crypto::ring};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::JoinSet;

#[expect(
    deprecated,
    reason = "ring supports this workspace on MSVC without CMake, for conventional TLS only"
)]
fn provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    ring::default_provider().into()
}

fn client(roots: RootCertStore) -> Result<Client, Error> {
    let tls = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::Runtime)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .no_decompression()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|_| Error::Runtime)
}

async fn get(client: Client, url: Url) -> Option<Vec<u8>> {
    let mut response = client.get(url).send().await.ok()?;
    if response.status() != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|len| len > MAX_BYTES as u64)
    {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if chunk.len() > MAX_BYTES - bytes.len() {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    Some(bytes)
}

impl Cache {
    /// Read all configured mirrors concurrently, then check freshness at decision time.
    /// Requires a Tokio runtime with network and timer support.
    pub async fn refresh_https(&mut self) -> Result<Source, Error> {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        self.refresh_with(client(roots)?).await
    }

    async fn refresh_with(&mut self, client: Client) -> Result<Source, Error> {
        let mut pending = JoinSet::new();
        for url in urls(&self.trust.mirrors)? {
            pending.spawn(get(client.clone(), url));
        }
        let mut bodies = Vec::new();
        while let Some(result) = pending.join_next().await {
            if let Ok(Some(bytes)) = result {
                bodies.push(bytes);
            }
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Runtime)?
            .as_secs();
        self.select(bodies, now)
    }

    fn select(&mut self, bodies: Vec<Vec<u8>>, now: u64) -> Result<Source, Error> {
        let mut verified: Vec<_> = bodies
            .into_iter()
            .filter_map(|bytes| self.verify(&bytes).ok().map(|dir| (dir, bytes)))
            .collect();
        // Check generations in publication order regardless of response order.
        // At one version, check a live payload before stale evidence of a fork.
        verified.sort_unstable_by_key(|(dir, _)| (dir.version, dir.fresh(now).is_err()));
        let mut source = Source::Cached;
        for batch in verified.chunk_by(|a, b| a.0.version == b.0.version) {
            let (dir, body) = &batch[0];
            let floor = self.trust.minimum.as_ref().map_or(0, |c| c.version);
            if dir.version < floor || (dir.version > floor && dir.fresh(now).is_err()) {
                continue;
            }
            if batch
                .iter()
                .any(|(_, other)| other[SIGNATURE_LEN..] != body[SIGNATURE_LEN..])
            {
                self.quarantine(dir.version);
            } else if self.advance(dir.clone(), body, now).is_ok() {
                source = Source::Mirror;
            }
        }
        self.current(now).map(|_| source)
    }
}

#[cfg(test)]
mod tests;
