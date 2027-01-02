use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, uri::Authority},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
};
use uuid::Uuid;
use waymesh_access::Error;

use crate::{
    api::{self, Bearer, Failure},
    control::{Control, now},
};

#[derive(Clone)]
pub struct App {
    pub geo: crate::geo::Runtime,
    pub vps: crate::vps::Runtime,
    control: Arc<Mutex<Control>>,
    // Reject overload instead of unbounded queuing on the blocking pool.
    work: Arc<Semaphore>,
    pub login: Arc<Semaphore>,
    guests: Arc<StdMutex<GuestBudget>>,
    pub public_origin: Option<String>,
}

impl App {
    pub(crate) fn new(control: Control, public_origin: Option<String>) -> Self {
        Self {
            geo: crate::geo::Runtime::default(),
            vps: crate::vps::Runtime::default(),
            control: Arc::new(Mutex::new(control)),
            work: Arc::new(Semaphore::new(8)),
            login: Arc::new(Semaphore::new(1)),
            guests: Arc::new(StdMutex::new(GuestBudget {
                start: Instant::now(),
                used: 0,
            })),
            public_origin,
        }
    }

    pub(crate) async fn owner<T, F>(&self, owner: Bearer, action: F) -> Result<T, Failure>
    where
        F: FnOnce(&mut Control, &str) -> Result<T, Failure> + Send + 'static,
        T: Send + 'static,
    {
        Ok(self
            .run(move |ctl, now| {
                ctl.access.list_groups(owner.token(), now)?;
                action(ctl, owner.token())
            })
            .await?
            .0)
    }

    // Completion of an accepted operation must not compete with new requests
    // for a permit. The VPS operation lock bounds this to one writer.
    pub async fn complete<T, F>(&self, action: F) -> Result<T, Failure>
    where
        F: FnOnce(&mut Control) -> waymesh_access::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let mut control = self.control.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || action(&mut control))
            .await
            .map_err(|_| Error::Storage)?
            .map_err(Into::into)
    }

    pub async fn run<T, F>(&self, action: F) -> Result<axum::Json<T>, Failure>
    where
        F: FnOnce(&mut Control, i64) -> Result<T, Failure> + Send + 'static,
        T: Send + 'static,
    {
        let permit = self
            .work
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Throttled)?;
        let mut control = self.control.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            action(&mut control, now()?).map(axum::Json)
        })
        .await
        .map_err(|_| Error::Storage)?
    }
}

// Both guest surfaces share the same bounded budget. The proxy is the
// transport peer, so a caller cannot bypass this by spoofing forwarded IPs.
struct GuestBudget {
    start: Instant,
    used: u32,
}

impl GuestBudget {
    fn allow(&mut self, now: Instant) -> bool {
        if now.duration_since(self.start) >= Duration::from_secs(1) {
            self.start = now;
            self.used = 0;
        }
        if self.used >= 32 {
            return false;
        }
        self.used += 1;
        true
    }
}

async fn guest_budget(
    State(budget): State<Arc<StdMutex<GuestBudget>>>,
    request: Request,
    next: Next,
) -> Response {
    if !budget.lock().is_ok_and(|mut b| b.allow(Instant::now())) {
        return Failure::from(Error::Throttled).into_response();
    }
    next.run(request).await
}

async fn index() -> Response {
    let nonce = Uuid::new_v4().simple().to_string();
    let page = include_str!("../ui/index.html")
        .replace("/* Device flow */", include_str!("../ui/invite.js"))
        .replace("/* Outage simulation */", include_str!("../ui/outage.js"))
        .replace("/* GeoRU preview */", include_str!("../ui/geo.js"))
        .replace("/* Channel lab */", include_str!("../ui/channel-lab.js"))
        .replace("/* VPS flow */", include_str!("../ui/vps.js"))
        .replace("/* Pro board */", include_str!("../ui/pro.js"))
        .replace("/* Pro actions */", include_str!("../ui/pro-deploy.js"))
        .replace("<script>", &format!("<script nonce=\"{nonce}\">"));
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; \
         img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    );
    ([(header::CONTENT_SECURITY_POLICY, csp)], Html(page)).into_response()
}

fn only_header(headers: &HeaderMap, key: &str, expected: &str) -> bool {
    let mut values = headers.get_all(key).iter();
    values.next().is_some_and(|v| v == expected) && values.next().is_none()
}

#[derive(Clone)]
struct Origin {
    authority: String,
    url: String,
}

impl Origin {
    fn guest(url: &str) -> Result<Self, &'static str> {
        let invalid = "Use a canonical HTTPS origin such as https://enroll.example.org";
        let host = url.strip_prefix("https://").ok_or(invalid)?;
        let authority = host.parse::<Authority>().map_err(|_| invalid)?;
        if host.contains('@')
            || authority.host().is_empty()
            || host != host.to_ascii_lowercase()
            || matches!(authority.port_u16(), Some(0 | 443))
            || authority
                .port_u16()
                .map(|p| format!("{}:{p}", authority.host()))
                .unwrap_or_else(|| authority.host().to_string())
                != host
        {
            return Err(invalid);
        }
        Ok(Self {
            authority: host.to_string(),
            url: url.to_string(),
        })
    }

    fn accepts(&self, request: &Request) -> bool {
        let h = request.headers();
        request.uri().authority().is_none()
            && request.uri().query().is_none()
            && only_header(h, "host", &self.authority)
            && (!h.contains_key("origin") || only_header(h, "origin", &self.url))
            && (request.uri().path() == "/"
                || !h.contains_key("sec-fetch-site")
                || only_header(h, "sec-fetch-site", "same-origin"))
    }
}

async fn guard(State(origin): State<Origin>, request: Request, next: Next) -> Response {
    let mut response = if origin.accepts(&request) {
        next.run(request).await
    } else {
        Failure::new(StatusCode::FORBIDDEN, "untrusted request origin").into_response()
    };
    // Default extractor errors can contain input fragments. Keep them out of responses.
    if !response.status().is_success()
        && !only_header(response.headers(), "content-type", "application/json")
    {
        let code = response.status();
        response = Failure::new(code, code.canonical_reason().unwrap_or("invalid request"))
            .into_response();
    }
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    response
}

fn router(app: App, origin: Origin, owner: bool) -> Router {
    let mut api =
        api::guest()
            .layer(DefaultBodyLimit::max(8 * 1024))
            .layer(middleware::from_fn_with_state(
                app.guests.clone(),
                guest_budget,
            ));
    if owner {
        api = api.merge(api::owner());
    }
    Router::new()
        .route("/", get(index))
        .nest("/api", api)
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn_with_state(origin, guard))
        .with_state(app)
}

async fn listen(listener: TcpListener, app: Router) -> std::io::Result<()> {
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

pub async fn serve(
    control: Control,
    port: u16,
    public_origin: Option<String>,
    guest_port: u16,
    auto_georu: bool,
    ready: impl FnOnce(&str),
) -> Result<(), Box<dyn std::error::Error>> {
    let guest = public_origin.as_deref().map(Origin::guest).transpose()?;
    let store = control.geo_store();
    let app = App::new(control, public_origin);
    let geo = app.geo.clone();
    let local = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let addr = local.local_addr()?;
    let authority = if addr.port() == 80 {
        addr.ip().to_string()
    } else {
        addr.to_string()
    };
    let url = format!("http://{authority}");
    let guest = if let Some(origin) = guest {
        let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, guest_port)).await?;
        Some((socket, router(app.clone(), origin, false)))
    } else {
        None
    };
    let console = router(
        app,
        Origin {
            url: url.clone(),
            authority,
        },
        true,
    );
    geo.initialize(&store, auto_georu).await;
    println!("Local console: {url}");
    if let Some((socket, _)) = &guest {
        println!("Guest proxy target: http://{}", socket.local_addr()?);
    }
    std::io::stdout().flush()?;
    ready(&url);
    let servers = async {
        if let Some((socket, enroll)) = guest {
            tokio::try_join!(listen(local, console), listen(socket, enroll))?;
        } else {
            listen(local, console).await?;
        }
        std::io::Result::Ok(())
    };
    // Dropping the server also drops the updater, including any network I/O.
    tokio::select! {
        result = servers => result?,
        never = geo.maintain(&store) => match never {},
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_limit_uses_a_monotonic_window() {
        let start = Instant::now();
        let mut budget = GuestBudget { start, used: 0 };
        for _ in 0..32 {
            assert!(budget.allow(start));
        }
        assert!(!budget.allow(start + Duration::from_millis(999)));
        assert!(budget.allow(start + Duration::from_secs(1)));
    }

    #[test]
    fn only_canonical_https_origins_are_accepted() {
        for origin in [
            "http://enroll.example.org",
            "https://example.org/a",
            "https://example.org/",
            "https://example.org:443",
            "https://user@example.org",
            "https://example.org?x",
            "https://example.org:0",
            "https://example.org:65536",
        ] {
            assert!(Origin::guest(origin).is_err(), "{origin}");
        }
        assert!(Origin::guest("https://enroll.example.org:8443").is_ok());
    }
}
