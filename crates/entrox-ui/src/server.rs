use std::collections::BTreeMap;
use std::future::IntoFuture;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, Request, State},
    http::{header, uri::Authority, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::auth::{AuthState, IDLE_LIMIT};
use crate::run::RunState;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none'";

#[derive(Clone)]
pub(crate) struct AppState {
    auth: Arc<AuthState>,
    authorities: Arc<BTreeMap<String, String>>,
    pub(crate) jobs: RunState,
}

impl AppState {
    pub(crate) fn new(
        port: u16,
        forwarded_hosts: &[String],
        allow_plain_http_exposure: bool,
    ) -> io::Result<(Self, Zeroizing<String>)> {
        let authorities = authority_pairs(port, forwarded_hosts, allow_plain_http_exposure)?;
        let (auth, nonce) = AuthState::new(Instant::now())?;
        Ok((
            Self {
                auth: Arc::new(auth),
                authorities: Arc::new(authorities),
                jobs: RunState::default(),
            },
            nonce,
        ))
    }
}

fn authority_pairs(
    port: u16,
    forwarded_hosts: &[String],
    allow_plain_http_exposure: bool,
) -> io::Result<BTreeMap<String, String>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "use a canonical host:port; non-loopback forwarding requires --allow-plain-http-exposure",
        )
    };
    let mut pairs = BTreeMap::new();
    for host in forwarded_hosts {
        let authority: Authority = host.parse().map_err(|_| invalid())?;
        let name = authority.host();
        let loopback = name == "localhost"
            || name
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        let forwarded_port = authority.port_u16().filter(|port| *port != 0);
        if host.to_ascii_lowercase() != *host
            || forwarded_port.is_none()
            || host.contains('@')
            || (!loopback && !allow_plain_http_exposure)
        {
            return Err(invalid());
        }
        // Browsers omit the default port in Host and Origin.
        let canonical = if forwarded_port == Some(80) {
            name
        } else {
            host.as_str()
        };
        pairs.insert(canonical.to_owned(), format!("http://{canonical}"));
    }
    if pairs.len() != forwarded_hosts.len() {
        return Err(invalid());
    }
    for host in [format!("127.0.0.1:{port}"), format!("localhost:{port}")] {
        pairs.insert(host.clone(), format!("http://{host}"));
    }
    Ok(pairs)
}

fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/session", get(session))
        .route(
            "/api/catalog",
            get(|| async { Json(crate::engine::catalog()) }),
        )
        .route("/api/auth/logout", post(logout))
        .merge(crate::run::routes())
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticate));

    Router::new()
        .route(
            "/api/auth/exchange",
            post(exchange).layer(DefaultBodyLimit::max(256)),
        )
        .merge(protected)
        .fallback(get(asset))
        .layer(middleware::from_fn_with_state(state.clone(), http_policy))
        .with_state(state)
}

pub(crate) async fn serve(listener: TcpListener, state: AppState) -> io::Result<()> {
    tokio::select! {
        result = axum::serve(listener, router(state.clone())).into_future() => result,
        () = idle_shutdown(state) => Ok(()),
    }
}

async fn idle_shutdown(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if state.auth.idle_for(Instant::now()) >= IDLE_LIMIT
            && state.jobs.idle_for().is_some_and(|idle| idle >= IDLE_LIMIT)
        {
            return;
        }
    }
}

#[derive(Clone)]
struct RequestAuthority(String);

async fn http_policy(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let response = match validate_http(&state, &request) {
        Some(authority) => {
            request.extensions_mut().insert(RequestAuthority(authority));
            next.run(request).await
        }
        None => denied(StatusCode::FORBIDDEN),
    };
    security_headers(response)
}

fn validate_http(state: &AppState, request: &Request) -> Option<String> {
    let authority = single_header(request.headers(), header::HOST)?;
    let origin = state.authorities.get(authority)?;
    if request.method() == Method::OPTIONS
        || request.headers().contains_key(header::UPGRADE)
        || request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|v| v == "cross-site")
        || (request.headers().contains_key(header::ORIGIN)
            && single_header(request.headers(), header::ORIGIN) != Some(origin.as_str()))
        || request
            .uri()
            .authority()
            .is_some_and(|value| value.as_str() != authority)
        || request
            .uri()
            .scheme_str()
            .is_some_and(|value| value != "http")
        || (mutates(request.method())
            && single_header(request.headers(), header::ORIGIN) != Some(origin.as_str()))
    {
        return None;
    }
    Some(authority.to_owned())
}

fn mutates(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn single_header(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn authenticate(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let Some(RequestAuthority(authority)) = request.extensions().get() else {
        return denied(StatusCode::FORBIDDEN);
    };
    match state.auth.authorize(
        authority,
        request.headers(),
        mutates(request.method()),
        request.uri().path() == "/api/session",
        state.jobs.idle_for(),
        Instant::now(),
    ) {
        Ok(csrf) => {
            if let Some(csrf) = csrf {
                request.extensions_mut().insert(SessionCsrf(csrf));
            }
            next.run(request).await
        }
        Err(status) => denied(status),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExchangeRequest {
    nonce: String,
}

#[derive(Clone)]
struct SessionCsrf(Zeroizing<String>);

#[derive(Serialize)]
struct SessionReply<'a> {
    csrf: &'a str,
}

async fn exchange(
    State(state): State<AppState>,
    Extension(RequestAuthority(authority)): Extension<RequestAuthority>,
    parsed: Result<Json<ExchangeRequest>, JsonRejection>,
) -> Response {
    let nonce = match parsed {
        Ok(Json(payload)) => Zeroizing::new(payload.nonce),
        Err(error) => return denied(error.status()),
    };
    let exchange = match state.auth.exchange(&authority, &nonce, Instant::now()) {
        Ok(exchange) => exchange,
        Err(status) => return denied(status),
    };
    let mut response = Json(SessionReply {
        csrf: &exchange.csrf,
    })
    .into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, exchange.cookie);
    response
}

async fn session(Extension(SessionCsrf(csrf)): Extension<SessionCsrf>) -> Response {
    Json(SessionReply { csrf: &csrf }).into_response()
}

async fn logout(State(state): State<AppState>) -> Response {
    match state.auth.logout() {
        Ok(cookie) => (StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response(),
        Err(status) => denied(status),
    }
}

async fn asset(uri: Uri) -> Response {
    match crate::assets::embedded_asset(uri.path()) {
        Some((mime, bytes)) => ([(header::CONTENT_TYPE, mime)], bytes).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn denied(status: StatusCode) -> Response {
    let message = match status {
        StatusCode::UNAUTHORIZED => "invalid or expired workbench authorization",
        StatusCode::FORBIDDEN => "workbench request rejected",
        StatusCode::PAYLOAD_TOO_LARGE => "workbench request is too large",
        StatusCode::INTERNAL_SERVER_ERROR => "workbench request failed",
        _ => "invalid workbench request",
    };
    (status, Json(serde_json::json!({"error": message}))).into_response()
}

#[cfg(test)]
mod tests;
