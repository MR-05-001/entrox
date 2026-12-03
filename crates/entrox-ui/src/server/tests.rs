use axum::body::{to_bytes, Body};
use axum::http::{request::Builder, Request};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::auth::CSRF_HEADER;

use super::*;

const PORT: u16 = 43210;
const HOST: &str = "127.0.0.1:43210";
const ORIGIN: &str = "http://127.0.0.1:43210";

fn request(method: Method, path: &str) -> Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, HOST)
}

fn exchange_request(nonce: &str, origin: &str) -> Request<Body> {
    request(Method::POST, "/api/auth/exchange")
        .header(header::ORIGIN, origin)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "nonce": nonce }).to_string()))
        .unwrap()
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

async fn json_body(response: Response) -> Value {
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[tokio::test]
async fn validates_hosts_and_origins_before_any_route_and_sends_security_headers() {
    let (state, nonce) = AppState::new(PORT, &[], false).unwrap();
    let app = router(state);
    let invalid_host = Request::get("/")
        .header(header::HOST, "rebind.example:43210")
        .body(Body::empty())
        .unwrap();
    let duplicate_host = request(Method::GET, "/")
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap();
    let upgrade = request(Method::GET, "/")
        .header(header::UPGRADE, "websocket")
        .header(header::ORIGIN, ORIGIN)
        .body(Body::empty())
        .unwrap();
    let missing_origin = request(Method::POST, "/api/auth/exchange")
        .body(Body::empty())
        .unwrap();
    let absolute_target = request(Method::GET, "http://rebind.example:43210/")
        .body(Body::empty())
        .unwrap();
    for invalid in [
        request(Method::OPTIONS, "/api/run")
            .body(Body::empty())
            .unwrap(),
        invalid_host,
        duplicate_host,
        upgrade,
        missing_origin,
        absolute_target,
        exchange_request(&nonce, "http://localhost:43210"),
        exchange_request(&nonce, "null"),
    ] {
        let response = send(&app, invalid).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(response.headers()[header::CONTENT_SECURITY_POLICY], CSP);
        assert!(!response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    }

    let response = send(&app, exchange_request(&nonce, ORIGIN)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(!response
        .headers()
        .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
}

#[tokio::test]
async fn nonce_is_single_use_and_session_requires_cookie_and_csrf() {
    let (state, nonce) = AppState::new(PORT, &[], false).unwrap();
    let app = router(state);
    let unauthenticated = request(Method::GET, "/api/session")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&app, unauthenticated).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let catalog_without_cookie = request(Method::GET, "/api/catalog")
        .body(Body::empty())
        .unwrap();
    let run_without_cookie = request(Method::POST, "/api/run")
        .header(header::ORIGIN, ORIGIN)
        .body(Body::empty())
        .unwrap();
    for request in [catalog_without_cookie, run_without_cookie] {
        assert_eq!(send(&app, request).await.status(), StatusCode::UNAUTHORIZED);
    }

    let (first, second) = tokio::join!(
        send(&app, exchange_request(&nonce, ORIGIN)),
        send(&app, exchange_request(&nonce, ORIGIN))
    );
    let (authenticated, replay) = if first.status() == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(authenticated.status(), StatusCode::OK);
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let set_cookie = authenticated.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("; HttpOnly"));
    assert!(set_cookie.contains("; SameSite=Strict"));
    assert!(!set_cookie.contains("Domain="));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    let credentials = json_body(authenticated).await;
    let csrf = credentials["csrf"].as_str().unwrap();
    assert_eq!(csrf.len(), 43);
    assert!(!cookie.contains(csrf));

    let session = request(Method::GET, "/api/session")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let response = send(&app, session).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await["csrf"], csrf);

    let wrong_host = Request::get("/api/session")
        .header(header::HOST, "localhost:43210")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&app, wrong_host).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let logout = || {
        request(Method::POST, "/api/auth/logout")
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &cookie)
    };
    let missing_csrf = logout().body(Body::empty()).unwrap();
    let wrong_csrf = logout()
        .header(CSRF_HEADER, &*nonce)
        .body(Body::empty())
        .unwrap();
    let duplicate_csrf = logout()
        .header(CSRF_HEADER, csrf)
        .header(CSRF_HEADER, csrf)
        .body(Body::empty())
        .unwrap();
    for invalid in [missing_csrf, wrong_csrf, duplicate_csrf] {
        assert_eq!(send(&app, invalid).await.status(), StatusCode::FORBIDDEN);
    }

    let valid = logout()
        .header(CSRF_HEADER, csrf)
        .body(Body::empty())
        .unwrap();
    let response = send(&app, valid).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));

    let revoked = request(Method::GET, "/api/session")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, revoked).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn forwarded_authorities_require_exact_matching_origins() {
    let forwarded = ["localhost:8090".to_owned()];
    let external = ["example.com:8090".to_owned()];
    assert!(AppState::new(PORT, &external, false).is_err());
    assert!(AppState::new(PORT, &external, true).is_ok());
    let origin = "http://localhost:8090";
    let (state, nonce) = AppState::new(PORT, &forwarded, false).unwrap();
    let app = router(state);
    let exchange = |request_origin| {
        Request::post("/api/auth/exchange")
            .header(header::HOST, &forwarded[0])
            .header(header::ORIGIN, request_origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "nonce": &*nonce }).to_string()))
            .unwrap()
    };
    assert_eq!(
        send(&app, exchange(ORIGIN)).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(send(&app, exchange(origin)).await.status(), StatusCode::OK);
}
