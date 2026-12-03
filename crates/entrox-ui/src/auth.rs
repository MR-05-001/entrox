use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const TOKEN_BYTES: usize = 32;
const NONCE_LIFETIME: Duration = Duration::from_secs(5 * 60);
pub(crate) const IDLE_LIMIT: Duration = Duration::from_secs(30 * 60);
pub(crate) const CSRF_HEADER: &str = "x-entrox-csrf";

pub(crate) struct AuthState {
    cookie_name: String,
    inner: Mutex<AuthData>,
}

struct AuthData {
    nonce: Option<Zeroizing<String>>,
    nonce_expiration: Instant,
    failed_exchanges: u8,
    session: Option<Session>,
    last_authorized: Instant,
}

struct Session {
    authority: String,
    token: Zeroizing<String>,
    csrf: Zeroizing<String>,
}

pub(crate) struct Exchange {
    pub(crate) cookie: HeaderValue,
    pub(crate) csrf: Zeroizing<String>,
}

impl AuthState {
    pub(crate) fn new(now: Instant) -> std::io::Result<(Self, Zeroizing<String>)> {
        let nonce = random_token()?;
        let instance_id = random_token()?;
        Ok((
            Self {
                cookie_name: format!("entrox_{}", instance_id.as_str()),
                inner: Mutex::new(AuthData {
                    nonce: Some(nonce.clone()),
                    nonce_expiration: now + NONCE_LIFETIME,
                    failed_exchanges: 0,
                    session: None,
                    last_authorized: now,
                }),
            },
            nonce,
        ))
    }

    pub(crate) fn exchange(
        &self,
        authority: &str,
        presented: &str,
        now: Instant,
    ) -> Result<Exchange, StatusCode> {
        let mut data = self.lock()?;
        if now >= data.nonce_expiration {
            data.nonce = None;
        }
        let matches = data
            .nonce
            .as_ref()
            .is_some_and(|nonce| token_matches(nonce, presented));
        if !matches {
            if data.nonce.is_some() {
                data.failed_exchanges += 1;
                if data.failed_exchanges >= 5 {
                    data.nonce = None;
                }
            }
            return Err(StatusCode::UNAUTHORIZED);
        }
        let token = random_token().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let csrf = random_token().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let cookie = self.cookie_header(&token, "")?;
        data.nonce = None;
        data.session = Some(Session {
            authority: authority.to_owned(),
            token,
            csrf: csrf.clone(),
        });
        data.last_authorized = now;
        Ok(Exchange { cookie, csrf })
    }

    pub(crate) fn authorize(
        &self,
        authority: &str,
        headers: &HeaderMap,
        require_csrf: bool,
        include_csrf: bool,
        job_idle: Option<Duration>,
        now: Instant,
    ) -> Result<Option<Zeroizing<String>>, StatusCode> {
        let token = cookie_token(headers, &self.cookie_name).ok_or(StatusCode::UNAUTHORIZED)?;
        let mut data = self.lock()?;
        if now.saturating_duration_since(data.last_authorized) >= IDLE_LIMIT
            && job_idle.is_some_and(|duration| duration >= IDLE_LIMIT)
        {
            data.session = None;
        }
        let session = data
            .session
            .as_ref()
            .filter(|session| {
                session.authority == authority && token_matches(&session.token, token)
            })
            .ok_or(StatusCode::UNAUTHORIZED)?;

        if require_csrf {
            let mut values = headers.get_all(CSRF_HEADER).iter();
            let actual = values.next().and_then(|value| value.to_str().ok());
            if values.next().is_some()
                || !actual.is_some_and(|actual| token_matches(&session.csrf, actual))
            {
                return Err(StatusCode::FORBIDDEN);
            }
        }

        let csrf = include_csrf.then(|| session.csrf.clone());
        data.last_authorized = now;
        Ok(csrf)
    }

    pub(crate) fn logout(&self) -> Result<HeaderValue, StatusCode> {
        self.lock()?.session = None;
        self.cookie_header("", "; Max-Age=0")
    }

    pub(crate) fn idle_for(&self, now: Instant) -> Duration {
        self.lock().map_or(IDLE_LIMIT, |data| {
            now.saturating_duration_since(data.last_authorized)
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, AuthData>, StatusCode> {
        self.inner
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
    }

    fn cookie_header(&self, value: &str, trailing: &str) -> Result<HeaderValue, StatusCode> {
        let cookie = Zeroizing::new(format!(
            "{}={value}; Path=/api; HttpOnly; SameSite=Strict{trailing}",
            self.cookie_name
        ));
        let mut header =
            HeaderValue::from_str(&cookie).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        header.set_sensitive(true);
        Ok(header)
    }
}

fn random_token() -> std::io::Result<Zeroizing<String>> {
    let mut token = Zeroizing::new([0; TOKEN_BYTES]);
    getrandom::fill(&mut token[..]).map_err(|error| {
        std::io::Error::other(format!("could not generate a launch token ({error})"))
    })?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(&token[..])))
}

fn token_matches(expected: &str, presented: &str) -> bool {
    bool::from(expected.as_bytes().ct_eq(presented.as_bytes()))
}

fn cookie_token<'a>(headers: &'a HeaderMap, cookie_name: &str) -> Option<&'a str> {
    let mut matches = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|field| field.trim().split_once('='))
        .filter_map(|(name, value)| (name == cookie_name).then_some(value));
    let token = matches.next()?;
    matches.next().is_none().then_some(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifth_invalid_code_consumes_the_launch_nonce() {
        let now = Instant::now();
        for attempts in [4, 5] {
            let (auth, nonce) = AuthState::new(now).unwrap();
            for _ in 0..attempts {
                assert_eq!(
                    auth.exchange("localhost:8090", "wrong", now).err(),
                    Some(StatusCode::UNAUTHORIZED)
                );
            }
            assert_eq!(
                auth.exchange("localhost:8090", &nonce, now).is_ok(),
                attempts < 5
            );
        }
    }

    #[test]
    fn nonce_expiry_does_not_extend_idle_and_instances_are_independent() {
        let now = Instant::now();
        let (first, nonce) = AuthState::new(now).unwrap();
        let (second, _) = AuthState::new(now).unwrap();
        assert_eq!(
            second.exchange("localhost:8090", &nonce, now).err(),
            Some(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            first
                .exchange("localhost:8090", &nonce, now + NONCE_LIFETIME)
                .err(),
            Some(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(first.idle_for(now + IDLE_LIMIT), IDLE_LIMIT);
    }

    #[test]
    fn expired_sessions_cannot_be_extended() {
        let now = Instant::now();
        let authority = "localhost:8090";
        let (auth, nonce) = AuthState::new(now).unwrap();
        let exchange = auth.exchange(authority, &nonce, now).unwrap();
        let mut headers = HeaderMap::new();
        let cookie = exchange.cookie.to_str().unwrap().split(';').next().unwrap();
        headers.insert(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
        assert_eq!(
            auth.authorize(
                authority,
                &headers,
                false,
                false,
                Some(IDLE_LIMIT),
                now + IDLE_LIMIT
            )
            .err(),
            Some(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn an_active_job_preserves_the_session_until_the_next_idle_interval() {
        let now = Instant::now();
        let authority = "localhost:8090";
        let (auth, nonce) = AuthState::new(now).unwrap();
        let exchange = auth.exchange(authority, &nonce, now).unwrap();
        let mut headers = HeaderMap::new();
        let cookie = exchange.cookie.to_str().unwrap().split(';').next().unwrap();
        headers.insert(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
        assert!(auth
            .authorize(authority, &headers, false, false, None, now + IDLE_LIMIT)
            .is_ok());
        assert!(auth
            .authorize(
                authority,
                &headers,
                false,
                false,
                Some(Duration::ZERO),
                now + IDLE_LIMIT + IDLE_LIMIT,
            )
            .is_ok());
    }
}
