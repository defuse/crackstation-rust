//! `GET /pow/challenge` -- hands the home page's script a proof-of-work challenge.
//!
//! See `libs::pow` for what a challenge is and why issuing one stores nothing.

use std::sync::Arc;

use axum::{
    extract::State,
    http::header,
    response::{IntoResponse, Response},
};

use crate::libs::pow::{now_unix_seconds, ProofOfWork};

/// The path the route is mounted at, and that `static/js/crackform.js` fetches.
pub const PATH: &str = "/pow/challenge";

/// Issue a challenge.
///
/// Takes only the gate rather than the whole `AppState` (which provides it through
/// `FromRef`), so the tests below can mount this exact handler on a router without a
/// database or a set of lookup tables.
pub async fn handle(State(pow): State<Arc<ProofOfWork>>) -> Response {
    challenge_response(&pow, now_unix_seconds())
}

/// Build the response for a challenge issued at `now`.
///
/// `no-store` because a challenge is single use: one served from a cache has already
/// been redeemed by whoever was given it first, and would be refused.
fn challenge_response(pow: &ProofOfWork, now: u64) -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        pow.issue(now).to_json(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    use crate::libs::pow::Difficulty;
    use crate::middleware::SecurityHeadersLayer;

    /// The route as `main.rs` mounts it, behind the security-headers layer, with the
    /// gate as its only state.
    fn app() -> Router {
        Router::new()
            .route(PATH, get(handle))
            .layer(SecurityHeadersLayer)
            .with_state(Arc::new(ProofOfWork::new(Difficulty::from_total(560))))
    }

    async fn request(method: Method) -> Response {
        app()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(PATH)
                    .header(header::HOST, "crackstation.net")
                    .body(Body::empty())
                    .expect("a valid request"),
            )
            .await
            .expect("the router is infallible")
    }

    /// Through the router: GET reaches the handler, and the response carries the
    /// site's Content-Security-Policy -- pinned here in full, since this is the policy
    /// that has to let the page fetch this very URL and run the solver.
    #[tokio::test]
    async fn get_is_routed_to_the_handler_and_carries_the_security_headers() {
        let response = request(Method::GET).await;

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).expect("typed"),
            "application/json"
        );
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).expect("uncacheable"),
            "no-store"
        );
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .expect("every response carries the policy"),
            "default-src 'none'; \
             script-src 'self' 'wasm-unsafe-eval'; \
             style-src 'self' 'unsafe-inline'; \
             img-src 'self' data:; \
             font-src 'self'; \
             connect-src 'self'; \
             worker-src 'self'; \
             form-action 'self'; \
             base-uri 'none'; \
             frame-ancestors 'self'"
        );
    }

    /// Challenges are handed out by GET (and so HEAD) only. Anything else is a 405
    /// whose `Allow` header the security layer must leave in place.
    #[tokio::test]
    async fn other_methods_are_refused_with_the_allowed_ones_listed() {
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            let response = request(method.clone()).await;

            assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{method}");
            assert_eq!(
                response.headers().get(header::ALLOW).expect("a 405 names what is allowed"),
                "GET,HEAD",
                "{method}"
            );
        }

        assert_eq!(request(Method::HEAD).await.status(), StatusCode::OK);
    }

    /// Check that `text` is `length` lowercase hex digits.
    fn assert_lowercase_hex(text: &str, length: usize, what: &str) {
        assert_eq!(text.len(), length, "{what} length");
        assert!(
            text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            "{what} must be lowercase hex, got {text:?}"
        );
    }

    #[tokio::test]
    async fn the_response_is_an_uncacheable_json_challenge() {
        let pow = ProofOfWork::new(Difficulty::from_total(560));

        let response = challenge_response(&pow, 1_800_000_000);

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).expect("typed"),
            "application/json"
        );
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).expect("uncacheable"),
            "no-store"
        );

        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("a small body");
        let body = std::str::from_utf8(&body).expect("JSON is UTF-8");

        // The id and tag are random, so take them out of the body and check that what
        // is left is exactly the fixed part.
        let token = body
            .strip_prefix(r#"{"challenge":""#)
            .and_then(|rest| rest.split('"').next())
            .expect("the body starts with the challenge");
        let fields: Vec<&str> = token.split('.').collect();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0], "1800000000");
        assert_lowercase_hex(fields[1], 32, "id");
        assert_lowercase_hex(fields[2], 64, "tag");

        assert_eq!(
            body,
            format!(
                r#"{{"challenge":"{token}","id":"{}","difficulty":140,"solutions":4}}"#,
                fields[1]
            )
        );
        assert_eq!(pow.totals().issued, 1);
    }

    /// The script on the page and the route have to name the same path, and the script
    /// is not Rust, so nothing but a test can hold them together.
    #[test]
    fn the_home_page_script_fetches_this_path() {
        let script = include_str!("../static/js/crackform.js");
        assert_eq!(
            script.matches(&format!("\"{PATH}\"")).count(),
            1,
            "static/js/crackform.js must fetch {PATH}"
        );
    }
}
