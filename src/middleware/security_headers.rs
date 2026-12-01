//! Security Headers Middleware
//!
//! Adds security-related HTTP headers to all responses:
//! - X-Frame-Options: SAMEORIGIN
//! - X-Content-Type-Options: nosniff
//! - Referrer-Policy: strict-origin-when-cross-origin
//! - Strict-Transport-Security (HSTS) - only over HTTPS, not for localhost

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Request, Response, StatusCode},
};
use std::net::SocketAddr;
use std::task::{Context, Poll};
use tower::{Layer, Service};

use super::url_canonicalization::is_dev_host;
use crate::libs::util::is_https;
use crate::registry::{resolve_path, PathLookupResult};

/// Whether this path's page forbids caching.
fn check_no_cache(path: &str) -> bool {
    match resolve_path(path) {
        PathLookupResult::Canonical(page) => page.no_cache,
        _ => false,
    }
}

/// Whether this path serves code the browser runs for the proof of work.
///
/// These responses are sent with `Cache-Control: no-cache`, which lets a browser keep
/// its copy but makes it ask whether the copy is current before every use. Without it a
/// browser decides for itself how long a file with only a `Last-Modified` date stays
/// fresh -- commonly a tenth of the file's age, which for a script untouched for a year
/// is over a month. After a deploy, a returning visitor would then run the old script
/// against the new page, or solve the old puzzle for the new server, and be unable to
/// submit anything until the copy happened to expire.
fn is_client_code(path: &str) -> bool {
    path.starts_with("/js/") || path.starts_with("/wasm/")
}

/// Tower layer for security headers
/// The Content-Security-Policy sent with every response.
///
/// Kept as a constant so the integration tests can assert the exact string a browser
/// receives, rather than a substring of it.
const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; \
script-src 'self' 'wasm-unsafe-eval'; \
style-src 'self' 'unsafe-inline'; \
img-src 'self' data:; \
font-src 'self'; \
connect-src 'self'; \
worker-src 'self'; \
form-action 'self'; \
base-uri 'none'; \
frame-ancestors 'self'";

#[derive(Clone)]
pub struct SecurityHeadersLayer;

impl<S> Layer<S> for SecurityHeadersLayer {
    type Service = SecurityHeadersMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SecurityHeadersMiddleware { inner }
    }
}

/// The actual middleware service
#[derive(Clone)]
pub struct SecurityHeadersMiddleware<S> {
    inner: S,
}

impl<S> Service<Request<Body>> for SecurityHeadersMiddleware<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_string();

        let connection_ip = req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        let is_https = connection_ip
            .map(|ip| is_https(ip, req.headers()))
            .unwrap_or(false);

        let is_dev = is_dev_host(&host);

        // Resolved before the inner service runs, because the response no longer
        // carries the path.
        let is_no_cache_page = check_no_cache(req.uri().path());
        let is_client_code = is_client_code(req.uri().path());

        Box::pin(async move {
            let mut response = inner.call(req).await?;
            let headers = response.headers_mut();

            // Deliberately no Content-Type handling here. Every response that carries a
            // body already declares its own type -- askama sets text/html; charset=utf-8,
            // axum's (StatusCode, &str) responses set text/plain; charset=utf-8, and
            // ServeDir sets the file's mime type. The responses that arrive here without
            // one are the bodyless ones: 304, 412, and the 301/307 redirects. Supplying a
            // default would land on exactly those, telling a cache that a stored
            // text/css is now HTML, which RFC 9110 5.4.5 forbids a 304 from doing.
            //
            // So: do not add one back. If a response ever shows up untyped and needs a
            // type, fix it where it is built.

            // X-Frame-Options: SAMEORIGIN (always)
            headers.insert(
                header::X_FRAME_OPTIONS,
                "SAMEORIGIN".parse().expect("valid header value"),
            );

            // X-Content-Type-Options: nosniff
            headers.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                "nosniff".parse().expect("valid header value"),
            );

            // Referrer-Policy
            headers.insert(
                header::REFERRER_POLICY,
                "strict-origin-when-cross-origin".parse().expect("valid header value"),
            );

            // Content-Security-Policy.
            //
            // The site's own inventory is small: stylesheets under /css, images under
            // /images, three scripts under /js and one WebAssembly module under /wasm.
            // Everything else linked from a page is an ordinary <a href>, which CSP does
            // not govern. Nothing is loaded from any other origin, and the policy names
            // no other origin.
            //
            // Three entries exist for the proof of work that gates hash submissions, and
            // getting any of them wrong means nobody can submit a hash at all -- that is
            // the failure mode to watch for after a change here:
            //
            // * 'wasm-unsafe-eval' in script-src lets the page compile /wasm/pow.wasm
            //   and lets each worker instantiate it. Despite the name it permits
            //   WebAssembly only; it does not allow eval() or inline script.
            // * worker-src 'self' lets the page start /js/pow-worker.js. A worker is
            //   governed by the policy on its own script's response, which is this same
            //   one, so the worker needs 'wasm-unsafe-eval' here as much as the page does.
            // * connect-src 'self' lets the page fetch /pow/challenge and the module.
            //
            // 'unsafe-inline' is present for styles and nowhere else. The templates carry
            // dozens of inline style attributes, so removing it would be a large refactor;
            // style injection is also a much weaker primitive than script injection,
            // which is the one this actually constrains.
            //
            // The page's script lives in files under /js precisely so script-src can stay
            // 'self' with no 'unsafe-inline' and no hash to keep in step with a template.
            //
            // default-src 'none' means anything not listed -- objects, workers, manifests,
            // fonts from elsewhere -- is refused rather than quietly allowed.
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                CONTENT_SECURITY_POLICY.parse().expect("valid header value"),
            );

            // Sensitive pages must not be left in a shared browser's cache or in its
            // back/forward history. The submitted hashes and the recovered plaintexts
            // are in this response body, and nothing else on the site is.
            //
            // Same set of headers defuse-rust sends for its password generator: the
            // Expires date in the past and the Pragma line are for HTTP/1.0-era
            // intermediaries that ignore Cache-Control, and cost nothing to send.
            if is_no_cache_page {
                let headers = response.headers_mut();
                headers.insert(
                    header::CACHE_CONTROL,
                    "no-cache, no-store, must-revalidate".parse().expect("valid header value"),
                );
                headers.insert(
                    header::EXPIRES,
                    "Mon, 01 Jan 1990 00:00:00 GMT".parse().expect("valid header value"),
                );
                headers.insert(
                    header::PRAGMA,
                    "no-cache".parse().expect("valid header value"),
                );
            }

            // Scripts and the WebAssembly module must be revalidated before each use;
            // see `is_client_code`.
            if is_client_code {
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    "no-cache".parse().expect("valid header value"),
                );
            }

            // Allow belongs on a 405 and nowhere else. axum's MethodRouter stamps its
            // router-wide value (GET,HEAD,POST) onto any response from the method
            // fallback that does not already carry one, so the 404 that fallback returns
            // for an unresolved path would otherwise advertise three methods, two of
            // which answer 404 on that path and one of which is refused everywhere but
            // "/". There is no public way to switch that off: MethodRouter's
            // skip_allow_header is private and reachable only through any(), which
            // cannot also carry the GET and POST routes this router needs.
            if response.status() != StatusCode::METHOD_NOT_ALLOWED {
                response.headers_mut().remove(header::ALLOW);
            }
            let headers = response.headers_mut();

            // HSTS: only over HTTPS and not for localhost/dev hosts
            if is_https && !is_dev {
                headers.insert(
                    header::STRICT_TRANSPORT_SECURITY,
                    "max-age=31536000; includeSubDomains; preload"
                        .parse()
                        .expect("valid header value"),
                );
            }

            Ok(response)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    /// A router with one handler behind the layer, answering every path used below.
    async fn cache_control_for(path: &str) -> Option<String> {
        let app = Router::new()
            .route("/js/crackform.js", get(|| async { "script" }))
            .route("/js/pow-worker.js", get(|| async { "script" }))
            .route("/wasm/pow.wasm", get(|| async { "module" }))
            .route("/css/main.css", get(|| async { "styles" }))
            .route("/javascript.htm", get(|| async { "page" }))
            .layer(SecurityHeadersLayer);

        let response = app
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::HOST, "crackstation.net")
                    .body(Body::empty())
                    .expect("a valid request"),
            )
            .await
            .expect("the router is infallible");
        assert_eq!(response.status(), StatusCode::OK, "{path}");

        response
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|value| value.to_str().expect("ASCII").to_string())
    }

    /// The code a browser runs for the proof of work has to be revalidated before every
    /// use, or a deploy leaves returning visitors running the previous version.
    #[tokio::test]
    async fn scripts_and_the_wasm_module_must_be_revalidated() {
        for path in ["/js/crackform.js", "/js/pow-worker.js", "/wasm/pow.wasm"] {
            assert_eq!(cache_control_for(path).await.as_deref(), Some("no-cache"), "{path}");
        }
    }

    /// And nothing else is touched: stylesheets keep the browser's own caching, and a
    /// page whose name merely starts like the script directory is not mistaken for it.
    #[tokio::test]
    async fn other_paths_are_left_to_default_caching() {
        for path in ["/css/main.css", "/javascript.htm"] {
            assert_eq!(cache_control_for(path).await, None, "{path}");
        }
    }

    #[test]
    fn only_the_script_and_wasm_directories_hold_client_code() {
        assert!(is_client_code("/js/pow.js"));
        assert!(is_client_code("/wasm/pow.wasm"));
        assert!(!is_client_code("/"));
        assert!(!is_client_code("/js"));
        assert!(!is_client_code("/jsx/pow.js"));
        assert!(!is_client_code("/css/main.css"));
        assert!(!is_client_code("/pow/challenge"));
        assert!(!is_client_code("/files/js/x"));
    }
}
