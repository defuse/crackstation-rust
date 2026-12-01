//! `GET /pow/challenge` -- hands the home page's script a proof-of-work challenge.
//!
//! See `libs::pow` for what a challenge is and why issuing one stores nothing.

use axum::{
    extract::State,
    http::header,
    response::{IntoResponse, Response},
};

use crate::app_state::AppState;
use crate::libs::pow::{now_unix_seconds, ProofOfWork};

/// The path the route is mounted at, and that `static/js/home.js` fetches.
pub const PATH: &str = "/pow/challenge";

/// Issue a challenge.
pub async fn handle(State(state): State<AppState>) -> Response {
    challenge_response(&state.pow, now_unix_seconds())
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

    use axum::http::StatusCode;

    use crate::libs::pow::Difficulty;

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
        let pow = ProofOfWork::new(Difficulty::parse("560"));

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
        let script = include_str!("../static/js/home.js");
        assert_eq!(
            script.matches(&format!("\"{PATH}\"")).count(),
            1,
            "static/js/home.js must fetch {PATH}"
        );
    }
}
