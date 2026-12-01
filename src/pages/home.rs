//! Home page handler — hash cracking form (GET) and crack submission (POST).

use std::borrow::Cow;

use askama::Template;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use sha2::{Sha256, Digest};
use subtle::ConstantTimeEq;

use crate::app_state::AppState;
use crate::context::PageContext;
use crate::cracking::{self, CrackResult};
use crate::handler::{BoxFuture, PageHandler, PostBody};
use crate::libs;
use crate::libs::pow::Rejection;

pub struct Handler;

impl PageHandler for Handler {
    fn get(&self, ctx: PageContext, _state: &AppState) -> BoxFuture {
        Box::pin(async move {
            HomePage {
                ctx,
                results: None,
                error: None,
                submitted_hashes: String::new(),
            }
            .into_response()
        })
    }

    fn accepts_post(&self) -> bool {
        true
    }

    fn post(&self, ctx: PageContext, state: &AppState, body: PostBody) -> BoxFuture {
        let oracle = state.oracle.clone();
        let pow = state.pow.clone();
        Box::pin(async move {
            let form_data = form_urlencoded::parse(&body.0).collect::<Vec<_>>();
            let hashes_raw = form_field(&form_data, "hashes");

            // Parse hashes: normalize line endings, split, trim, filter empty
            let normalized = hashes_raw.replace("\r\n", "\n").replace('\r', "\n");
            let hashes: Vec<String> = normalized
                .split('\n')
                .map(|h| h.trim().trim_matches('*').to_string())
                .filter(|h| !h.is_empty())
                .collect();

            // The two answers that need no lookup come before the proof of work is
            // redeemed, so that a visitor who pasted twenty-one hashes is told so
            // without also losing the work their browser just did. Neither reveals
            // anything or costs anything, so there is nothing for the gate to protect.
            if hashes.len() > 20 {
                return HomePage {
                    ctx,
                    results: None,
                    error: Some("Please enter 20 or less hashes.".to_string()),
                    submitted_hashes: hashes_raw,
                }
                .into_response();
            }

            if hashes.is_empty() {
                return HomePage {
                    ctx,
                    results: None,
                    error: None,
                    submitted_hashes: hashes_raw,
                }
                .into_response();
            }

            // The gate: a lookup has to be paid for with a proof of work, unless the
            // request carries the tester's bypass secret.
            if !is_captcha_bypassed(&ctx) {
                let redeemed = pow.redeem(
                    &form_field(&form_data, POW_CHALLENGE_FIELD),
                    &form_field(&form_data, POW_NONCES_FIELD),
                    libs::pow::now_unix_seconds(),
                );
                if let Err(rejection) = redeemed {
                    return (
                        rejection_status(rejection),
                        HomePage {
                            ctx,
                            results: None,
                            error: Some(rejection_message(rejection).to_string()),
                            submitted_hashes: hashes_raw,
                        },
                    )
                        .into_response();
                }
            }

            let results = cracking::crack_hashes(&oracle, &hashes);

            HomePage {
                ctx,
                results: Some(results),
                error: None,
                submitted_hashes: hashes_raw,
            }
            .into_response()
        })
    }
}

/// Form field carrying the challenge the browser solved. `static/js/crackform.js` fills it.
const POW_CHALLENGE_FIELD: &str = "pow-challenge";

/// Form field carrying the nonces that solve it.
const POW_NONCES_FIELD: &str = "pow-nonces";

/// The value of a form field, or the empty string when the form does not have it.
///
/// Absent and empty are deliberately the same thing here: every field is one a browser
/// either fills in or leaves blank, and each caller treats a blank as "not provided".
fn form_field(form_data: &[(Cow<'_, str>, Cow<'_, str>)], name: &str) -> String {
    form_data
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.to_string())
        .unwrap_or_default()
}

/// What to tell a visitor whose proof of work was not accepted.
///
/// A malformed, forged or wrong proof of work all get one message: the difference
/// matters to the log, where each is counted separately, but a real browser produces
/// none of them, and whoever does needs no help telling them apart.
fn rejection_message(rejection: Rejection) -> &'static str {
    match rejection {
        Rejection::Missing => {
            "Proof of work missing. JavaScript must be enabled to submit hashes."
        }
        Rejection::Malformed | Rejection::Forged | Rejection::WrongSolution => {
            "Proof of work was not valid. Please try again."
        }
        Rejection::Expired => "Proof of work expired. Please try again.",
        Rejection::AlreadySpent => {
            "This proof of work has already been used. Please submit again."
        }
        Rejection::Busy | Rejection::Overloaded => {
            "The server is too busy to accept submissions right now. Please try again in a \
             few minutes."
        }
    }
}

/// The status a rejected submission is answered with.
///
/// Everything the submitter got wrong is a 200 carrying an error message, as the form's
/// other errors are. A full spent set or a full verification queue is the server's
/// condition rather than the submitter's, and says so.
fn rejection_status(rejection: Rejection) -> StatusCode {
    match rejection {
        Rejection::Busy | Rejection::Overloaded => StatusCode::SERVICE_UNAVAILABLE,
        Rejection::Missing
        | Rejection::Malformed
        | Rejection::Forged
        | Rejection::Expired
        | Rejection::AlreadySpent
        | Rejection::WrongSolution => StatusCode::OK,
    }
}

/// SHA256 hash of the proof-of-work bypass key (stored in
/// crackstation-tester/secrets/captcha-bypass-key.txt; the names predate the proof of work).
/// To recompute: printf '%s' "$(cat crackstation-tester/secrets/captcha-bypass-key.txt)" | sha256sum
const CAPTCHA_BYPASS_KEY_HASH: &str = "37eea42865627aaa4a298cbdae055021298906e2a069983d15ea046e3846edea";

/// Check if the `X-Captcha-Bypass` header contains the correct key, which exempts the
/// request from the proof of work.
///
/// SECURITY: The server only stores the SHA256 hash of the key. The raw key
/// lives only in the tester's gitignored secrets/ directory. Comparison uses
/// constant-time equality to prevent timing attacks.
fn is_captcha_bypassed(ctx: &PageContext) -> bool {
    let bypass_header = match &ctx.captcha_bypass_header {
        Some(h) => h,
        None => return false,
    };

    let received_hash = hex::encode(Sha256::digest(bypass_header.expose().as_bytes()));
    received_hash.as_bytes().ct_eq(CAPTCHA_BYPASS_KEY_HASH.as_bytes()).into()
}

#[derive(Template)]
#[template(path = "pages/home.html")]
struct HomePage {
    ctx: PageContext,
    results: Option<Vec<CrackResult>>,
    error: Option<String>,
    submitted_hashes: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cracking::{CrackMatch, NearMiss};

    /// Helper: compute SHA256 hex digest of a string, same as `is_captcha_bypassed` does.
    fn sha256_hex(input: &str) -> String {
        hex::encode(Sha256::digest(input.as_bytes()))
    }

    /// A wrong key must not match the compiled hash.
    #[test]
    fn wrong_key_does_not_match() {
        let wrong_key = "0000000000000000000000000000000000000000000000000000000000000000";
        assert_ne!(
            sha256_hex(wrong_key),
            CAPTCHA_BYPASS_KEY_HASH,
            "An obviously wrong key should not match CAPTCHA_BYPASS_KEY_HASH"
        );
    }

    /// Empty header must not bypass the proof of work.
    #[test]
    fn empty_key_does_not_match() {
        assert_ne!(
            sha256_hex(""),
            CAPTCHA_BYPASS_KEY_HASH,
            "Empty string should not match CAPTCHA_BYPASS_KEY_HASH"
        );
    }

    /// Every reason a proof of work can be refused, with the exact words and status the
    /// visitor gets. Written out per variant rather than looped over a shared table, so
    /// adding a variant without deciding what to tell the visitor fails to compile in
    /// `rejection_message` and is noticed here.
    #[test]
    fn every_rejection_has_its_own_message_and_status() {
        let answers: Vec<(Rejection, &str, StatusCode)> = Rejection::ALL
            .into_iter()
            .map(|rejection| (rejection, rejection_message(rejection), rejection_status(rejection)))
            .collect();

        assert_eq!(
            answers,
            vec![
                (
                    Rejection::Missing,
                    "Proof of work missing. JavaScript must be enabled to submit hashes.",
                    StatusCode::OK
                ),
                (
                    Rejection::Malformed,
                    "Proof of work was not valid. Please try again.",
                    StatusCode::OK
                ),
                (
                    Rejection::Forged,
                    "Proof of work was not valid. Please try again.",
                    StatusCode::OK
                ),
                (
                    Rejection::Expired,
                    "Proof of work expired. Please try again.",
                    StatusCode::OK
                ),
                (
                    Rejection::AlreadySpent,
                    "This proof of work has already been used. Please submit again.",
                    StatusCode::OK
                ),
                (
                    Rejection::WrongSolution,
                    "Proof of work was not valid. Please try again.",
                    StatusCode::OK
                ),
                (
                    Rejection::Busy,
                    "The server is too busy to accept submissions right now. Please try again \
                     in a few minutes.",
                    StatusCode::SERVICE_UNAVAILABLE
                ),
                (
                    Rejection::Overloaded,
                    "The server is too busy to accept submissions right now. Please try again \
                     in a few minutes.",
                    StatusCode::SERVICE_UNAVAILABLE
                ),
            ]
        );
    }

    /// A field is read by exact name, the first occurrence wins, and one the form does
    /// not carry reads as empty -- which the gate then treats as a missing proof of work.
    #[test]
    fn form_fields_are_read_by_exact_name() {
        let form: Vec<_> = form_urlencoded::parse(
            b"hashes=abc&pow-challenge=first&pow-challenge=second&pow-nonces=1%2C2%2C3%2C4&empty=",
        )
        .collect();

        assert_eq!(form_field(&form, "hashes"), "abc");
        assert_eq!(form_field(&form, POW_CHALLENGE_FIELD), "first");
        assert_eq!(form_field(&form, POW_NONCES_FIELD), "1,2,3,4");
        assert_eq!(form_field(&form, "empty"), "");
        assert_eq!(form_field(&form, "absent"), "");
        assert_eq!(form_field(&form, "pow-challeng"), "");
    }

    /// The form is the contract with `static/js/crackform.js`: it looks these elements up by
    /// id and name, fills the two hidden fields, and enables the button. A rename on
    /// one side only would leave a form nobody can submit, with no error anywhere.
    #[test]
    fn the_form_carries_everything_the_proof_of_work_script_needs() {
        let html = HomePage {
            ctx: home_context(),
            results: None,
            error: None,
            submitted_hashes: String::new(),
        }
        .render()
        .expect("home page must render");

        for (needle, line) in [
            (
                "<form",
                r#"<form id="crackform" action="/" method="post">"#,
            ),
            (
                r#"name="pow-challenge""#,
                r#"<input type="hidden" name="pow-challenge" value="" />"#,
            ),
            (
                r#"name="pow-nonces""#,
                r#"<input type="hidden" name="pow-nonces" value="" />"#,
            ),
            (
                r#"id="submitbutton""#,
                r#"<input id="submitbutton" type="submit" name="crack" value="Crack Hashes" disabled />"#,
            ),
            (
                r#"id="powstatus""#,
                r#"<p id="powstatus" class="powstatus" role="status"></p>"#,
            ),
            (r#"src="/js/pow.js""#, r#"<script src="/js/pow.js"></script>"#),
            (r#"src="/js/crackform.js""#, r#"<script src="/js/crackform.js"></script>"#),
        ] {
            assert_eq!(line_containing(&html, needle), line);
        }

        // The solver has to be defined before the script that calls it runs, and both
        // have to come after the form they look up.
        let position = |needle: &str| html.find(needle).expect("checked present above");
        assert!(position("</form>") < position(r#"src="/js/pow.js""#));
        assert!(position(r#"src="/js/pow.js""#) < position(r#"src="/js/crackform.js""#));

        // And the names the script uses are the names the handler reads.
        let script = include_str!("../../static/js/crackform.js");
        for lookup in [
            format!("form.elements[\"{POW_CHALLENGE_FIELD}\"]"),
            format!("form.elements[\"{POW_NONCES_FIELD}\"]"),
            "form.elements[\"hashes\"]".to_string(),
            "document.getElementById(\"crackform\")".to_string(),
            "document.getElementById(\"submitbutton\")".to_string(),
            "document.getElementById(\"powstatus\")".to_string(),
        ] {
            assert_eq!(
                script.matches(&lookup).count(),
                1,
                "static/js/crackform.js must contain {lookup}"
            );
        }
    }

    /// The page's own script, run against a stand-in for the form: it fetches the
    /// challenge this server issued, solves it with the real solver, and fills in the
    /// two hidden fields -- and what it fills in is what the server accepts.
    ///
    /// This is the whole client path short of a real browser: the JSON the challenge
    /// route sends, `crackform.js` reading it, the workers solving it, and the field format
    /// the handler parses.
    #[test]
    fn the_page_script_submits_a_proof_of_work_the_server_accepts() {
        use crate::libs::pow::{browser, Accepted, Difficulty, ProofOfWork};

        let pow = ProofOfWork::new(Difficulty::from_total(16));
        let issued = pow.issue(1_800_000_000);

        let printed = browser::run(&["submit", &issued.to_json()]);
        let fields: Vec<&str> = printed.lines().collect();
        assert_eq!(fields.len(), 2, "expected the challenge and the nonces, got {printed:?}");
        assert_eq!(fields[0], issued.token, "the page must send the challenge back unchanged");

        assert_eq!(
            pow.redeem(fields[0], fields[1], 1_800_000_001),
            Ok(Accepted { age_seconds: 1 })
        );
    }

    /// Everything else the page script has to get right, checked by
    /// `dev/pow-node.mjs check-page`: it does nothing until the button is pressed,
    /// refuses an empty form, ignores a second press mid-solve, reports a server or
    /// worker failure and recovers from it, and resets when restored from the
    /// back/forward cache. The assertions are in that file; this fails if any does.
    #[test]
    fn the_page_script_handles_everything_but_the_working_path() {
        assert_eq!(crate::libs::pow::browser::run(&["check-page"]), "ok\n");
    }

    /// Nothing on the page may come from another origin: the Content-Security-Policy no
    /// longer allows any, and the privacy policy says there is none.
    #[test]
    fn the_home_page_loads_nothing_from_a_third_party() {
        let html = HomePage {
            ctx: home_context(),
            results: None,
            error: None,
            submitted_hashes: String::new(),
        }
        .render()
        .expect("home page must render");

        let external_sources: Vec<&str> = html
            .lines()
            .filter(|line| line.contains("src=\"http") || line.contains("src='http"))
            .collect();
        assert_eq!(external_sources, Vec::<&str>::new());
        assert_eq!(html.matches("recaptcha").count(), 0);
    }

    /// A payload exercising every character Askama's HTML escaper rewrites.
    const XSS: &str = r#"<script>alert('pwn&"you')</script>"#;
    /// What that payload must look like once escaped by Askama. Note `&#x27;` for the
    /// apostrophe: an approved, encoding-only divergence from PHP's `&#039;`.
    const XSS_ESCAPED: &str =
        "&lt;script&gt;alert(&#x27;pwn&amp;&quot;you&#x27;)&lt;/script&gt;";
    /// The plaintext cell is escaped by `html_escape::escape_text` instead, so that
    /// whitespace survives the table's collapsing context. That escaper is a port of
    /// defuse.ca's and emits PHP's `&#039;`. Same characters neutralised, one
    /// different spelling of the apostrophe entity.
    const XSS_ESCAPED_PLAINTEXT: &str =
        "&lt;script&gt;alert(&#039;pwn&amp;&quot;you&#039;)&lt;/script&gt;";

    fn home_context() -> PageContext {
        PageContext {
            // The home page is registered under the empty slug.
            page_info: crate::registry::lookup_page("").expect("home page must be registered"),
            client_ip: "192.0.2.1".to_string(),
            hit_counts: crate::libs::phpcount::HitCounts::default(),
            captcha_bypass_header: None,
            query_string: None,
            url_prefix: "https://crackstation.net".to_string(),
        }
    }

    /// Return the single rendered line containing `needle`, so the assertion can be an
    /// exact whole-line comparison rather than a substring probe.
    fn line_containing<'a>(html: &'a str, needle: &str) -> &'a str {
        let mut matching = html.lines().filter(|line| line.contains(needle));
        let line = matching
            .next()
            .unwrap_or_else(|| panic!("no rendered line contains {needle:?}"));
        assert!(
            matching.next().is_none(),
            "expected exactly one line containing {needle:?}"
        );
        line.trim()
    }

    /// Askama's automatic HTML escaping is this site's only defence against a wordlist
    /// entry -- assembled from public breach dumps -- executing script in the browser of
    /// whoever cracked it. Nothing else escapes, and a single `askama.toml` at the crate
    /// root would silently turn it off site-wide. Render every interpolation site on the
    /// results page with hostile input and assert on the exact bytes produced.
    #[test]
    fn every_interpolated_value_on_the_results_page_is_html_escaped() {
        let page = HomePage {
            ctx: home_context(),
            results: Some(vec![
                CrackResult {
                    hash: XSS.to_string(),
                    matches: vec![
                        CrackMatch {
                            plaintext: XSS.to_string(),
                            algorithm_name: XSS.to_string(),
                            near_miss: None,
                        },
                        CrackMatch {
                            plaintext: XSS.to_string(),
                            algorithm_name: XSS.to_string(),
                            near_miss: Some(NearMiss {
                                matched: XSS.to_string(),
                                rest: XSS.to_string(),
                            }),
                        },
                    ],
                    total_matches: 2,
                    format_error: false,
                },
                CrackResult {
                    hash: XSS.to_string(),
                    matches: Vec::new(),
                    total_matches: 0,
                    format_error: true,
                },
            ]),
            error: Some(XSS.to_string()),
            submitted_hashes: XSS.to_string(),
        };

        let html = page.render().expect("results page must render");

        // The raw payload must appear nowhere, in any context, at all.
        assert!(
            !html.contains(XSS),
            "the unescaped payload was rendered into the page"
        );
        assert!(
            !html.contains("<script>alert"),
            "an executable script tag reached the output"
        );

        // Exact output for each interpolation site.
        assert_eq!(
            line_containing(&html, "class=\"suc\""),
            format!("<tr class=\"suc\"><td>{XSS_ESCAPED}</td><td>{XSS_ESCAPED}</td><td>{XSS_ESCAPED_PLAINTEXT}</td></tr>"),
            "full-match row"
        );
        assert_eq!(
            line_containing(&html, "class=\"part\""),
            format!(
                "<tr class=\"part\"><td><span class=\"matched\">{XSS_ESCAPED}</span>{XSS_ESCAPED}</td>\
                 <td>{XSS_ESCAPED}</td><td>{XSS_ESCAPED_PLAINTEXT}</td></tr>"
            ),
            "partial-match row"
        );
        assert_eq!(
            line_containing(&html, "Unrecognized hash format."),
            format!("<tr class=\"fail\"><td>{XSS_ESCAPED}</td><td>Unknown</td><td>Unrecognized hash format.</td></tr>"),
            "format-error row"
        );
        assert_eq!(
            line_containing(&html, "<b>&lt;script"),
            format!("<p class=\"error\"><b>{XSS_ESCAPED}</b></p>"),
            "error message"
        );
        assert_eq!(
            line_containing(&html, "</textarea>"),
            format!("<textarea name=\"hashes\" spellcheck=\"false\">{XSS_ESCAPED}</textarea>"),
            "the submission echoed back into the textarea"
        );
    }

    /// A password whose whitespace HTML would collapse must render so the user can
    /// read and copy it back exactly. Before this, "a  b" displayed as "a b" and
    /// " hunter2" lost its leading space -- indistinguishable from a different
    /// password, on the one cell whose whole job is to be copied.
    #[test]
    fn plaintext_whitespace_survives_the_table_cell() {
        for (plaintext, expected) in [
            ("a  b", "a &nbsp;b"),
            (" hunter2", "&nbsp;hunter2"),
            ("trailing ", "trailing&nbsp;"),
            // 5 spaces to the next tab stop, rendered as space-nbsp-space-nbsp-space
            // so the line can still break while showing all five columns.
            ("tab\there", "tab &nbsp; &nbsp; here"),
            ("plain", "plain"),
        ] {
            let page = HomePage {
                ctx: home_context(),
                results: Some(vec![CrackResult {
                    hash: "abc".to_string(),
                    matches: vec![CrackMatch {
                        plaintext: plaintext.to_string(),
                        algorithm_name: "md5".to_string(),
                        near_miss: None,
                    }],
                    total_matches: 1,
                    format_error: false,
                }]),
                error: None,
                submitted_hashes: String::new(),
            };

            let html = page.render().expect("must render");
            assert_eq!(
                line_containing(&html, "class=\"suc\""),
                format!("<tr class=\"suc\"><td>abc</td><td>md5</td><td>{expected}</td></tr>"),
                "plaintext {plaintext:?}"
            );
        }
    }

    /// A near-miss row shows the digest that word really produces, not the query, with
    /// the agreeing head marked. Without it a yellow row asserts a prefix matched and
    /// gives the reader no way to see how much, or what the word actually hashes to.
    #[test]
    fn a_near_miss_row_shows_the_real_hash_with_the_matched_prefix_marked() {
        let page = HomePage {
            ctx: home_context(),
            results: Some(vec![CrackResult {
                hash: "d0763edaa9d9bd2a0000000000000000".to_string(),
                matches: vec![CrackMatch {
                    plaintext: "monkey".to_string(),
                    algorithm_name: "md5".to_string(),
                    near_miss: Some(NearMiss {
                        matched: "d0763edaa9d9bd2a".to_string(),
                        rest: "9516280e9044d885".to_string(),
                    }),
                }],
                total_matches: 1,
                format_error: false,
            }]),
            error: None,
            submitted_hashes: String::new(),
        };

        let html = page.render().expect("must render");
        assert_eq!(
            line_containing(&html, "class=\"part\""),
            "<tr class=\"part\"><td><span class=\"matched\">d0763edaa9d9bd2a</span>9516280e9044d885</td>\
             <td>md5</td><td>monkey</td></tr>"
        );
        assert!(
            !html.contains("d0763edaa9d9bd2a0000000000000000"),
            "the query's wrong tail describes nothing and must not be shown as a digest"
        );
    }

    /// When a result set is capped the table must say so, with both numbers, rather
    /// than presenting the first twenty near misses as though they were all of them.
    #[test]
    fn a_truncated_result_set_says_how_much_is_hidden() {
        let page = HomePage {
            ctx: home_context(),
            results: Some(vec![CrackResult {
                hash: "abc".to_string(),
                matches: vec![CrackMatch {
                    plaintext: "shown".to_string(),
                    algorithm_name: "md5".to_string(),
                    near_miss: Some(NearMiss {
                        matched: "dead".to_string(),
                        rest: "beef".to_string(),
                    }),
                }],
                total_matches: 4096,
                format_error: false,
            }]),
            error: None,
            submitted_hashes: String::new(),
        };

        let html = page.render().expect("must render");
        assert_eq!(
            line_containing(&html, "class=\"more\""),
            "<tr class=\"more\"><td>abc</td><td>&nbsp;</td><td>4,095 more not shown (of 4,096 total).</td></tr>"
        );
    }

    /// An uncapped result set must not gain a row claiming nothing is hidden.
    #[test]
    fn an_untruncated_result_set_gets_no_extra_row() {
        let page = HomePage {
            ctx: home_context(),
            results: Some(vec![CrackResult {
                hash: "abc".to_string(),
                matches: vec![CrackMatch {
                    plaintext: "only".to_string(),
                    algorithm_name: "md5".to_string(),
                    near_miss: None,
                }],
                total_matches: 1,
                format_error: false,
            }]),
            error: None,
            submitted_hashes: String::new(),
        };

        let html = page.render().expect("must render");
        assert!(
            !html.contains("class=\"more\""),
            "no truncation row when nothing was truncated"
        );
    }

    /// The "Not found." row is the other arm of the results table and interpolates the
    /// submitted hash, so it needs escaping too.
    #[test]
    fn the_not_found_row_escapes_the_submitted_hash() {
        let page = HomePage {
            ctx: home_context(),
            results: Some(vec![CrackResult {
                hash: XSS.to_string(),
                matches: Vec::new(),
                total_matches: 0,
                format_error: false,
            }]),
            error: None,
            submitted_hashes: String::new(),
        };

        let html = page.render().expect("results page must render");

        assert!(!html.contains(XSS), "the unescaped payload was rendered");
        assert_eq!(
            line_containing(&html, "<td>Not found.</td>"),
            format!("<tr class=\"fail\"><td>{XSS_ESCAPED}</td><td>Unknown</td><td>Not found.</td></tr>"),
            "not-found row"
        );
    }
}
