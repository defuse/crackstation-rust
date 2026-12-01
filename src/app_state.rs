use std::sync::Arc;

use axum::extract::FromRef;

use crate::libs::pow::ProofOfWork;
use crate::libs::PhpCountService;
use preimage::PreimageOracle;

/// Holds shared application state: hit counter, hash cracking oracle, and the
/// proof-of-work gate on submissions.
#[derive(Clone)]
pub struct AppState {
    pub phpcount: PhpCountService,
    pub oracle: Arc<PreimageOracle>,
    pub pow: Arc<ProofOfWork>,
}

/// Lets a handler that needs only the proof-of-work gate ask for exactly that.
impl FromRef<AppState> for Arc<ProofOfWork> {
    fn from_ref(state: &AppState) -> Self {
        state.pow.clone()
    }
}

impl AppState {
    pub fn new(phpcount: PhpCountService, oracle: PreimageOracle, pow: ProofOfWork) -> Self {
        Self {
            phpcount,
            oracle: Arc::new(oracle),
            pow: Arc::new(pow),
        }
    }
}
