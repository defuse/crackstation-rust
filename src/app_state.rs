use std::sync::Arc;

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

impl AppState {
    pub fn new(phpcount: PhpCountService, oracle: PreimageOracle, pow: ProofOfWork) -> Self {
        Self {
            phpcount,
            oracle: Arc::new(oracle),
            pow: Arc::new(pow),
        }
    }
}
