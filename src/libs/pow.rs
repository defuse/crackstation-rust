//! Proof of work: the gate on hash submissions.
//!
//! Before the server will look up a submission, the visitor's browser has to have done
//! roughly a second of memory-hard computation. That costs a person nothing they would
//! notice and costs a bulk scraper that much per request, which is the entire purpose:
//! this replaced a reCAPTCHA whose only job here was to hold automated usage down.
//!
//! # Protocol
//!
//! 1. The browser asks `GET /pow/challenge` and receives a challenge: the time it was
//!    issued, 16 random bytes (the *id*), and an HMAC tag over both.
//! 2. It finds [`SOLUTIONS_REQUIRED`] distinct nonces that each solve the puzzle
//!    `crackstation_pow` defines for that id, and posts the challenge and the nonces
//!    along with the hashes.
//! 3. [`ProofOfWork::redeem`] checks the tag, the age, that the id has not been redeemed
//!    before, and finally the nonces.
//!
//! # What is stored, and what bounds it
//!
//! Issuing a challenge stores **nothing**. The tag is what proves a challenge came from
//! this process, so there is no table of outstanding challenges for anyone to fill by
//! asking for them.
//!
//! The only state is the set of ids that have been *redeemed*, kept so that one solution
//! cannot be submitted twice. An id enters it only after its proof of work has been
//! verified, so every entry cost its submitter a full solve, and it leaves when its
//! challenge would have expired anyway ([`CHALLENGE_LIFETIME_SECONDS`]). The set is
//! further capped at [`MAX_SPENT_CHALLENGES`]; at the cap, redemptions are refused
//! rather than old entries evicted, because evicting an unexpired id would make it
//! replayable.
//!
//! Restarting the process generates a new key, which invalidates every outstanding
//! challenge at the same moment the set is lost, so a restart cannot be used to replay.
//!
//! # Why several solutions rather than one
//!
//! Finding a nonce is a lottery, and the time to win one lottery is exponentially
//! distributed: one visitor in twenty would wait three times the average. Requiring
//! four wins at a quarter of the difficulty each costs the same on average and halves
//! the spread, at the price of four Argon2 evaluations to verify instead of one.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crackstation_pow::{Block, CHALLENGE_ID_LENGTH, MEMORY_BLOCKS};
use hmac::{Hmac, Mac};
use rand::TryRng;
use sha2::Sha256;

/// How many distinct nonces a submission must carry.
pub const SOLUTIONS_REQUIRED: usize = 4;

/// How long after it is issued a challenge can still be redeemed.
///
/// The browser asks for a challenge at the moment the visitor presses the button and
/// submits as soon as it is solved, so this only has to cover the solve itself on the
/// slowest device that will ever try. It is also how long a redeemed id has to be
/// remembered, so it directly scales the memory the spent set can use.
pub const CHALLENGE_LIFETIME_SECONDS: u64 = 10 * 60;

/// Most redeemed ids remembered at once. See the module documentation.
///
/// An entry is 24 bytes plus table overhead, so the set tops out around 50 MB. Reaching
/// the cap takes this many *verified* solves inside one challenge lifetime.
pub const MAX_SPENT_CHALLENGES: usize = 1_000_000;

/// How often expired ids are swept out of the spent set.
///
/// The sweep walks the whole set while holding its lock, so it is rate-limited rather
/// than run on every redemption: at the cap, sweeping per request would turn each
/// refused submission into a million-entry scan.
const PRUNE_INTERVAL_SECONDS: u64 = 30;

/// How many submissions may be in Argon2 verification at once.
///
/// Each one needs 16 MiB of working memory and, while it runs, about an eighth of a
/// desktop's memory bandwidth -- the puzzle is as memory-bound for the server as it is
/// for a solver. Four keeps verification from taking the machine away from everything
/// else it serves. Measured on a 16-core desktop, a valid submission takes about 45 ms
/// to verify and a wrong one about 15 ms, so four slots clear roughly 90 genuine
/// submissions a second: hundreds of times what the site sees.
const MAX_CONCURRENT_VERIFICATIONS: usize = 4;

/// How many submissions may wait for a verification slot before more are turned away.
///
/// A waiting submission holds a blocking-pool thread, and that thread cannot be
/// cancelled: if the client hangs up, the admission limit in `main.rs` counts the
/// request as gone while the thread stays parked. An unbounded queue therefore let a
/// burst of submissions -- each needing only a genuine challenge, which is free -- park
/// threads without limit and starve the whole site. With a bound, the worst a flood can
/// do is have submissions answered "busy" while it lasts.
///
/// 32 waiters behind four slots is under half a second of queue at the measured
/// verification time, which is as long as it is worth making anyone wait.
const MAX_WAITING_VERIFICATIONS: usize = 32;

/// Length of the HMAC-SHA256 tag on a challenge.
const TAG_LENGTH: usize = 32;

/// Most decimal digits a `u64` can have.
const MAX_DECIMAL_DIGITS: usize = 20;

/// Longest challenge the form can legitimately carry: `<issued at>.<id>.<tag>`.
pub const MAX_CHALLENGE_LENGTH: usize =
    MAX_DECIMAL_DIGITS + 1 + CHALLENGE_ID_LENGTH * 2 + 1 + TAG_LENGTH * 2;

/// Longest nonce list the form can legitimately carry: the nonces and their commas.
pub const MAX_NONCES_LENGTH: usize =
    SOLUTIONS_REQUIRED * MAX_DECIMAL_DIGITS + (SOLUTIONS_REQUIRED - 1);

/// Largest per-solution difficulty accepted.
///
/// The browser reads the difficulty out of JSON as a JavaScript number, which is exact
/// only up to 2^53 - 1. Nothing near this is solvable anyway; the bound exists so that
/// a mistyped value fails the build rather than leaving a client and server quietly
/// disagreeing about the puzzle.
const MAX_PER_SOLUTION_DIFFICULTY: u64 = (1 << 53) - 1;

/// The work every submission must prove: 1024 Argon2 evaluations on average.
///
/// This is the site's one abuse-control setting, and it is a constant on purpose. It
/// is not read from the environment: a deployment cannot forget it, cannot start with
/// a development value left in a copied file, and cannot run a different cost from the
/// one in the source. Changing it is an edit here and a rebuild, which is also the
/// only thing that makes the deployment restart the server.
///
/// 1024 was chosen by measurement. On a 16-core desktop with dual-channel memory, the
/// eight threads the page uses manage about 600 evaluations a second in Chrome and 540
/// in Firefox, so a submission takes about 1.75 seconds on average there. Someone
/// running an optimised native solver pays about 6 core-seconds for the same thing.
/// Doubling this number doubles both.
pub const DIFFICULTY: Difficulty = Difficulty::from_total(1024);

/// Domain separation for the challenge tag, so the key could never be made to
/// authenticate anything but a challenge of this format.
const TAG_CONTEXT: &[u8] = b"crackstation-pow-challenge-v1";

type HmacSha256 = Hmac<Sha256>;

/// The current time as whole seconds since the Unix epoch.
pub fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the system clock must not be set before 1970")
        .as_secs()
}

/// How much work a submission must prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Difficulty {
    per_solution: u64,
}

impl Difficulty {
    /// A difficulty of `total` Argon2 evaluations per submission on average, shared
    /// equally between the [`SOLUTIONS_REQUIRED`] solutions.
    ///
    /// `const`, so that [`DIFFICULTY`] is checked when the server is compiled: a value
    /// this refuses is a build failure, not a startup failure.
    ///
    /// # Panics
    ///
    /// Panics on zero, on a total that is not a multiple of [`SOLUTIONS_REQUIRED`], and
    /// on one too large for a browser to represent. There is no rounding: a value
    /// silently adjusted from what was written is a control set to something nobody
    /// chose.
    pub const fn from_total(total: u64) -> Self {
        let solutions = SOLUTIONS_REQUIRED as u64;
        assert!(
            total > 0,
            "proof-of-work difficulty must not be zero: no submission could satisfy it"
        );
        assert!(
            total % solutions == 0,
            "proof-of-work difficulty must be a multiple of the number of solutions"
        );
        assert!(
            total / solutions <= MAX_PER_SOLUTION_DIFFICULTY,
            "proof-of-work difficulty is beyond what a browser can represent exactly"
        );
        Self {
            per_solution: total / solutions,
        }
    }

    /// Average Argon2 evaluations needed to find one solution.
    pub fn per_solution(self) -> u64 {
        self.per_solution
    }

    /// Average Argon2 evaluations needed for a whole submission.
    pub fn total(self) -> u64 {
        self.per_solution * SOLUTIONS_REQUIRED as u64
    }
}

/// Parse an unsigned decimal integer, accepting digits and nothing else.
///
/// `str::parse::<u64>` also accepts a leading `+`, which would give one number several
/// spellings. Nothing here depends on spellings being unique, but input that crosses a
/// trust boundary gets the narrowest grammar that works.
fn parse_decimal(text: &str) -> Option<u64> {
    if text.is_empty()
        || text.len() > MAX_DECIMAL_DIGITS
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

/// Why a submission's proof of work was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    /// The submission carried no proof of work at all.
    Missing,
    /// The challenge or the nonces were not in the format this server issues.
    Malformed,
    /// The challenge's tag does not verify: it was altered, invented, or issued by a
    /// process that has since restarted.
    Forged,
    /// The challenge was issued more than [`CHALLENGE_LIFETIME_SECONDS`] ago.
    Expired,
    /// The challenge has already been redeemed.
    AlreadySpent,
    /// At least one nonce does not solve the puzzle.
    WrongSolution,
    /// The spent set is at [`MAX_SPENT_CHALLENGES`], so nothing can be redeemed safely.
    Busy,
    /// Every verification slot is taken and the queue for them is full, so this
    /// submission was turned away without being checked.
    Overloaded,
}

impl Rejection {
    /// Every variant, in the order the counters are kept.
    pub const ALL: [Rejection; 8] = [
        Rejection::Missing,
        Rejection::Malformed,
        Rejection::Forged,
        Rejection::Expired,
        Rejection::AlreadySpent,
        Rejection::WrongSolution,
        Rejection::Busy,
        Rejection::Overloaded,
    ];

    /// Short name used in log lines and counters.
    pub fn label(self) -> &'static str {
        match self {
            Rejection::Missing => "missing",
            Rejection::Malformed => "malformed",
            Rejection::Forged => "forged",
            Rejection::Expired => "expired",
            Rejection::AlreadySpent => "already_spent",
            Rejection::WrongSolution => "wrong_solution",
            Rejection::Busy => "busy",
            Rejection::Overloaded => "overloaded",
        }
    }
}

/// A proof of work that was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted {
    /// Seconds between the challenge being issued and being redeemed: an upper bound
    /// on how long the visitor's browser spent solving it.
    pub age_seconds: u64,
}

/// A challenge before it is given a tag: when it was issued and its random id.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Challenge {
    issued_at: u64,
    id: [u8; CHALLENGE_ID_LENGTH],
}

impl Challenge {
    /// The moment from which this challenge is no longer redeemable.
    fn expires_at(&self) -> u64 {
        self.issued_at
            .checked_add(CHALLENGE_LIFETIME_SECONDS)
            .expect("a challenge this server issued cannot expire after the end of time")
    }
}

/// A freshly issued challenge, ready to send to a browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedChallenge {
    /// The challenge as the browser must send it back: `<issued at>.<id>.<tag>`.
    pub token: String,
    /// The id alone, hex encoded. The browser needs it as the puzzle input and should
    /// not have to pick the token apart to find it.
    pub id_hex: String,
    /// Average Argon2 evaluations per solution.
    pub difficulty: u64,
}

impl IssuedChallenge {
    /// The body of the `/pow/challenge` response.
    ///
    /// Written by hand rather than with a serialiser because every value is digits or
    /// hex this module produced, so there is nothing to escape, and one small response
    /// is not worth a dependency.
    pub fn to_json(&self) -> String {
        format!(
            r#"{{"challenge":"{}","id":"{}","difficulty":{},"solutions":{}}}"#,
            self.token, self.id_hex, self.difficulty, SOLUTIONS_REQUIRED
        )
    }
}

/// Running totals of what the gate has done since the process started.
///
/// Every log line the gate writes carries these, so the most recent line is always a
/// complete picture of how much is being let through and how much is being turned away
/// for what reason.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Totals {
    pub issued: u64,
    pub accepted: u64,
    /// Indexed in the order of [`Rejection::ALL`].
    pub rejected: [u64; Rejection::ALL.len()],
}

impl Totals {
    /// How many submissions were rejected for one particular reason.
    pub fn rejected_for(&self, rejection: Rejection) -> u64 {
        self.rejected[rejection as usize]
    }
}

impl fmt::Display for Totals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "issued={} accepted={}", self.issued, self.accepted)?;
        for rejection in Rejection::ALL {
            write!(f, " {}={}", rejection.label(), self.rejected_for(rejection))?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Counters {
    issued: AtomicU64,
    accepted: AtomicU64,
    rejected: [AtomicU64; Rejection::ALL.len()],
}

impl Counters {
    fn totals(&self) -> Totals {
        Totals {
            issued: self.issued.load(Ordering::Relaxed),
            accepted: self.accepted.load(Ordering::Relaxed),
            rejected: std::array::from_fn(|index| self.rejected[index].load(Ordering::Relaxed)),
        }
    }
}

/// The ids that have been redeemed and could otherwise be redeemed again.
struct SpentChallenges {
    expires_at_by_id: HashMap<[u8; CHALLENGE_ID_LENGTH], u64>,
    next_prune_at: u64,
    /// The latest time any caller has reported. See [`SpentChallenges::advance`].
    latest_now: u64,
}

impl SpentChallenges {
    fn new() -> Self {
        Self {
            expires_at_by_id: HashMap::new(),
            next_prune_at: 0,
            latest_now: 0,
        }
    }

    /// Take a caller's idea of the time and return the set's: the latest anyone has
    /// reported, which never goes backwards.
    ///
    /// Callers read the clock when their request arrives, and may then wait for a
    /// verification slot. One can therefore turn up here with a time older than the one
    /// an earlier caller used to sweep the set. If each were taken at its word, a copy
    /// of a redeemed submission that had been waiting since just before its challenge
    /// expired would find the entry swept, still believe the challenge was alive, and
    /// be accepted a second time. Judging everyone by the latest time seen closes that:
    /// whatever time swept an entry also makes its challenge expired for every later
    /// caller. It also means a system clock stepping backwards cannot revive anything.
    fn advance(&mut self, now: u64) -> u64 {
        self.latest_now = self.latest_now.max(now);
        self.latest_now
    }

    /// Forget ids whose challenges have expired, at most once per interval.
    ///
    /// An expired id needs no entry: [`SpentChallenges::check`] refuses an expired
    /// challenge before it looks for one.
    fn prune_if_due(&mut self, now: u64) {
        if now < self.next_prune_at {
            return;
        }
        self.expires_at_by_id
            .retain(|_, &mut expires_at| expires_at > now);
        self.next_prune_at = now.saturating_add(PRUNE_INTERVAL_SECONDS);
    }

    /// Whether the challenge `id`, which expires at `expires_at`, could be recorded as
    /// redeemed right now.
    fn check(
        &mut self,
        id: &[u8; CHALLENGE_ID_LENGTH],
        expires_at: u64,
        now: u64,
        capacity: usize,
    ) -> Result<(), Rejection> {
        let now = self.advance(now);
        if now >= expires_at {
            return Err(Rejection::Expired);
        }
        self.prune_if_due(now);
        if self.expires_at_by_id.contains_key(id) {
            return Err(Rejection::AlreadySpent);
        }
        if self.expires_at_by_id.len() >= capacity {
            return Err(Rejection::Busy);
        }
        Ok(())
    }

    /// Record `id` as redeemed, unless it has expired, already is, or there is no room.
    fn record(
        &mut self,
        id: [u8; CHALLENGE_ID_LENGTH],
        expires_at: u64,
        now: u64,
        capacity: usize,
    ) -> Result<(), Rejection> {
        self.check(&id, expires_at, now, capacity)?;
        self.expires_at_by_id.insert(id, expires_at);
        Ok(())
    }
}

/// A bounded supply of Argon2 working memory for verification.
///
/// Buffers are created on first use, up to `slots` of them, and then reused. A
/// verification that finds them all in use waits for one to come back, unless
/// `max_waiting` others are already waiting, in which case it is refused. It is running
/// on a blocking-pool thread (see `blocking_middleware`), so waiting parks a thread
/// rather than stalling the async runtime -- which is exactly why the wait is bounded.
struct VerificationMemory {
    slots: usize,
    max_waiting: usize,
    pool: Mutex<MemoryPool>,
    returned: Condvar,
}

struct MemoryPool {
    idle: Vec<Vec<Block>>,
    created: usize,
    waiting: usize,
}

/// One buffer on loan. Returning it on drop means a panic during verification cannot
/// leak a slot; leaking all of them would turn every later submission away.
struct MemoryLease<'pool> {
    owner: &'pool VerificationMemory,
    buffer: Option<Vec<Block>>,
}

impl VerificationMemory {
    fn new(slots: usize, max_waiting: usize) -> Self {
        Self {
            slots,
            max_waiting,
            pool: Mutex::new(MemoryPool {
                idle: Vec::new(),
                created: 0,
                waiting: 0,
            }),
            returned: Condvar::new(),
        }
    }

    /// Borrow a buffer, waiting for one if the queue has room. `None` means every
    /// buffer is in use and the queue is full.
    fn borrow(&self) -> Option<MemoryLease<'_>> {
        let mut pool = self
            .pool
            .lock()
            .expect("the verification memory pool lock must not be poisoned");

        let buffer = loop {
            if let Some(buffer) = pool.idle.pop() {
                break buffer;
            }
            if pool.created < self.slots {
                pool.created += 1;
                break vec![Block::new(); MEMORY_BLOCKS];
            }
            if pool.waiting >= self.max_waiting {
                return None;
            }
            pool.waiting += 1;
            pool = self
                .returned
                .wait(pool)
                .expect("the verification memory pool lock must not be poisoned");
            pool.waiting -= 1;
        };

        Some(MemoryLease {
            owner: self,
            buffer: Some(buffer),
        })
    }
}

impl MemoryLease<'_> {
    fn blocks(&mut self) -> &mut [Block] {
        self.buffer
            .as_mut()
            .expect("a lease holds its buffer until it is dropped")
    }
}

impl Drop for MemoryLease<'_> {
    fn drop(&mut self) {
        let buffer = self
            .buffer
            .take()
            .expect("a lease holds its buffer until it is dropped");
        self.owner
            .pool
            .lock()
            .expect("the verification memory pool lock must not be poisoned")
            .idle
            .push(buffer);
        self.owner.returned.notify_one();
    }
}

/// Issues challenges and decides whether a submission has earned a lookup.
///
/// Deliberately not `Debug` or `Clone`: it holds the key that makes challenges
/// unforgeable, and the only things that can be done with that key are tag a challenge
/// and check a tag.
pub struct ProofOfWork {
    key: [u8; 32],
    difficulty: Difficulty,
    spent_capacity: usize,
    spent: Mutex<SpentChallenges>,
    memory: VerificationMemory,
    counters: Counters,
}

impl ProofOfWork {
    /// Create the gate with a fresh random key. The server passes [`DIFFICULTY`];
    /// tests pass something they can solve in a few evaluations.
    ///
    /// The key lives only in this process. A restart therefore invalidates every
    /// outstanding challenge, which is harmless -- the browser fetches one at the moment
    /// of submission -- and is what makes losing the spent set on restart safe.
    pub fn new(difficulty: Difficulty) -> Self {
        let mut key = [0u8; 32];
        // Fails only if the OS entropy source is unavailable. A predictable key would
        // let anyone mint challenges with whatever timestamp they liked, so there is
        // nothing to fall back to.
        rand::rngs::SysRng
            .try_fill_bytes(&mut key)
            .expect("OS entropy source must be available to key proof-of-work challenges");
        Self::with_key(key, difficulty, MAX_SPENT_CHALLENGES)
    }

    fn with_key(key: [u8; 32], difficulty: Difficulty, spent_capacity: usize) -> Self {
        Self {
            key,
            difficulty,
            spent_capacity,
            spent: Mutex::new(SpentChallenges::new()),
            memory: VerificationMemory::new(
                MAX_CONCURRENT_VERIFICATIONS,
                MAX_WAITING_VERIFICATIONS,
            ),
            counters: Counters::default(),
        }
    }

    /// Running totals since the process started.
    pub fn totals(&self) -> Totals {
        self.counters.totals()
    }

    /// Issue a new challenge. Stores nothing.
    pub fn issue(&self, now: u64) -> IssuedChallenge {
        let mut id = [0u8; CHALLENGE_ID_LENGTH];
        rand::rngs::SysRng
            .try_fill_bytes(&mut id)
            .expect("OS entropy source must be available to issue proof-of-work challenges");

        self.counters.issued.fetch_add(1, Ordering::Relaxed);
        self.encode(&Challenge { issued_at: now, id })
    }

    fn encode(&self, challenge: &Challenge) -> IssuedChallenge {
        let id_hex = hex::encode(challenge.id);
        let tag = self.tag_of(challenge).finalize().into_bytes();
        IssuedChallenge {
            token: format!("{}.{}.{}", challenge.issued_at, id_hex, hex::encode(tag)),
            id_hex,
            difficulty: self.difficulty.per_solution(),
        }
    }

    /// The HMAC over a challenge, not yet finalised so it can either produce a tag or
    /// verify one in constant time.
    ///
    /// Both fields are fixed length, so their concatenation cannot be read two ways.
    fn tag_of(&self, challenge: &Challenge) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.key)
            .expect("HMAC-SHA256 accepts a key of any length");
        mac.update(TAG_CONTEXT);
        mac.update(&challenge.issued_at.to_be_bytes());
        mac.update(&challenge.id);
        mac
    }

    /// Decide whether a submission's proof of work earns it a lookup, and if so consume
    /// it so it cannot be used again.
    ///
    /// `token` and `nonces` are the raw form fields, untrusted. The checks run cheapest
    /// first, so the only requests that cost an Argon2 evaluation are ones carrying a
    /// genuine, unexpired, unspent challenge -- and a wrong answer to one of those costs
    /// exactly one evaluation, because verification stops at the first bad nonce.
    pub fn redeem(&self, token: &str, nonces: &str, now: u64) -> Result<Accepted, Rejection> {
        let outcome = self.check(token, nonces, now);

        match &outcome {
            Ok(accepted) => {
                self.counters.accepted.fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    "proof of work accepted, {}s after its challenge was issued; totals: {}",
                    accepted.age_seconds,
                    self.totals(),
                );
            }
            Err(rejection) => {
                self.counters.rejected[*rejection as usize].fetch_add(1, Ordering::Relaxed);
                tracing::info!(
                    "proof of work rejected ({}); totals: {}",
                    rejection.label(),
                    self.totals(),
                );
            }
        }

        outcome
    }

    fn check(&self, token: &str, nonces: &str, now: u64) -> Result<Accepted, Rejection> {
        if token.is_empty() && nonces.is_empty() {
            return Err(Rejection::Missing);
        }

        let (challenge, tag) = parse_token(token).ok_or(Rejection::Malformed)?;
        let nonces = parse_nonces(nonces).ok_or(Rejection::Malformed)?;

        // Constant-time comparison: the tag is the secret-dependent value here, and a
        // comparison that stopped at the first wrong byte would let it be guessed one
        // byte at a time.
        self.tag_of(&challenge)
            .verify_slice(&tag)
            .map_err(|_| Rejection::Forged)?;

        // From here on the challenge is known to be one this process issued, so its
        // fields can be trusted.
        let expires_at = challenge.expires_at();

        // Asked before the expensive step so that an expired challenge, a replay, or
        // any submission while the set is full is turned away without costing an Argon2
        // evaluation.
        self.lock_spent()
            .check(&challenge.id, expires_at, now, self.spent_capacity)?;

        match self.solves(&challenge.id, &nonces) {
            None => return Err(Rejection::Overloaded),
            Some(false) => return Err(Rejection::WrongSolution),
            Some(true) => {}
        }

        // Asked again, under the same lock as the insert. Two copies of one solution
        // can both pass the check above while they verify, and exactly one of them must
        // be accepted; and this one may have waited long enough for the challenge to
        // expire and its other copy's entry to be swept, which `record` also refuses.
        self.lock_spent()
            .record(challenge.id, expires_at, now, self.spent_capacity)?;

        Ok(Accepted {
            // The clock can step backwards between issue and redemption; an age of zero
            // is the honest reading of that, and the tag has already established that
            // the challenge is ours.
            age_seconds: now.saturating_sub(challenge.issued_at),
        })
    }

    fn lock_spent(&self) -> std::sync::MutexGuard<'_, SpentChallenges> {
        self.spent
            .lock()
            .expect("the spent-challenge lock must not be poisoned")
    }

    /// Whether every nonce solves the puzzle for `id`, or `None` if the server is too
    /// busy verifying other submissions to find out.
    fn solves(
        &self,
        id: &[u8; CHALLENGE_ID_LENGTH],
        nonces: &[u64; SOLUTIONS_REQUIRED],
    ) -> Option<bool> {
        let mut lease = self.memory.borrow()?;
        let memory = lease.blocks();
        Some(nonces.iter().all(|&nonce| {
            crackstation_pow::meets_difficulty(
                &crackstation_pow::evaluate(id, nonce, memory),
                self.difficulty.per_solution(),
            )
        }))
    }
}

/// Split a challenge token into its fields, without judging whether it is genuine.
fn parse_token(token: &str) -> Option<(Challenge, [u8; TAG_LENGTH])> {
    if token.len() > MAX_CHALLENGE_LENGTH {
        return None;
    }

    let mut parts = token.split('.');
    let (issued_at, id_hex, tag_hex) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }

    let mut id = [0u8; CHALLENGE_ID_LENGTH];
    let mut tag = [0u8; TAG_LENGTH];
    // `decode_to_slice` insists on exactly the right number of hex digits.
    hex::decode_to_slice(id_hex, &mut id).ok()?;
    hex::decode_to_slice(tag_hex, &mut tag).ok()?;

    Some((
        Challenge {
            issued_at: parse_decimal(issued_at)?,
            id,
        },
        tag,
    ))
}

/// Parse the nonce list: exactly [`SOLUTIONS_REQUIRED`] decimal numbers, comma
/// separated and strictly increasing.
///
/// Strictly increasing is what makes them distinct. Without it, one solution repeated
/// four times would pass as four, and the puzzle would cost a quarter of what it
/// should.
fn parse_nonces(text: &str) -> Option<[u64; SOLUTIONS_REQUIRED]> {
    if text.len() > MAX_NONCES_LENGTH {
        return None;
    }

    let nonces: Vec<u64> = text
        .split(',')
        .map(parse_decimal)
        .collect::<Option<Vec<u64>>>()?;
    let nonces: [u64; SOLUTIONS_REQUIRED] = nonces.try_into().ok()?;

    nonces
        .windows(2)
        .all(|pair| pair[0] < pair[1])
        .then_some(nonces)
}

/// Runs the browser's side of the proof of work for tests.
#[cfg(test)]
pub(crate) mod browser {
    use std::path::Path;
    use std::process::Command;

    /// Run `dev/pow-node.mjs`, which executes the JavaScript and WebAssembly the site
    /// serves under Node, and return what it printed.
    ///
    /// # Panics
    ///
    /// Panics if Node is not installed or the script exits unsuccessfully. A test that
    /// quietly skipped itself for want of Node would stop checking that the browser and
    /// the server agree, which is the thing most likely to break unnoticed.
    pub(crate) fn run(arguments: &[&str]) -> String {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("dev/pow-node.mjs");
        let output = Command::new("node")
            .arg(script)
            .args(arguments)
            .output()
            .expect(
                "failed to run `node`, which this test needs in order to execute the \
                 browser's proof-of-work code; install Node.js",
            );
        assert!(
            output.status.success(),
            "dev/pow-node.mjs {arguments:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("dev/pow-node.mjs prints UTF-8")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    const KEY: [u8; 32] = [7; 32];
    const NOW: u64 = 1_800_000_000;

    /// Low enough that a test solves in a few evaluations, high enough (one nonce in
    /// four passes) that wrong answers exist to be rejected.
    fn difficulty() -> Difficulty {
        Difficulty::from_total(16)
    }

    fn gate() -> ProofOfWork {
        ProofOfWork::with_key(KEY, difficulty(), MAX_SPENT_CHALLENGES)
    }

    fn id_of(issued: &IssuedChallenge) -> [u8; CHALLENGE_ID_LENGTH] {
        let mut id = [0u8; CHALLENGE_ID_LENGTH];
        hex::decode_to_slice(&issued.id_hex, &mut id).expect("an issued id is valid hex");
        id
    }

    /// Classify nonces from zero upward until there are four that solve the puzzle and
    /// four that do not.
    fn classify(id: &[u8; CHALLENGE_ID_LENGTH], per_solution: u64) -> (Vec<u64>, Vec<u64>) {
        let mut memory = vec![Block::new(); MEMORY_BLOCKS];
        let (mut solving, mut failing) = (Vec::new(), Vec::new());
        let mut nonce = 0u64;
        while solving.len() < SOLUTIONS_REQUIRED || failing.len() < SOLUTIONS_REQUIRED {
            let output = crackstation_pow::evaluate(id, nonce, &mut memory);
            if crackstation_pow::meets_difficulty(&output, per_solution) {
                solving.push(nonce);
            } else {
                failing.push(nonce);
            }
            nonce += 1;
        }
        // Whichever kind is commoner overshoots while the other catches up.
        solving.truncate(SOLUTIONS_REQUIRED);
        failing.truncate(SOLUTIONS_REQUIRED);
        (solving, failing)
    }

    fn join(nonces: &[u64]) -> String {
        nonces
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Issue a challenge and solve it, returning the token and the nonce field.
    fn issue_and_solve(gate: &ProofOfWork, now: u64) -> (String, String) {
        let issued = gate.issue(now);
        let (solving, _) = classify(&id_of(&issued), issued.difficulty);
        (issued.token, join(&solving))
    }

    // ===== Difficulty =====

    /// The cost the deployed server enforces. Pinned so that changing it is a
    /// deliberate edit in two places rather than a slip in one: this number is the
    /// whole of the site's abuse control.
    #[test]
    fn the_deployed_difficulty_is_1024_evaluations_in_four_equal_parts() {
        assert_eq!(DIFFICULTY.total(), 1024);
        assert_eq!(DIFFICULTY.per_solution(), 256);
    }

    #[test]
    fn difficulty_is_divided_evenly_between_the_solutions() {
        let difficulty = Difficulty::from_total(560);
        assert_eq!(difficulty.per_solution(), 140);
        assert_eq!(difficulty.total(), 560);
    }

    /// The smallest setting there is: one evaluation per solution, so every nonce passes.
    #[test]
    fn the_minimum_difficulty_is_one_evaluation_per_solution() {
        assert_eq!(Difficulty::from_total(4).per_solution(), 1);
    }

    #[test]
    #[should_panic(
        expected = "proof-of-work difficulty must not be zero: no submission could satisfy it"
    )]
    fn a_zero_difficulty_is_refused() {
        Difficulty::from_total(0);
    }

    #[test]
    #[should_panic(
        expected = "proof-of-work difficulty must be a multiple of the number of solutions"
    )]
    fn a_difficulty_that_does_not_divide_evenly_is_refused() {
        Difficulty::from_total(562);
    }

    /// 2^55 is a multiple of four whose quarter, 2^53, is one past the largest integer
    /// a browser reads exactly.
    #[test]
    #[should_panic(
        expected = "proof-of-work difficulty is beyond what a browser can represent exactly"
    )]
    fn a_difficulty_a_browser_cannot_represent_is_refused() {
        Difficulty::from_total(1 << 55);
    }

    /// Four less than that is the largest setting accepted.
    #[test]
    fn the_largest_representable_difficulty_is_accepted() {
        assert_eq!(
            Difficulty::from_total((1 << 55) - 4).per_solution(),
            (1 << 53) - 1
        );
    }

    /// The grammar every number in a challenge or a nonce list is held to: digits and
    /// nothing else, and no more of them than a `u64` can have.
    #[test]
    fn decimal_numbers_are_digits_and_nothing_else() {
        assert_eq!(parse_decimal("0"), Some(0));
        assert_eq!(parse_decimal("007"), Some(7));
        assert_eq!(parse_decimal("18446744073709551615"), Some(u64::MAX));

        for malformed in [
            "",
            "+16",
            "-16",
            " 16",
            "16 ",
            "1.5",
            "0x10",
            "1e3",
            // one more than u64::MAX: twenty digits, refused by the conversion itself
            "18446744073709551616",
            // twenty-one digits, refused for its length
            "000000000000000000001",
        ] {
            assert_eq!(parse_decimal(malformed), None, "{malformed:?}");
        }
    }

    // ===== Issuing =====

    #[test]
    fn an_issued_challenge_has_the_documented_shape() {
        let issued = gate().issue(NOW);

        let parts: Vec<&str> = issued.token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "1800000000");
        assert_eq!(parts[1], issued.id_hex);
        assert_eq!(parts[1].len(), 32);
        assert_eq!(parts[2].len(), 64);
        assert!(issued.token.len() <= MAX_CHALLENGE_LENGTH);
        assert_eq!(issued.difficulty, 4);
    }

    /// The tag is HMAC-SHA256 over the context string, the issue time as eight
    /// big-endian bytes, and the id. Pinned to a value computed independently:
    ///
    /// ```text
    /// python3 -c "import hmac,hashlib; print(hmac.new(bytes([7])*32,
    ///   b'crackstation-pow-challenge-v1' + (1800000000).to_bytes(8,'big')
    ///   + bytes(range(16)), hashlib.sha256).hexdigest())"
    /// ```
    #[test]
    fn the_tag_is_the_documented_hmac() {
        let challenge = Challenge {
            issued_at: NOW,
            id: std::array::from_fn(|index| index as u8),
        };

        assert_eq!(
            gate().encode(&challenge).token,
            "1800000000.000102030405060708090a0b0c0d0e0f.\
             4e5a59d65b6767f47ab83a0cf7f832a3c1ba5709fc384df99e11457b1ff91a18"
        );
    }

    #[test]
    fn the_challenge_response_is_exact_json() {
        let issued = IssuedChallenge {
            token: "1800000000.00ff.abcd".to_string(),
            id_hex: "00ff".to_string(),
            difficulty: 140,
        };

        assert_eq!(
            issued.to_json(),
            r#"{"challenge":"1800000000.00ff.abcd","id":"00ff","difficulty":140,"solutions":4}"#
        );
    }

    /// Two challenges issued in the same second must still be different puzzles.
    #[test]
    fn every_challenge_has_its_own_id() {
        let gate = gate();
        assert_ne!(gate.issue(NOW).id_hex, gate.issue(NOW).id_hex);
    }

    /// The property the whole design rests on: asking for challenges, in any number,
    /// leaves nothing behind.
    #[test]
    fn issuing_challenges_stores_nothing() {
        let gate = gate();
        for _ in 0..1000 {
            gate.issue(NOW);
        }

        assert_eq!(gate.lock_spent().expires_at_by_id.len(), 0);
        assert_eq!(gate.totals().issued, 1000);
    }

    /// Each process must key its own challenges, or one deployment's challenges would
    /// be redeemable at another.
    #[test]
    fn two_gates_do_not_share_a_key() {
        let (first, second) = (
            ProofOfWork::new(difficulty()),
            ProofOfWork::new(difficulty()),
        );
        assert_ne!(first.key, second.key);

        let (token, nonces) = issue_and_solve(&first, NOW);
        assert_eq!(
            second.redeem(&token, &nonces, NOW),
            Err(Rejection::Forged),
            "a challenge from another process must not verify"
        );
        assert_eq!(first.redeem(&token, &nonces, NOW), Ok(Accepted { age_seconds: 0 }));
    }

    // ===== Redeeming: the happy path and replay =====

    #[test]
    fn a_solved_challenge_is_accepted_and_reports_its_age() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);

        assert_eq!(
            gate.redeem(&token, &nonces, NOW + 3),
            Ok(Accepted { age_seconds: 3 })
        );
    }

    #[test]
    fn a_solved_challenge_cannot_be_redeemed_twice() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);

        assert_eq!(gate.redeem(&token, &nonces, NOW), Ok(Accepted { age_seconds: 0 }));
        assert_eq!(gate.redeem(&token, &nonces, NOW), Err(Rejection::AlreadySpent));
        assert_eq!(
            gate.redeem(&token, &nonces, NOW + CHALLENGE_LIFETIME_SECONDS - 1),
            Err(Rejection::AlreadySpent),
            "still spent in the last second of its life"
        );
    }

    /// A spent id is recognised however its token is spelled. The id is compared as
    /// bytes, so an uppercase copy of the same token is the same challenge.
    #[test]
    fn respelling_a_spent_challenge_does_not_revive_it() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);
        assert_eq!(gate.redeem(&token, &nonces, NOW), Ok(Accepted { age_seconds: 0 }));

        assert_eq!(
            gate.redeem(&token.to_uppercase(), &nonces, NOW),
            Err(Rejection::AlreadySpent)
        );
    }

    /// Failed attempts do not consume a challenge: only a verified solve is recorded.
    #[test]
    fn a_wrong_answer_does_not_spend_the_challenge() {
        let gate = gate();
        let issued = gate.issue(NOW);
        let (solving, failing) = classify(&id_of(&issued), issued.difficulty);

        assert_eq!(
            gate.redeem(&issued.token, &join(&failing), NOW),
            Err(Rejection::WrongSolution)
        );
        assert_eq!(gate.lock_spent().expires_at_by_id.len(), 0);
        assert_eq!(
            gate.redeem(&issued.token, &join(&solving), NOW),
            Ok(Accepted { age_seconds: 0 })
        );
    }

    /// Many copies of one valid submission arriving together: exactly one is let
    /// through. This is the race the second spent-set check exists for.
    #[test]
    fn concurrent_copies_of_one_solution_are_accepted_exactly_once() {
        let gate = Arc::new(gate());
        let (token, nonces) = issue_and_solve(&gate, NOW);

        let outcomes: Vec<Result<Accepted, Rejection>> = (0..12)
            .map(|_| {
                let (gate, token, nonces) = (gate.clone(), token.clone(), nonces.clone());
                std::thread::spawn(move || gate.redeem(&token, &nonces, NOW))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|thread| thread.join().expect("redeeming must not panic"))
            .collect();

        let accepted = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
        let replayed = outcomes
            .iter()
            .filter(|outcome| **outcome == Err(Rejection::AlreadySpent))
            .count();
        assert_eq!((accepted, replayed), (1, 11));
        assert_eq!(gate.lock_spent().expires_at_by_id.len(), 1);
    }

    // ===== Redeeming: expiry =====

    #[test]
    fn a_challenge_is_redeemable_until_its_last_second() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);

        assert_eq!(
            gate.redeem(&token, &nonces, NOW + CHALLENGE_LIFETIME_SECONDS - 1),
            Ok(Accepted {
                age_seconds: CHALLENGE_LIFETIME_SECONDS - 1
            })
        );
    }

    #[test]
    fn a_challenge_expires_exactly_at_its_lifetime() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);

        assert_eq!(
            gate.redeem(&token, &nonces, NOW + CHALLENGE_LIFETIME_SECONDS),
            Err(Rejection::Expired)
        );
        assert_eq!(
            gate.redeem(&token, &nonces, NOW + CHALLENGE_LIFETIME_SECONDS + 86_400),
            Err(Rejection::Expired)
        );
    }

    /// The clock stepping backwards after a challenge was issued must not make it
    /// unusable, and must not underflow the age.
    #[test]
    fn a_challenge_from_the_future_is_accepted_with_an_age_of_zero() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);

        assert_eq!(
            gate.redeem(&token, &nonces, NOW - 30),
            Ok(Accepted { age_seconds: 0 })
        );
    }

    /// A copy of a redeemed submission that has been waiting since before the challenge
    /// expired still carries its arrival time, at which the challenge was alive. If the
    /// spent entry has been swept in the meantime, that stale time must not let the
    /// copy through: the gate goes by the latest time it has seen from anyone.
    #[test]
    fn a_stale_copy_cannot_redeem_a_challenge_whose_entry_has_been_swept() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);
        let last_second = NOW + CHALLENGE_LIFETIME_SECONDS - 1;
        assert_eq!(
            gate.redeem(&token, &nonces, last_second),
            Ok(Accepted {
                age_seconds: CHALLENGE_LIFETIME_SECONDS - 1
            })
        );

        // Someone else redeems after the first challenge has expired, which sweeps its
        // entry out of the spent set.
        let later = NOW + CHALLENGE_LIFETIME_SECONDS + 60;
        let (other_token, other_nonces) = issue_and_solve(&gate, later);
        assert_eq!(
            gate.redeem(&other_token, &other_nonces, later),
            Ok(Accepted { age_seconds: 0 })
        );
        assert_eq!(gate.lock_spent().expires_at_by_id.len(), 1);

        assert_eq!(
            gate.redeem(&token, &nonces, last_second),
            Err(Rejection::Expired),
            "a second redemption of one proof of work"
        );
    }

    // ===== Redeeming: forgery =====

    /// Replace the character at `index` with a different hex digit.
    fn with_digit_changed(token: &str, index: usize) -> String {
        let mut bytes = token.as_bytes().to_vec();
        bytes[index] = if bytes[index] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).expect("still ASCII")
    }

    #[test]
    fn a_challenge_with_an_altered_tag_is_forged() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);
        let last = token.len() - 1;

        assert_eq!(
            gate.redeem(&with_digit_changed(&token, last), &nonces, NOW),
            Err(Rejection::Forged)
        );
        let first_tag_digit = token.rfind('.').expect("a token has two dots") + 1;
        assert_eq!(
            gate.redeem(&with_digit_changed(&token, first_tag_digit), &nonces, NOW),
            Err(Rejection::Forged)
        );
    }

    /// The attack the tag exists to stop: rewriting the issue time to keep an old
    /// challenge alive, or to mint one that never expires.
    #[test]
    fn a_challenge_with_an_altered_issue_time_is_forged() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);
        let later = token.replacen("1800000000", "1800000600", 1);

        assert_eq!(
            gate.redeem(&later, &nonces, NOW + CHALLENGE_LIFETIME_SECONDS),
            Err(Rejection::Forged)
        );
    }

    /// Nor can a tag be moved onto an id the submitter chose, which would let one
    /// precomputed solution be reused under fresh-looking ids.
    #[test]
    fn a_challenge_with_an_altered_id_is_forged() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);
        let first_id_digit = token.find('.').expect("a token has two dots") + 1;

        assert_eq!(
            gate.redeem(&with_digit_changed(&token, first_id_digit), &nonces, NOW),
            Err(Rejection::Forged)
        );
    }

    /// A tag from one challenge does not authenticate another.
    #[test]
    fn a_tag_cannot_be_transplanted_between_challenges() {
        let gate = gate();
        let (first, nonces) = issue_and_solve(&gate, NOW);
        let second = gate.issue(NOW).token;

        let first_fields = &first[..first.rfind('.').expect("a token has two dots")];
        let second_tag = &second[second.rfind('.').expect("a token has two dots")..];

        assert_eq!(
            gate.redeem(&format!("{first_fields}{second_tag}"), &nonces, NOW),
            Err(Rejection::Forged)
        );
    }

    // ===== Redeeming: wrong solutions =====

    /// Three good nonces and one bad one, in each position. Verification must look at
    /// all four rather than stopping once it has seen a good one.
    #[test]
    fn every_nonce_has_to_solve_the_puzzle() {
        let gate = gate();
        let issued = gate.issue(NOW);
        let (solving, failing) = classify(&id_of(&issued), issued.difficulty);

        for position in 0..SOLUTIONS_REQUIRED {
            // Swap one solving nonce for a failing one and re-sort, so the list is
            // still well formed and is rejected for its content alone.
            let mut nonces = solving.clone();
            nonces[position] = failing[0];
            nonces.sort_unstable();

            assert_eq!(
                gate.redeem(&issued.token, &join(&nonces), NOW),
                Err(Rejection::WrongSolution),
                "bad nonce substituted at position {position}"
            );
        }
    }

    /// A solution belongs to the challenge it was found for. Nonces that fail under a
    /// second id are rejected there even though they solved the first.
    #[test]
    fn a_solution_does_not_carry_over_to_another_challenge() {
        let gate = gate();
        let first = gate.issue(NOW);
        let (first_solving, _) = classify(&id_of(&first), first.difficulty);

        // Find a second challenge under which the first one's nonces do not all pass.
        // At one-in-four odds per nonce that is almost always the next one issued, but
        // the test must not depend on luck.
        let second = std::iter::repeat_with(|| gate.issue(NOW))
            .find(|candidate| {
                let mut memory = vec![Block::new(); MEMORY_BLOCKS];
                !first_solving.iter().all(|&nonce| {
                    crackstation_pow::meets_difficulty(
                        &crackstation_pow::evaluate(&id_of(candidate), nonce, &mut memory),
                        candidate.difficulty,
                    )
                })
            })
            .expect("an endless iterator always yields");

        assert_eq!(
            gate.redeem(&second.token, &join(&first_solving), NOW),
            Err(Rejection::WrongSolution)
        );
    }

    // ===== Redeeming: malformed input =====

    #[test]
    fn a_submission_with_no_proof_of_work_is_missing() {
        assert_eq!(gate().redeem("", "", NOW), Err(Rejection::Missing));
    }

    #[test]
    fn half_a_proof_of_work_is_malformed() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);

        assert_eq!(gate.redeem(&token, "", NOW), Err(Rejection::Malformed));
        assert_eq!(gate.redeem("", &nonces, NOW), Err(Rejection::Malformed));
    }

    #[test]
    fn tokens_that_are_not_in_the_issued_format_are_malformed() {
        let gate = gate();
        let (token, nonces) = issue_and_solve(&gate, NOW);
        let parts: Vec<&str> = token.split('.').collect();
        let (issued_at, id, tag) = (parts[0], parts[1], parts[2]);

        let malformed = [
            // wrong number of fields
            "garbage".to_string(),
            format!("{issued_at}.{id}"),
            format!("{issued_at}.{id}.{tag}.{tag}"),
            format!("{issued_at}.{id}.{tag}."),
            // issue time that is not plain digits
            format!(".{id}.{tag}"),
            format!("+{issued_at}.{id}.{tag}"),
            format!("-{issued_at}.{id}.{tag}"),
            format!(" {issued_at}.{id}.{tag}"),
            format!("0x10.{id}.{tag}"),
            format!("18446744073709551616.{id}.{tag}"),
            // id of the wrong length or not hex
            format!("{issued_at}.{}.{tag}", &id[2..]),
            format!("{issued_at}.{id}00.{tag}"),
            format!("{issued_at}.{}zz.{tag}", &id[2..]),
            format!("{issued_at}..{tag}"),
            // tag of the wrong length or not hex
            format!("{issued_at}.{id}.{}", &tag[2..]),
            format!("{issued_at}.{id}.{tag}00"),
            format!("{issued_at}.{id}.{}zz", &tag[2..]),
            format!("{issued_at}.{id}."),
            // longer than any genuine token
            "1".repeat(MAX_CHALLENGE_LENGTH + 1),
        ];

        for token in &malformed {
            assert_eq!(
                gate.redeem(token, &nonces, NOW),
                Err(Rejection::Malformed),
                "token {token:?}"
            );
        }

        // And the untouched token still works, so each of those was rejected for the
        // change made to it and not for something else about this test.
        assert_eq!(gate.redeem(&token, &nonces, NOW), Ok(Accepted { age_seconds: 0 }));
    }

    /// The longest token the format allows parses: a twenty-digit issue time.
    #[test]
    fn the_longest_possible_token_is_not_malformed() {
        let token = format!("{}.{}.{}", u64::MAX, "ab".repeat(16), "cd".repeat(32));
        assert_eq!(token.len(), MAX_CHALLENGE_LENGTH);

        assert_eq!(
            gate().redeem(&token, "1,2,3,4", NOW),
            Err(Rejection::Forged),
            "well formed, so it must get as far as the tag check"
        );
    }

    #[test]
    fn nonce_lists_parse_only_when_exactly_four_and_strictly_increasing() {
        assert_eq!(parse_nonces("1,2,3,4"), Some([1, 2, 3, 4]));
        assert_eq!(parse_nonces("0,4294967296,8589934592,18446744073709551615"),
            Some([0, 1 << 32, 2 << 32, u64::MAX]));

        for malformed in [
            "",
            "1",
            "1,2,3",
            "1,2,3,4,5",
            // one solution repeated is not four solutions
            "7,7,7,7",
            "1,2,3,3",
            // out of order
            "4,3,2,1",
            "1,3,2,4",
            // not plain digits
            "1,2,3,x",
            "1,2,3,+4",
            "1,2,3,-4",
            "1, 2,3,4",
            "1,2,3,4,",
            ",1,2,3",
            "1,,2,3",
            "1.5,2,3,4",
            "1,2,3,18446744073709551616",
            "1;2;3;4",
        ] {
            assert_eq!(parse_nonces(malformed), None, "nonces {malformed:?}");
        }
    }

    /// The longest list the format allows is exactly at the limit, so the limit cannot
    /// be refusing anything genuine.
    #[test]
    fn the_longest_possible_nonce_list_parses() {
        let longest = "18446744073709551612,18446744073709551613,\
                       18446744073709551614,18446744073709551615";
        assert_eq!(longest.len(), MAX_NONCES_LENGTH);
        assert_eq!(
            parse_nonces(longest),
            Some([u64::MAX - 3, u64::MAX - 2, u64::MAX - 1, u64::MAX])
        );
        assert_eq!(parse_nonces(&format!("0{longest}")), None);
    }

    #[test]
    fn a_malformed_nonce_list_is_malformed_whatever_the_token() {
        let gate = gate();
        let (token, _) = issue_and_solve(&gate, NOW);

        assert_eq!(gate.redeem(&token, "7,7,7,7", NOW), Err(Rejection::Malformed));
    }

    // ===== The spent set =====

    fn id(byte: u8) -> [u8; CHALLENGE_ID_LENGTH] {
        [byte; CHALLENGE_ID_LENGTH]
    }

    #[test]
    fn the_spent_set_refuses_a_repeat_and_reports_a_full_set() {
        let mut spent = SpentChallenges::new();
        let expires = NOW + 600;

        assert_eq!(spent.record(id(1), expires, NOW, 2), Ok(()));
        assert_eq!(spent.record(id(1), expires, NOW, 2), Err(Rejection::AlreadySpent));
        assert_eq!(spent.record(id(2), expires, NOW, 2), Ok(()));
        assert_eq!(spent.record(id(3), expires, NOW, 2), Err(Rejection::Busy));
        assert_eq!(spent.check(&id(3), expires, NOW, 2), Err(Rejection::Busy));
        // A repeat is still reported as a repeat when the set is full.
        assert_eq!(spent.check(&id(1), expires, NOW, 2), Err(Rejection::AlreadySpent));
        assert_eq!(spent.expires_at_by_id.len(), 2);
    }

    /// Expiry is judged before anything else, exactly at the boundary, and an expired
    /// challenge is never recorded.
    #[test]
    fn the_spent_set_refuses_an_expired_challenge() {
        let mut spent = SpentChallenges::new();

        assert_eq!(spent.check(&id(1), NOW + 100, NOW + 99, 10), Ok(()));
        assert_eq!(spent.check(&id(1), NOW + 100, NOW + 100, 10), Err(Rejection::Expired));
        assert_eq!(spent.record(id(1), NOW + 100, NOW + 100, 10), Err(Rejection::Expired));
        assert_eq!(spent.expires_at_by_id.len(), 0);
    }

    /// The set goes by the latest time anyone has reported. A caller arriving with an
    /// older time -- because it read the clock and then queued, or because the system
    /// clock stepped back -- is judged by the later one.
    #[test]
    fn the_spent_set_never_goes_back_in_time() {
        let mut spent = SpentChallenges::new();

        assert_eq!(spent.advance(NOW), NOW);
        assert_eq!(spent.advance(NOW + 50), NOW + 50);
        assert_eq!(spent.advance(NOW + 10), NOW + 50);
        assert_eq!(spent.advance(NOW + 50), NOW + 50);

        // Alive at the time the caller reports, expired at the time the set knows.
        assert_eq!(spent.check(&id(1), NOW + 40, NOW + 10, 10), Err(Rejection::Expired));
        assert_eq!(spent.record(id(1), NOW + 40, NOW + 10, 10), Err(Rejection::Expired));
    }

    /// The sequence behind a double redemption, at the level where it happens: an id is
    /// recorded, a later caller sweeps it at its expiry, and an earlier-stamped caller
    /// then tries to record it again.
    #[test]
    fn the_spent_set_cannot_be_made_to_record_a_swept_id_again() {
        let mut spent = SpentChallenges::new();
        spent.record(id(1), NOW + 100, NOW + 99, 10).expect("alive and unspent");

        // Swept by a caller whose clock reads the expiry time.
        spent.next_prune_at = 0;
        assert_eq!(spent.check(&id(2), NOW + 700, NOW + 100, 10), Ok(()));
        assert_eq!(spent.expires_at_by_id.len(), 0);

        assert_eq!(spent.record(id(1), NOW + 100, NOW + 99, 10), Err(Rejection::Expired));
        assert_eq!(spent.expires_at_by_id.len(), 0);
    }

    /// Entries leave when their challenge has expired, and not a second earlier: an id
    /// forgotten while its challenge was still redeemable could be replayed.
    #[test]
    fn the_spent_set_forgets_an_id_only_once_its_challenge_has_expired() {
        let mut spent = SpentChallenges::new();
        spent.record(id(1), NOW + 100, NOW, 10).expect("room for one");
        spent.record(id(2), NOW + 200, NOW, 10).expect("room for two");

        // One second before the first expires, with a sweep due: both are kept.
        spent.next_prune_at = 0;
        spent.prune_if_due(NOW + 99);
        assert_eq!(spent.expires_at_by_id.len(), 2);

        // At its expiry the first goes and the second stays.
        spent.next_prune_at = 0;
        spent.prune_if_due(NOW + 100);
        assert_eq!(
            spent.expires_at_by_id.keys().copied().collect::<Vec<_>>(),
            vec![id(2)]
        );
    }

    /// The sweep is rate limited, so a full set costs a refused request a lookup rather
    /// than a scan of every entry.
    #[test]
    fn the_spent_set_sweeps_at_most_once_per_interval() {
        let mut spent = SpentChallenges::new();
        spent.record(id(1), NOW + 5, NOW, 10).expect("room for one");
        assert_eq!(spent.next_prune_at, NOW + PRUNE_INTERVAL_SECONDS);

        // Expired, but the next sweep is not due yet.
        spent.prune_if_due(NOW + PRUNE_INTERVAL_SECONDS - 1);
        assert_eq!(spent.expires_at_by_id.len(), 1);

        spent.prune_if_due(NOW + PRUNE_INTERVAL_SECONDS);
        assert_eq!(spent.expires_at_by_id.len(), 0);
        assert_eq!(spent.next_prune_at, NOW + 2 * PRUNE_INTERVAL_SECONDS);
    }

    /// At the cap the gate refuses rather than evicts, without spending an Argon2
    /// evaluation, and recovers by itself once the entries holding it full expire.
    #[test]
    fn a_full_spent_set_refuses_redemptions_until_entries_expire() {
        let gate = ProofOfWork::with_key(KEY, difficulty(), 1);
        let (first_token, first_nonces) = issue_and_solve(&gate, NOW);
        let (second_token, second_nonces) = issue_and_solve(&gate, NOW + 60);

        assert_eq!(
            gate.redeem(&first_token, &first_nonces, NOW + 60),
            Ok(Accepted { age_seconds: 60 })
        );
        assert_eq!(
            gate.redeem(&second_token, &second_nonces, NOW + 61),
            Err(Rejection::Busy)
        );
        // The entry that was there is still there: nothing was evicted to make room.
        assert_eq!(
            gate.redeem(&first_token, &first_nonces, NOW + 61),
            Err(Rejection::AlreadySpent)
        );

        // Once the first challenge has expired its entry is swept and there is room.
        assert_eq!(
            gate.redeem(&second_token, &second_nonces, NOW + CHALLENGE_LIFETIME_SECONDS),
            Ok(Accepted {
                age_seconds: CHALLENGE_LIFETIME_SECONDS - 60
            })
        );
    }

    /// Only verified solves are recorded, so nothing an unsolved or invalid submission
    /// does can grow the set.
    #[test]
    fn rejected_submissions_never_enter_the_spent_set() {
        let gate = gate();
        let issued = gate.issue(NOW);
        let (solving, failing) = classify(&id_of(&issued), issued.difficulty);
        let good = join(&solving);

        // The expired attempt goes last: the gate never goes back in time, so nothing
        // stamped earlier could follow it.
        let rejected = [
            gate.redeem("", "", NOW),
            gate.redeem("garbage", &good, NOW),
            gate.redeem(&with_digit_changed(&issued.token, issued.token.len() - 1), &good, NOW),
            gate.redeem(&issued.token, &join(&failing), NOW),
            gate.redeem(&issued.token, &good, NOW + CHALLENGE_LIFETIME_SECONDS),
        ];

        assert_eq!(
            rejected,
            [
                Err(Rejection::Missing),
                Err(Rejection::Malformed),
                Err(Rejection::Forged),
                Err(Rejection::WrongSolution),
                Err(Rejection::Expired),
            ]
        );
        assert_eq!(gate.lock_spent().expires_at_by_id.len(), 0);
    }

    // ===== Verification memory =====

    fn pool_counts(memory: &VerificationMemory) -> (usize, usize, usize) {
        let pool = memory.pool.lock().expect("the pool lock must not be poisoned");
        (pool.created, pool.idle.len(), pool.waiting)
    }

    /// Wait, briefly, for something another thread is about to make true.
    fn eventually(what: &str, condition: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !condition() {
            assert!(std::time::Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::yield_now();
        }
    }

    /// Buffers are reused rather than created per verification, and a returned buffer
    /// is the one handed out next.
    #[test]
    fn verification_memory_is_created_on_demand_and_reused() {
        let memory = VerificationMemory::new(4, 0);
        assert_eq!(pool_counts(&memory), (0, 0, 0));

        {
            let mut first = memory.borrow().expect("a free slot");
            let mut second = memory.borrow().expect("a free slot");
            assert_eq!(first.blocks().len(), MEMORY_BLOCKS);
            assert_eq!(second.blocks().len(), MEMORY_BLOCKS);
            assert_eq!(pool_counts(&memory), (2, 0, 0));
        }
        assert_eq!(pool_counts(&memory), (2, 2, 0));

        let _again = memory.borrow().expect("an idle buffer");
        assert_eq!(pool_counts(&memory), (2, 1, 0));
    }

    /// With every buffer out, a borrower waits instead of allocating another, and
    /// proceeds as soon as one comes back.
    #[test]
    fn verification_memory_makes_a_borrower_wait_for_a_free_slot() {
        let memory = Arc::new(VerificationMemory::new(2, 1));
        let mut leases: Vec<MemoryLease<'_>> = (0..2)
            .map(|_| memory.borrow().expect("a free slot"))
            .collect();

        let (sender, receiver) = std::sync::mpsc::channel();
        let waiter = {
            let memory = memory.clone();
            std::thread::spawn(move || {
                let lease = memory.borrow();
                sender.send(lease.is_some()).expect("the test is still listening");
            })
        };

        eventually("the borrower to start waiting", || pool_counts(&memory) == (2, 0, 1));
        assert_eq!(
            receiver.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty),
            "a borrower must wait while every buffer is out"
        );

        leases.pop();
        assert_eq!(
            receiver.recv_timeout(std::time::Duration::from_secs(10)),
            Ok(true),
            "the waiter must be given the returned buffer"
        );
        waiter.join().expect("the waiter must not panic");
        assert_eq!(pool_counts(&memory), (2, 1, 0));
    }

    /// The bound that keeps a flood of submissions from parking a thread each: once the
    /// queue is full, the next borrower is refused immediately rather than added to it.
    #[test]
    fn verification_memory_refuses_once_its_queue_is_full() {
        let memory = Arc::new(VerificationMemory::new(1, 2));
        let held = memory.borrow().expect("the only slot");

        let waiters: Vec<_> = (0..2)
            .map(|_| {
                let memory = memory.clone();
                std::thread::spawn(move || memory.borrow().is_some())
            })
            .collect();
        eventually("both waiters to queue", || pool_counts(&memory) == (1, 0, 2));

        // Refused at once, on this thread: if it queued instead, this test would hang.
        assert!(memory.borrow().is_none());
        assert!(memory.borrow().is_none());
        assert_eq!(pool_counts(&memory), (1, 0, 2), "a refusal leaves the queue alone");

        // The queue drains as the slot is passed along, and then there is room again.
        drop(held);
        for waiter in waiters {
            assert!(waiter.join().expect("a waiter must not panic"));
        }
        assert_eq!(pool_counts(&memory), (1, 1, 0));
        assert!(memory.borrow().is_some());
    }

    /// With no queue at all, a busy pool refuses straight away.
    #[test]
    fn verification_memory_with_no_queue_never_waits() {
        let memory = VerificationMemory::new(1, 0);
        let _held = memory.borrow().expect("the only slot");

        assert!(memory.borrow().is_none());
        assert_eq!(pool_counts(&memory), (1, 0, 0));
    }

    /// A panic while a buffer is on loan must give it back, or a few panics would
    /// leave every later submission turned away.
    #[test]
    fn a_panic_during_verification_returns_its_memory() {
        let memory = Arc::new(VerificationMemory::new(4, 0));

        let panicked = {
            let memory = memory.clone();
            std::thread::spawn(move || {
                let _lease = memory.borrow().expect("a free slot");
                panic!("simulated failure while verifying");
            })
            .join()
        };
        assert!(panicked.is_err());
        assert_eq!(pool_counts(&memory), (1, 1, 0));
    }

    /// The deployed limits, pinned: four verifications at once, thirty-two waiting.
    #[test]
    fn the_gate_is_built_with_the_documented_verification_limits() {
        let gate = gate();
        assert_eq!((gate.memory.slots, gate.memory.max_waiting), (4, 32));
    }

    /// When verification is saturated the gate says so instead of queueing: the
    /// submission is not checked, the challenge is not spent, and the same proof of
    /// work is accepted once there is room.
    #[test]
    fn a_submission_that_cannot_be_verified_is_turned_away_unspent() {
        let mut gate = gate();
        gate.memory = VerificationMemory::new(1, 0);
        let (token, nonces) = issue_and_solve(&gate, NOW);

        let held = gate.memory.borrow().expect("the only slot");
        assert_eq!(gate.redeem(&token, &nonces, NOW), Err(Rejection::Overloaded));
        assert_eq!(gate.lock_spent().expires_at_by_id.len(), 0);
        drop(held);

        assert_eq!(gate.redeem(&token, &nonces, NOW), Ok(Accepted { age_seconds: 0 }));
    }

    /// A replay, an expired challenge and a malformed one are refused for what they
    /// are even when verification is saturated: none of them needs a slot.
    #[test]
    fn cheap_rejections_do_not_depend_on_a_free_verification_slot() {
        let mut gate = gate();
        gate.memory = VerificationMemory::new(1, 0);
        let (token, nonces) = issue_and_solve(&gate, NOW);
        assert_eq!(gate.redeem(&token, &nonces, NOW), Ok(Accepted { age_seconds: 0 }));
        let (unspent_token, unspent_nonces) = issue_and_solve(&gate, NOW);

        let _held = gate.memory.borrow().expect("the only slot");
        assert_eq!(gate.redeem(&token, &nonces, NOW), Err(Rejection::AlreadySpent));
        assert_eq!(gate.redeem("garbage", &nonces, NOW), Err(Rejection::Malformed));
        assert_eq!(gate.redeem("", "", NOW), Err(Rejection::Missing));
        assert_eq!(
            gate.redeem(&unspent_token, &unspent_nonces, NOW + CHALLENGE_LIFETIME_SECONDS),
            Err(Rejection::Expired)
        );
    }

    // ===== Totals =====

    #[test]
    fn totals_count_every_outcome_under_its_own_reason() {
        let mut gate = ProofOfWork::with_key(KEY, difficulty(), 1);
        gate.memory = VerificationMemory::new(1, 0);
        let issued = gate.issue(NOW);
        let (solving, failing) = classify(&id_of(&issued), issued.difficulty);
        let good = join(&solving);
        let (other_token, other_nonces) = issue_and_solve(&gate, NOW);

        let _ = gate.redeem("", "", NOW);
        let _ = gate.redeem("garbage", &good, NOW);
        let _ = gate.redeem("garbage", &good, NOW);
        let _ = gate.redeem(&with_digit_changed(&issued.token, issued.token.len() - 1), &good, NOW);
        let _ = gate.redeem(&issued.token, &join(&failing), NOW);
        {
            let _held = gate.memory.borrow().expect("the only slot");
            let _ = gate.redeem(&issued.token, &good, NOW);
            let _ = gate.redeem(&issued.token, &good, NOW);
            let _ = gate.redeem(&issued.token, &good, NOW);
        }
        let _ = gate.redeem(&issued.token, &good, NOW);
        let _ = gate.redeem(&issued.token, &good, NOW);
        let _ = gate.redeem(&other_token, &other_nonces, NOW);
        let _ = gate.redeem(&other_token, &other_nonces, NOW + CHALLENGE_LIFETIME_SECONDS);

        let totals = gate.totals();
        assert_eq!(
            totals,
            Totals {
                issued: 2,
                accepted: 1,
                // missing, malformed, forged, expired, already_spent, wrong_solution,
                // busy, overloaded
                rejected: [1, 2, 1, 1, 1, 1, 1, 3],
            }
        );
        assert_eq!(totals.rejected_for(Rejection::Malformed), 2);
        assert_eq!(totals.rejected_for(Rejection::Overloaded), 3);
        assert_eq!(
            totals.to_string(),
            "issued=2 accepted=1 missing=1 malformed=2 forged=1 expired=1 already_spent=1 \
             wrong_solution=1 busy=1 overloaded=3"
        );
    }

    /// `rejected` is indexed by discriminant, so `ALL` has to list every variant in
    /// declaration order or a count would land under the wrong name.
    #[test]
    fn rejection_all_is_in_discriminant_order() {
        for (index, rejection) in Rejection::ALL.into_iter().enumerate() {
            assert_eq!(rejection as usize, index);
        }
        assert_eq!(
            Rejection::ALL.map(Rejection::label),
            [
                "missing",
                "malformed",
                "forged",
                "expired",
                "already_spent",
                "wrong_solution",
                "busy",
                "overloaded"
            ]
        );
    }

    // ===== The browser solver =====

    /// End to end across the language boundary: the JavaScript and WebAssembly a
    /// browser runs solve a challenge this server issued, and the server accepts it.
    ///
    /// This runs the real `static/js/pow.js`, `static/js/pow-worker.js` and the
    /// committed `static/wasm/pow.wasm` under Node. It is what catches a stale
    /// `pow.wasm` after the puzzle's parameters change, and a worker whose known-answer
    /// self-test no longer matches.
    #[test]
    fn the_browser_solver_produces_solutions_the_server_accepts() {
        let gate = gate();
        let issued = gate.issue(NOW);

        let nonces = browser::run(&[
            "solve",
            &issued.id_hex,
            &issued.difficulty.to_string(),
            &SOLUTIONS_REQUIRED.to_string(),
            "3",
        ]);

        assert_eq!(
            gate.redeem(&issued.token, nonces.trim(), NOW),
            Ok(Accepted { age_seconds: 0 }),
            "the server rejected what the browser solver produced: {nonces:?}"
        );
    }

    /// The same at a difficulty where almost every nonce fails, so that a solver which
    /// reported nonces without checking them could not pass by luck.
    #[test]
    fn the_browser_solver_finds_real_solutions_at_a_higher_difficulty() {
        let gate = ProofOfWork::with_key(KEY, Difficulty::from_total(256), MAX_SPENT_CHALLENGES);
        let issued = gate.issue(NOW);
        assert_eq!(issued.difficulty, 64);

        let nonces = browser::run(&["solve", &issued.id_hex, "64", "4", "8"]);

        assert_eq!(
            gate.redeem(&issued.token, nonces.trim(), NOW),
            Ok(Accepted { age_seconds: 0 }),
            "the server rejected what the browser solver produced: {nonces:?}"
        );
    }
}
