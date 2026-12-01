//! The proof-of-work function, shared by everything that has to agree on it.
//!
//! The server verifies with this crate and the browser solves with it (compiled to
//! WebAssembly by `pow/wasm`), so the two cannot disagree about a single bit of the
//! puzzle. The integration tester in `../crackstation-tester` deliberately does *not*
//! use it: it re-derives the puzzle from the description below, so a mistake here that
//! both sides share still fails a test.
//!
//! # The puzzle
//!
//! Given a 16-byte challenge id and a difficulty `d`, find a 64-bit nonce such that
//!
//! ```text
//! output = Argon2id(password = nonce as 8 little-endian bytes,
//!                   salt     = challenge id,
//!                   memory   = 16 MiB, passes = 1, lanes = 1,
//!                   version  = 0x13, output length = 32 bytes)
//!
//! (first 8 bytes of output, read as a big-endian integer) * d  <  2^64
//! ```
//!
//! Each nonce passes with probability `1/d` (exactly, when `d` divides 2^64, and to
//! within one part in 2^64 / d otherwise), so finding one takes `d` evaluations on
//! average. There is no shortcut between nonces: every candidate costs one full
//! Argon2id evaluation.
//!
//! # Why Argon2id
//!
//! The work has to be about as expensive for someone running an optimised native solver
//! as it is for a visitor's browser, or the visitors pay and the bots do not. A plain
//! hash fails that badly: a GPU evaluates SHA-256 thousands of times faster than a
//! browser does. Argon2id spends its time reading and writing 16 MiB of memory in a
//! data-dependent order, which is bounded by memory bandwidth rather than by how many
//! arithmetic units can be packed onto a chip, and that is the resource a browser has
//! on roughly equal terms.
//!
//! `no_std` and allocation-free: the caller provides the 16 MiB of working memory, so
//! the WebAssembly build needs no allocator and the server can reuse buffers.

#![no_std]
#![forbid(unsafe_code)]

use argon2::{Algorithm, Argon2, Params, Version};

pub use argon2::Block;

/// Argon2 memory cost, in KiB. One [`Block`] is 1 KiB, so this is also the block count.
pub const MEMORY_KIB: u32 = 16 * 1024;

/// Argon2 time cost: one pass over the memory.
///
/// One pass is the minimum, and the right choice for a puzzle. Extra passes multiply
/// the cost of *each* evaluation, which the difficulty already controls, without making
/// an evaluation any harder to accelerate.
pub const PASSES: u32 = 1;

/// Argon2 parallelism. One lane, so an evaluation is strictly sequential; solvers get
/// their parallelism by trying different nonces on different cores.
pub const LANES: u32 = 1;

/// Length of a challenge id, in bytes. Used as the Argon2 salt.
pub const CHALLENGE_ID_LENGTH: usize = 16;

/// Length of the Argon2 output, in bytes. Only the first eight decide the puzzle; the
/// rest exist so the known-answer tests compare a full-strength digest.
pub const OUTPUT_LENGTH: usize = 32;

/// Number of [`Block`]s of working memory [`evaluate`] must be given.
pub const MEMORY_BLOCKS: usize = MEMORY_KIB as usize;

/// Evaluate the proof-of-work function for one nonce.
///
/// # Panics
///
/// Panics if `memory` is not exactly [`MEMORY_BLOCKS`] long. A wrong-sized buffer is a
/// bug in the caller, and Argon2 given more memory than its parameters describe would
/// compute a different function without saying so.
pub fn evaluate(
    challenge_id: &[u8; CHALLENGE_ID_LENGTH],
    nonce: u64,
    memory: &mut [Block],
) -> [u8; OUTPUT_LENGTH] {
    assert!(
        memory.len() == MEMORY_BLOCKS,
        "proof-of-work memory must be exactly MEMORY_BLOCKS blocks"
    );

    let params = Params::new(MEMORY_KIB, PASSES, LANES, Some(OUTPUT_LENGTH))
        .expect("the proof-of-work Argon2 parameters are valid constants");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut output = [0u8; OUTPUT_LENGTH];
    argon2
        .hash_password_into_with_memory(&nonce.to_le_bytes(), challenge_id, &mut output, memory)
        .expect("Argon2 cannot fail on fixed-length inputs and correctly sized memory");
    output
}

/// Whether an output of [`evaluate`] solves the puzzle at `difficulty`.
///
/// The comparison is `value * difficulty < 2^64`, done in 128 bits so it cannot
/// overflow. Stated as a multiplication rather than as a precomputed threshold so that
/// every implementation -- this one, and the tester's independent one -- has only one
/// obvious way to write it and no rounding to disagree about.
///
/// # Panics
///
/// Panics if `difficulty` is zero, which would mean "no nonce can ever pass" and is
/// never a meaningful setting.
pub fn meets_difficulty(output: &[u8; OUTPUT_LENGTH], difficulty: u64) -> bool {
    assert!(difficulty > 0, "proof-of-work difficulty must be at least 1");

    let leading = u64::from_be_bytes(
        output[..8]
            .try_into()
            .expect("an output is longer than eight bytes"),
    );
    u128::from(leading) * u128::from(difficulty) < 1u128 << 64
}

/// Try `count` consecutive nonces starting at `first_nonce`, returning the first that
/// solves the puzzle.
///
/// This is the solver's inner loop, kept here so the browser build is nothing but a
/// thin export of tested code.
///
/// # Panics
///
/// Panics if the search reaches past `u64::MAX` without finding a solution, if
/// `difficulty` is zero, or if `memory` is the wrong size.
pub fn search(
    challenge_id: &[u8; CHALLENGE_ID_LENGTH],
    difficulty: u64,
    first_nonce: u64,
    count: u32,
    memory: &mut [Block],
) -> Option<u64> {
    (0..u64::from(count))
        .map(|offset| {
            first_nonce
                .checked_add(offset)
                .expect("the nonce range must not run past u64::MAX")
        })
        .find(|&nonce| meets_difficulty(&evaluate(challenge_id, nonce, memory), difficulty))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use super::*;

    /// Sixteen ASCII bytes, so the vectors below can be reproduced with tools that take
    /// the salt as text.
    const ID: &[u8; CHALLENGE_ID_LENGTH] = b"crackstation-pow";

    /// Reference outputs for [`ID`], produced by the C reference implementation of
    /// Argon2 rather than by this crate:
    ///
    /// ```text
    /// python3 -c "from argon2.low_level import hash_secret_raw, Type
    /// for n in [0, 1, 2, 3, 4, 5, 6, 7, 8, 2**32, 2**64-1]:
    ///     print(n, hash_secret_raw(secret=n.to_bytes(8, 'little'),
    ///         salt=b'crackstation-pow', time_cost=1, memory_cost=16384, parallelism=1,
    ///         hash_len=32, type=Type.ID, version=19).hex())"
    /// ```
    const REFERENCE: [(u64, &str); 11] = [
        (0, "2899f30913069eb4a4b7d80549becbe4fe7a5eaab62816a95599125c869eb3fa"),
        (1, "0c872b30e8103503ff7ded39624c2fd95dcd227f35c253e24d89e79807c575f5"),
        (2, "95a7e80a629baafe12c26113dfb555650064ea3f6907802a94940f71f9d2d0a7"),
        (3, "2551323ca44f34ffa5005497c68fcafe081860290bce7b3e7c422eabc5eba31d"),
        (4, "f4b60ee77f99ab6be5de25d9c26b714ba7ab2344aa88e616e7fd3b848ca31d53"),
        (5, "35fd518e48aef32720cb2a9c6eaca224047709b7d588bef9a6e3df8e937c2bc8"),
        (6, "b1f9b1c7b7103a6ecd0206521290a5e5dfdda7d00e6b0f95615e58f92c0da172"),
        (7, "9d989acc8e10a25449f9244456cab885c47bfe53073b648f91a46caa97e112f4"),
        (8, "03390b3ad46be89d5c53cb58a7f83b3b7f53e55cd9f4da72add02f261ca3dc92"),
        (1 << 32, "5d164afbb8f912a337aab017c4bc49d80299661e5ed3cdab7935110e859a6da7"),
        (u64::MAX, "351f8594238cd992315452b330a81131663c4482e0c1d0eecf9c1dc0c04cd412"),
    ];

    fn fresh_memory() -> Vec<Block> {
        vec![Block::new(); MEMORY_BLOCKS]
    }

    fn hex(bytes: &[u8]) -> std::string::String {
        bytes.iter().map(|byte| std::format!("{byte:02x}")).collect()
    }

    /// An output whose leading eight bytes are `leading`, big-endian, and whose other
    /// bytes are all ones -- so a comparison that looked past the eighth byte, or read
    /// them in the wrong order, would get a different answer.
    fn output_leading(leading: u64) -> [u8; OUTPUT_LENGTH] {
        let mut output = [0xff; OUTPUT_LENGTH];
        output[..8].copy_from_slice(&leading.to_be_bytes());
        output
    }

    /// The function is Argon2id with exactly the documented parameters and encoding.
    /// One buffer is reused for every vector, as the solver and the server reuse theirs,
    /// so this also shows that an evaluation does not depend on what the memory held.
    #[test]
    fn evaluate_matches_the_reference_implementation() {
        let mut memory = fresh_memory();
        for (nonce, expected) in REFERENCE {
            assert_eq!(hex(&evaluate(ID, nonce, &mut memory)), expected, "nonce {nonce}");
        }
    }

    /// The vector the browser worker checks itself against before doing any work, and
    /// the one that can be reproduced with the `argon2` command-line tool:
    /// `echo -n 12345678 | argon2 crackstation-pow -id -t 1 -m 14 -p 1 -l 32 -r`.
    /// If this constant changes, `SELF_TEST_OUTPUT` in `static/js/pow-worker.js` must
    /// change with it.
    #[test]
    fn evaluate_matches_the_browser_self_test_vector() {
        let nonce = u64::from_le_bytes(*b"12345678");
        assert_eq!(nonce, 0x3837_3635_3433_3231);
        assert_eq!(
            hex(&evaluate(ID, nonce, &mut fresh_memory())),
            "f655c80c753ac57d08a29d61c0b50f4c900ae7f84f025dbe44505e82d723af09"
        );
    }

    /// The same constant, read out of the worker script, so the two cannot drift.
    #[test]
    fn the_browser_worker_carries_the_same_self_test_vector() {
        let worker = include_str!("../../../static/js/pow-worker.js");
        for expected in [
            r#"const SELF_TEST_CHALLENGE_ID = "crackstation-pow";"#,
            "const SELF_TEST_NONCE_HIGH = 0x38373635;",
            "const SELF_TEST_NONCE_LOW = 0x34333231;",
            r#"const SELF_TEST_OUTPUT = "f655c80c753ac57d08a29d61c0b50f4c900ae7f84f025dbe44505e82d723af09";"#,
        ] {
            assert_eq!(worker.matches(expected).count(), 1, "worker must contain {expected}");
        }
    }

    /// A different challenge is a different puzzle.
    #[test]
    fn the_challenge_id_changes_the_output() {
        let mut memory = fresh_memory();
        let mut other_id = *ID;
        other_id[15] ^= 1;
        assert_ne!(evaluate(ID, 0, &mut memory), evaluate(&other_id, 0, &mut memory));
    }

    #[test]
    #[should_panic(expected = "proof-of-work memory must be exactly MEMORY_BLOCKS blocks")]
    fn evaluate_refuses_too_little_memory() {
        evaluate(ID, 0, &mut vec![Block::new(); MEMORY_BLOCKS - 1]);
    }

    /// Argon2 would happily use the extra block and compute a different function.
    #[test]
    #[should_panic(expected = "proof-of-work memory must be exactly MEMORY_BLOCKS blocks")]
    fn evaluate_refuses_too_much_memory() {
        evaluate(ID, 0, &mut vec![Block::new(); MEMORY_BLOCKS + 1]);
    }

    /// At difficulty one every output passes, including the largest there is.
    #[test]
    fn difficulty_one_accepts_everything() {
        assert!(meets_difficulty(&output_leading(0), 1));
        assert!(meets_difficulty(&output_leading(u64::MAX), 1));
    }

    /// The boundary is `value * difficulty < 2^64`, exactly.
    #[test]
    fn the_difficulty_boundary_is_exact() {
        // 2^63 * 2 is 2^64, which is not below it; one less is.
        assert!(meets_difficulty(&output_leading((1 << 63) - 1), 2));
        assert!(!meets_difficulty(&output_leading(1 << 63), 2));

        // A difficulty that does not divide 2^64: 3 * 0x5555...55 is 2^64 - 1.
        assert!(meets_difficulty(&output_leading(0x5555_5555_5555_5555), 3));
        assert!(!meets_difficulty(&output_leading(0x5555_5555_5555_5556), 3));

        assert!(meets_difficulty(&output_leading((1 << 57) - 1), 128));
        assert!(!meets_difficulty(&output_leading(1 << 57), 128));
    }

    /// The largest difficulty neither overflows nor rejects everything.
    #[test]
    fn the_largest_difficulty_does_not_overflow() {
        assert!(meets_difficulty(&output_leading(0), u64::MAX));
        assert!(meets_difficulty(&output_leading(1), u64::MAX));
        assert!(!meets_difficulty(&output_leading(2), u64::MAX));
        assert!(!meets_difficulty(&output_leading(u64::MAX), u64::MAX));
    }

    /// Only the first eight bytes decide, and they are read big-endian: the first byte
    /// is the most significant.
    #[test]
    fn only_the_leading_eight_bytes_decide_and_they_are_big_endian() {
        let mut low_first_byte = [0xff; OUTPUT_LENGTH];
        low_first_byte[0] = 0x00;
        assert!(meets_difficulty(&low_first_byte, 256));

        let mut low_eighth_byte = [0xff; OUTPUT_LENGTH];
        low_eighth_byte[7] = 0x00;
        assert!(!meets_difficulty(&low_eighth_byte, 256));

        let mut low_ninth_byte = [0xff; OUTPUT_LENGTH];
        low_ninth_byte[8] = 0x00;
        assert!(!meets_difficulty(&low_ninth_byte, 2));
    }

    #[test]
    #[should_panic(expected = "proof-of-work difficulty must be at least 1")]
    fn difficulty_zero_is_refused() {
        meets_difficulty(&output_leading(0), 0);
    }

    /// Which of the reference nonces pass at each difficulty follows from their leading
    /// bytes: nonces 0, 1, 3, 5 and 8 begin 0x28, 0x0c, 0x25, 0x35 and 0x03, and the
    /// rest of 0..=8 begin 0x95 or higher.
    #[test]
    fn search_returns_the_first_nonce_that_solves_the_puzzle() {
        let mut memory = fresh_memory();

        // Below 0x40: nonce 0 is the first.
        assert_eq!(search(ID, 4, 0, 9, &mut memory), Some(0));
        // Below 0x10: nonce 1.
        assert_eq!(search(ID, 16, 0, 9, &mut memory), Some(1));
        // Below 0x04: nonce 8, the last one in the range.
        assert_eq!(search(ID, 64, 0, 9, &mut memory), Some(8));
        // Starting part-way: 2 fails and 3 passes; 6 and 7 fail and 8 passes.
        assert_eq!(search(ID, 4, 2, 2, &mut memory), Some(3));
        assert_eq!(search(ID, 4, 6, 3, &mut memory), Some(8));
    }

    #[test]
    fn search_returns_none_when_nothing_in_the_range_solves_it() {
        let mut memory = fresh_memory();

        // Stops one short of nonce 8.
        assert_eq!(search(ID, 64, 0, 8, &mut memory), None);
        assert_eq!(search(ID, 4, 2, 1, &mut memory), None);
        assert_eq!(search(ID, 4, 6, 2, &mut memory), None);
        // Below 0x02: none of 0..=8.
        assert_eq!(search(ID, 128, 0, 9, &mut memory), None);
    }

    #[test]
    fn searching_no_nonces_finds_nothing() {
        assert_eq!(search(ID, 1, 0, 0, &mut fresh_memory()), None);
    }

    /// The last nonce there is can be searched and found.
    #[test]
    fn search_reaches_the_last_nonce() {
        assert_eq!(search(ID, 4, u64::MAX, 1, &mut fresh_memory()), Some(u64::MAX));
    }

    /// Running off the end of the nonce space is a caller bug, not a wrap back to zero.
    #[test]
    #[should_panic(expected = "the nonce range must not run past u64::MAX")]
    fn search_refuses_to_wrap_past_the_last_nonce() {
        // At the largest difficulty the last nonce does not pass, so the search has to
        // go on to the one after it.
        search(ID, u64::MAX, u64::MAX, 2, &mut fresh_memory());
    }
}
