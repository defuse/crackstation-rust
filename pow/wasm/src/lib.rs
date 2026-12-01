//! WebAssembly exports of the proof-of-work solver, for `static/js/pow-worker.js`.
//!
//! Everything that decides the puzzle lives in `crackstation-pow`; this file only moves
//! bytes across the JavaScript boundary. It is built by `dev/build-pow-wasm.sh` and the
//! result is committed as `static/wasm/pow.wasm`, because the production container
//! builds the server with plain `cargo build` and has no WebAssembly toolchain.
//!
//! # Interface
//!
//! There is no allocator and no generated glue. JavaScript writes the 16-byte challenge
//! id at [`challenge_id_pointer`], calls [`search`] or [`evaluate`], and for the latter
//! reads 32 bytes back from [`output_pointer`]. 64-bit values cross the boundary as two
//! `u32` halves so the caller needs no `BigInt`.
//!
//! One instance must only ever be used from one thread, which is the only thing a
//! WebAssembly instance without shared memory can do. Each Web Worker has its own.

#![no_std]

use core::ptr::{addr_of, addr_of_mut};

use crackstation_pow::{Block, CHALLENGE_ID_LENGTH, MEMORY_BLOCKS, OUTPUT_LENGTH};

/// What [`search`] returns when no nonce in the range solved the puzzle.
const NOT_FOUND: u32 = u32::MAX;

/// Argon2's working memory: 16 MiB of zero-initialised static data, which the linker
/// turns into the instance's initial linear memory rather than into bytes in the file.
static mut MEMORY: [Block; MEMORY_BLOCKS] = [Block::new(); MEMORY_BLOCKS];

/// Where JavaScript writes the challenge id before calling [`search`] or [`evaluate`].
static mut CHALLENGE_ID: [u8; CHALLENGE_ID_LENGTH] = [0; CHALLENGE_ID_LENGTH];

/// Where [`evaluate`] leaves its result.
static mut OUTPUT: [u8; OUTPUT_LENGTH] = [0; OUTPUT_LENGTH];

/// A panic here is a bug, and there is nowhere to print it. Trap, so the worker dies
/// with an error the page reports instead of carrying on with a wrong answer.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

fn join(high: u32, low: u32) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

/// Address of the 16-byte buffer the challenge id is read from.
#[no_mangle]
pub extern "C" fn challenge_id_pointer() -> *mut u8 {
    addr_of_mut!(CHALLENGE_ID).cast()
}

/// Address of the 32-byte buffer [`evaluate`] writes to.
#[no_mangle]
pub extern "C" fn output_pointer() -> *const u8 {
    addr_of!(OUTPUT).cast()
}

/// Evaluate the proof-of-work function for one nonce, leaving the 32-byte result at
/// [`output_pointer`]. The worker uses this for its known-answer self-test.
#[no_mangle]
pub extern "C" fn evaluate(nonce_high: u32, nonce_low: u32) {
    // SAFETY: the statics are only reachable through this module's exports, an instance
    // without shared memory runs on exactly one thread, and no export calls another, so
    // these are the only references to them for the duration of the call.
    let (challenge_id, memory, output) = unsafe {
        (
            &*addr_of!(CHALLENGE_ID),
            &mut *addr_of_mut!(MEMORY),
            &mut *addr_of_mut!(OUTPUT),
        )
    };
    *output = crackstation_pow::evaluate(challenge_id, join(nonce_high, nonce_low), memory);
}

/// Try `count` consecutive nonces from `first_nonce`.
///
/// Returns the offset from `first_nonce` of the first nonce that solves the puzzle, or
/// `0xFFFF_FFFF` if none in the range does.
#[no_mangle]
pub extern "C" fn search(
    difficulty_high: u32,
    difficulty_low: u32,
    first_nonce_high: u32,
    first_nonce_low: u32,
    count: u32,
) -> u32 {
    assert!(count < NOT_FOUND, "count would collide with the not-found value");

    // SAFETY: as in `evaluate`.
    let (challenge_id, memory) = unsafe { (&*addr_of!(CHALLENGE_ID), &mut *addr_of_mut!(MEMORY)) };

    let first_nonce = join(first_nonce_high, first_nonce_low);
    match crackstation_pow::search(
        challenge_id,
        join(difficulty_high, difficulty_low),
        first_nonce,
        count,
        memory,
    ) {
        Some(nonce) => {
            u32::try_from(nonce - first_nonce).expect("a found nonce lies within the range")
        }
        None => NOT_FOUND,
    }
}
