// One proof-of-work search thread. static/js/pow.js starts several of these at once.
//
// The puzzle itself is the Rust in pow/core, compiled to static/wasm/pow.wasm; this
// file only feeds it nonces. Each worker owns a disjoint range of them -- worker N
// starts at N * 2^32 -- so no two workers ever try the same nonce, and no two
// solutions reported for one challenge can be equal.
//
// Protocol: the page posts one job,
//     { module, challengeId, difficulty, workerIndex }
// and the worker then posts, until the page terminates it,
//     { evaluations, nonce }
// where `evaluations` is how many nonces it has tried since its last message and
// `nonce` is one that solves the puzzle, or null if that batch found none.
//
// The search returns to the event loop after every batch instead of looping without
// pause, and that matters more than it looks. The page stops a worker by terminating
// it, and a browser can only do that promptly to a worker that yields: Chrome gives one
// that never does a two-second grace period before forcing it, so a solve that took a
// second kept every thread running flat out for two more after it had finished.
"use strict";

// What search() returns when no nonce in the batch solved the puzzle.
const NOT_FOUND = 0xFFFFFFFF;

// Nonces tried between returns to the event loop. One, so a terminated worker stops
// within a single evaluation; yielding costs nothing measurable next to the evaluation
// itself, which takes over ten milliseconds.
const BATCH_SIZE = 1;

// How many nonces each worker owns.
const NONCES_PER_WORKER = 4294967296;

// A known answer, checked before any work is done: the 16 ASCII bytes
// "crackstation-pow" as the challenge id, and the nonce whose eight little-endian
// bytes are the ASCII string "12345678". Reproducible with the reference
// implementation:
//     echo -n 12345678 | argon2 crackstation-pow -id -t 1 -m 14 -p 1 -l 32 -r
// The server's tests pin the same value, so a browser whose WebAssembly computes
// anything else finds out here, with a clear error, rather than by having every
// submission refused.
const SELF_TEST_CHALLENGE_ID = "crackstation-pow";
const SELF_TEST_NONCE_HIGH = 0x38373635;
const SELF_TEST_NONCE_LOW = 0x34333231;
const SELF_TEST_OUTPUT = "f655c80c753ac57d08a29d61c0b50f4c900ae7f84f025dbe44505e82d723af09";

function writeChallengeId(solver, bytes) {
    if (bytes.length !== 16) {
        throw new Error("a challenge id must be 16 bytes, got " + bytes.length);
    }
    new Uint8Array(solver.memory.buffer, solver.challenge_id_pointer(), 16).set(bytes);
}

function selfTest(solver) {
    const id = new Uint8Array(16);
    for (let index = 0; index < 16; index++) {
        id[index] = SELF_TEST_CHALLENGE_ID.charCodeAt(index);
    }
    writeChallengeId(solver, id);
    solver.evaluate(SELF_TEST_NONCE_HIGH, SELF_TEST_NONCE_LOW);

    const output = new Uint8Array(solver.memory.buffer, solver.output_pointer(), 32);
    let hex = "";
    for (let index = 0; index < 32; index++) {
        hex += (output[index] < 16 ? "0" : "") + output[index].toString(16);
    }
    if (hex !== SELF_TEST_OUTPUT) {
        throw new Error("proof-of-work self-test failed: this browser computed " + hex);
    }
}

self.onmessage = function (event) {
    const job = event.data;
    const solver = new WebAssembly.Instance(job.module, {}).exports;

    // Once is enough: every worker runs the same module in the same engine.
    if (job.workerIndex === 0) {
        selfTest(solver);
    }
    writeChallengeId(solver, job.challengeId);

    // 64-bit values cross into WebAssembly as two 32-bit halves. Everything here stays
    // below 2^53, where a JavaScript number is still an exact integer.
    const difficultyHigh = Math.floor(job.difficulty / 4294967296);
    const difficultyLow = job.difficulty >>> 0;

    const firstNonce = job.workerIndex * NONCES_PER_WORKER;
    let nextNonce = firstNonce;

    // A message to ourselves is how the next batch is scheduled: unlike a timer it is
    // delivered with no minimum delay, and unlike a loop it lets the worker be stopped
    // in between.
    const next = new MessageChannel();

    function searchBatch() {
        if (nextNonce + BATCH_SIZE > firstNonce + NONCES_PER_WORKER) {
            throw new Error("proof-of-work worker exhausted its nonce range");
        }

        // `>>> 0` because WebAssembly hands an i32 back as a signed number.
        const offset = solver.search(
            difficultyHigh,
            difficultyLow,
            Math.floor(nextNonce / 4294967296),
            nextNonce >>> 0,
            BATCH_SIZE
        ) >>> 0;

        if (offset === NOT_FOUND) {
            nextNonce += BATCH_SIZE;
            self.postMessage({ evaluations: BATCH_SIZE, nonce: null });
        } else {
            // search() stopped at the first solution, so resume just after it.
            self.postMessage({ evaluations: offset + 1, nonce: nextNonce + offset });
            nextNonce += offset + 1;
        }

        next.port2.postMessage(null);
    }

    next.port1.onmessage = searchBatch;
    searchBatch();
};

// The job could not be delivered -- in practice, a browser that cannot hand a compiled
// WebAssembly module to a worker. Throwing turns it into the error event the page is
// listening for; saying nothing would leave the page waiting forever.
self.onmessageerror = function () {
    throw new Error("proof-of-work worker could not receive its job");
};
