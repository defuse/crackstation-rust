// The cracking form's proof of work.
//
// Pressing "Crack Hashes" does not submit the form straight away. This script fetches
// a challenge from the server, has the browser solve it (about a second of work on a
// desktop, on up to eight threads), puts the answer in the form's two hidden fields
// and then submits. The server will not look up a submission without one; it is what
// stands where a captcha used to.
//
// Nothing is fetched and nothing is computed until the button is pressed, so a tab
// left open costs nothing and can never be holding a challenge that has expired.
//
// This lives in a file rather than inline in home.html so the Content-Security-Policy
// can allow scripts with `script-src 'self'` and no `'unsafe-inline'`. Inlining it again
// would silently stop it running: the button would never enable and nobody could submit
// a hash.
//
// The file is not called home.js, although that is what it is, because that name was
// taken: the reCAPTCHA page's script lived there, and browsers that visited then may
// still hold it in their caches. A new URL cannot be answered from an old cache.
"use strict";

(function () {
    const CHALLENGE_URL = "/pow/challenge";
    const SOLVER_URL = "/wasm/pow.wasm";
    const WORKER_URL = "/js/pow-worker.js";

    // Past this, more threads buy almost nothing. Each evaluation streams through
    // 16 MiB of memory, so what limits a machine is how fast it can move memory rather
    // than how many cores it has. Measured in Chrome on a 16-core, 32-thread desktop
    // with dual-channel memory, in evaluations a second: 4 workers manage about 335,
    // 8 about 590, 12 about 660, 16 about 630, and 32 about 550. Eight gets nine
    // tenths of the best this machine can do while leaving most of it idle, and bounds
    // the solver's memory at 8 x 17 MiB.
    const MAX_WORKERS = 8;

    const form = document.getElementById("crackform");
    const hashes = form.elements["hashes"];
    const challengeField = form.elements["pow-challenge"];
    const noncesField = form.elements["pow-nonces"];
    const button = document.getElementById("submitbutton");
    const status = document.getElementById("powstatus");

    // The compiled solver, kept so a second submission does not download it again.
    let solverModule = null;
    let busy = false;

    function show(message, isError) {
        status.textContent = message;
        status.className = isError ? "powstatus error" : "powstatus";
    }

    // What the proof of work cannot be computed without, if this browser lacks it.
    // WebAssembly is switched off by some hardened configurations -- Tor Browser's
    // "Safer" level and iOS Lockdown Mode among them -- and those visitors should be
    // told that plainly, once, rather than invited to "try again" at something that
    // can never work.
    function missingFeature() {
        if (typeof WebAssembly !== "object" || typeof WebAssembly.compile !== "function") {
            return "WebAssembly";
        }
        if (typeof Worker !== "function") {
            return "web workers";
        }
        return null;
    }

    function reset() {
        busy = false;
        button.disabled = false;
        challengeField.value = "";
        noncesField.value = "";
        show("", false);
    }

    async function fetchOk(url, cache) {
        const response = await fetch(url, { cache: cache });
        if (!response.ok) {
            throw new Error(url + " answered " + response.status);
        }
        return response;
    }

    async function fetchChallenge() {
        // Never from a cache: a challenge works once.
        return (await fetchOk(CHALLENGE_URL, "no-store")).json();
    }

    async function loadSolver() {
        if (solverModule === null) {
            const bytes = await (await fetchOk(SOLVER_URL, "default")).arrayBuffer();
            solverModule = await WebAssembly.compile(bytes);
        }
        return solverModule;
    }

    function hexToBytes(hex) {
        const bytes = new Uint8Array(hex.length / 2);
        for (let index = 0; index < bytes.length; index++) {
            bytes[index] = parseInt(hex.substr(index * 2, 2), 16);
        }
        return bytes;
    }

    function workerCount() {
        // One per logical core, up to the cap. Some browsers do not report a core
        // count; four threads is a guess that is useful on anything and excessive on
        // nothing.
        return Math.min(navigator.hardwareConcurrency || 4, MAX_WORKERS);
    }

    async function solveAndSubmit() {
        show("Preparing proof of work…", false);
        const loaded = await Promise.all([fetchChallenge(), loadSolver()]);
        const challenge = loaded[0];
        const module = loaded[1];

        show("Computing proof of work… 0 of " + challenge.solutions, false);
        const solved = await solveProofOfWork({
            module: module,
            challengeId: hexToBytes(challenge.id),
            difficulty: challenge.difficulty,
            solutionsRequired: challenge.solutions,
            workerCount: workerCount(),
            createWorker: function () {
                return new Worker(WORKER_URL);
            },
            onProgress: function (found) {
                show("Computing proof of work… " + found + " of " + challenge.solutions, false);
            },
        });

        // For calibrating the server's difficulty (DIFFICULTY in src/libs/pow.rs): the
        // rate is what this machine manages, so the difficulty for a target time is
        // the rate multiplied by that time.
        console.log(
            "Proof of work: " + solved.evaluations + " evaluations in " +
            Math.round(solved.milliseconds) + " ms on " + workerCount() + " workers (" +
            Math.round(solved.evaluations * 1000 / solved.milliseconds) + " evaluations/s)"
        );

        challengeField.value = challenge.challenge;
        noncesField.value = solved.nonces.join(",");
        show("Submitting…", false);
        // submit() does not fire the submit event, so this goes to the server rather
        // than back into the handler below.
        form.submit();
    }

    const missing = missingFeature();
    if (missing !== null) {
        // The button stays as the markup has it: disabled.
        show(
            "This browser has " + missing + " turned off, or does not support it. " +
            "Submitting hashes needs it: your browser does a short computation in " +
            "place of a captcha.",
            true
        );
        return;
    }

    form.addEventListener("submit", function (event) {
        // Always handled here: the only submission that reaches the server is the
        // form.submit() above, made once the proof of work is in the form.
        event.preventDefault();
        if (busy) {
            return;
        }
        if (hashes.value.trim() === "") {
            show("Enter at least one hash.", true);
            return;
        }

        busy = true;
        button.disabled = true;
        solveAndSubmit().catch(function (error) {
            reset();
            show("Proof of work failed (" + error.message + "). Please try again.", true);
        });
    });

    // A page restored from the back/forward cache comes back exactly as it was left:
    // button disabled, mid-submission, holding a proof of work that has been spent.
    window.addEventListener("pageshow", function (event) {
        if (event.persisted) {
            reset();
        }
    });

    // The button is disabled in the markup and enabled here, so that without
    // JavaScript it is visibly unusable rather than a button that produces an error.
    reset();
})();
