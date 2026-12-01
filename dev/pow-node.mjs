// Runs the browser's proof-of-work solver under Node.
//
// The files executed are the ones the site serves -- static/js/pow.js,
// static/js/pow-worker.js and static/wasm/pow.wasm -- loaded unmodified. Only the two
// things a browser provides and Node does not are supplied here: a `Worker` that runs a
// script from a URL, and the worker-side globals `self` and `postMessage`.
//
//   node dev/pow-node.mjs solve <id-hex> <difficulty> <solutions> <workers>
//       Solve one challenge and print the nonces, comma separated, as the form sends
//       them. `cargo test` uses this to check that what the browser code produces is
//       what the server accepts.
//
//   node dev/pow-node.mjs benchmark <workers> <evaluations>
//       Measure evaluations per second, for choosing the server's difficulty
//       (DIFFICULTY in src/libs/pow.rs): the difficulty
//       for a target solve time is the rate multiplied by that time in seconds.
//
//   node dev/pow-node.mjs submit <challenge-json>
//       Run the page's own script, static/js/crackform.js, against a stand-in for the form:
//       press the button, let it fetch the given challenge and solve it, and print the
//       two hidden fields it filled in before submitting -- the challenge on the first
//       line and the nonces on the second.
//
//   node dev/pow-node.mjs check-page
//       Run static/js/crackform.js through everything else it has to handle -- an empty
//       form, a server that will not issue a challenge, a second press mid-solve, a
//       worker that fails, a page restored from the back/forward cache -- and exit
//       non-zero on the first thing it gets wrong.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createContext, runInContext, runInThisContext } from "node:vm";
import { Worker } from "node:worker_threads";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const workerScript = join(repoRoot, "static/js/pow-worker.js");

// What runs inside each Node worker thread: make it look like a Web Worker's global
// scope, then evaluate the real worker script in it.
const WORKER_BOOTSTRAP = `
    const { parentPort, workerData } = require("node:worker_threads");
    globalThis.self = globalThis;
    globalThis.postMessage = (message) => parentPort.postMessage(message);
    require("node:vm").runInThisContext(
        require("node:fs").readFileSync(workerData.script, "utf8"),
        { filename: workerData.script }
    );
    parentPort.on("message", (data) => globalThis.onmessage({ data }));
`;

// A Node worker thread behind the part of the Web Worker interface pow.js uses.
function createWorker() {
    const thread = new Worker(WORKER_BOOTSTRAP, { eval: true, workerData: { script: workerScript } });
    const worker = {
        onmessage: null,
        onerror: null,
        postMessage: (message) => thread.postMessage(message),
        terminate: () => thread.terminate(),
    };
    thread.on("message", (data) => worker.onmessage({ data }));
    thread.on("error", (error) => worker.onerror({ message: error.message }));
    return worker;
}

function hexToBytes(hex) {
    if (!/^([0-9a-f]{2})+$/.test(hex)) {
        throw new Error(`not lowercase hex: ${hex}`);
    }
    return Uint8Array.from(hex.match(/../g), (pair) => parseInt(pair, 16));
}

function wholeNumber(text, name) {
    if (!/^[0-9]+$/.test(text ?? "")) {
        throw new Error(`${name} must be a whole number, got ${text}`);
    }
    return Number(text);
}

// pow.js is a classic script that declares one global function, exactly as it does in
// a page.
runInThisContext(readFileSync(join(repoRoot, "static/js/pow.js"), "utf8"), {
    filename: "static/js/pow.js",
});

function solve(challengeId, difficulty, solutionsRequired, workerCount) {
    return solveProofOfWork({
        module: new WebAssembly.Module(readFileSync(join(repoRoot, "static/wasm/pow.wasm"))),
        challengeId,
        difficulty,
        solutionsRequired,
        workerCount,
        createWorker,
        onProgress: () => {},
    });
}

// ===== A stand-in for the home page =====
//
// crackform.js touches very little of a browser: three elements by id, the form's fields,
// two event listeners, fetch, Worker, and navigator.hardwareConcurrency. This provides
// exactly those, records what the script does with them, and runs the real pow.js and
// crackform.js inside it.

const solverBytes = readFileSync(join(repoRoot, "static/wasm/pow.wasm"));

function response(status, body) {
    return {
        ok: status >= 200 && status < 300,
        status,
        json: async () => JSON.parse(body),
        arrayBuffer: async () => body.buffer.slice(body.byteOffset, body.byteOffset + body.byteLength),
    };
}

// Load the page with `hashes` in the box. `challengeResponse` is what GET
// /pow/challenge answers; `makeWorker` is what `new Worker(url)` constructs; `cores`
// is what the browser reports as navigator.hardwareConcurrency, and null stands for a
// browser that does not report one; `without` names browser features to take away.
function loadPage({ hashes, challengeResponse, makeWorker = createWorker, cores = 3, without = [] }) {
    const page = {
        fetched: [],
        workersStarted: 0,
        submissions: [],
        statuses: [],
        button: { disabled: true },
        fields: {
            hashes: { value: hashes },
            "pow-challenge": { value: "" },
            "pow-nonces": { value: "" },
        },
        listeners: { form: {}, window: {} },
        // Resolves the next time the script submits the form or reports an error.
        settled: null,
    };
    let settle;
    const rearm = () => {
        page.settled = new Promise((resolve) => {
            settle = resolve;
        });
    };
    rearm();
    page.rearm = rearm;

    const status = {
        className: "",
        get textContent() {
            return page.statuses[page.statuses.length - 1].text;
        },
        set textContent(text) {
            page.statuses.push({ text, className: null });
        },
    };
    // crackform.js sets the text and then the class; record the class against that text.
    Object.defineProperty(status, "className", {
        get: () => page.statuses[page.statuses.length - 1].className,
        set: (className) => {
            const latest = page.statuses[page.statuses.length - 1];
            latest.className = className;
            if (className === "powstatus error") {
                settle("error");
            }
        },
    });

    const form = {
        elements: page.fields,
        addEventListener: (type, listener) => {
            page.listeners.form[type] = listener;
        },
        submit: () => {
            page.submissions.push({
                challenge: page.fields["pow-challenge"].value,
                nonces: page.fields["pow-nonces"].value,
            });
            settle("submitted");
        },
    };
    const elements = { crackform: form, submitbutton: page.button, powstatus: status };

    const context = createContext({
        document: {
            getElementById: (id) => {
                assert.ok(id in elements, `crackform.js looked up an element the page does not have: ${id}`);
                return elements[id];
            },
        },
        window: {
            addEventListener: (type, listener) => {
                page.listeners.window[type] = listener;
            },
        },
        navigator: cores === null ? {} : { hardwareConcurrency: cores },
        fetch: async (url, options) => {
            page.fetched.push({ url, cache: options.cache });
            if (url === "/pow/challenge") {
                return challengeResponse();
            }
            if (url === "/wasm/pow.wasm") {
                return response(200, solverBytes);
            }
            return response(404, "");
        },
        Worker: function (url) {
            assert.equal(url, "/js/pow-worker.js");
            page.workersStarted += 1;
            return makeWorker();
        },
        performance,
        console: { log: () => {} },
    });
    for (const feature of without) {
        // WebAssembly is built into every context, and Worker was put there above.
        runInContext(`delete globalThis.${feature}`, context);
    }
    for (const script of ["static/js/pow.js", "static/js/crackform.js"]) {
        runInContext(readFileSync(join(repoRoot, script), "utf8"), context, { filename: script });
    }

    // Press the button: dispatch a submit event and report whether the script let the
    // browser's own submission go ahead.
    page.pressSubmit = () => {
        let defaultPrevented = false;
        page.listeners.form.submit({
            preventDefault: () => {
                defaultPrevented = true;
            },
        });
        return defaultPrevented;
    };
    page.latestStatus = () => page.statuses[page.statuses.length - 1];
    return page;
}

// A genuine challenge for the scenarios that solve one. Difficulty 1, so every nonce
// passes and a solve is four evaluations.
const EASY_CHALLENGE = JSON.stringify({
    challenge: "1800000000.000102030405060708090a0b0c0d0e0f.aa",
    id: "000102030405060708090a0b0c0d0e0f",
    difficulty: 1,
    solutions: 4,
});

function assertWellFormedNonces(text) {
    const nonces = text.split(",").map(Number);
    assert.equal(nonces.length, 4, `four nonces, got ${text}`);
    assert.match(text, /^[0-9]+(,[0-9]+){3}$/);
    for (let index = 1; index < nonces.length; index++) {
        assert.ok(nonces[index - 1] < nonces[index], `nonces must be strictly increasing: ${text}`);
    }
}

async function checkPage() {
    // The button is disabled in the markup; loading the script is what enables it.
    {
        const page = loadPage({ hashes: "", challengeResponse: () => response(200, EASY_CHALLENGE) });
        assert.equal(page.button.disabled, false, "the script must enable the button");
        assert.deepEqual(page.fetched, [], "nothing may be fetched before the button is pressed");
        assert.equal(page.workersStarted, 0, "nothing may be computed before the button is pressed");
    }

    // An empty box: nothing is fetched, nothing is solved, nothing is submitted.
    for (const hashes of ["", "   \n\t "]) {
        const page = loadPage({ hashes, challengeResponse: () => response(200, EASY_CHALLENGE) });
        assert.equal(page.pressSubmit(), true, "the browser's own submission is always prevented");
        assert.deepEqual(page.latestStatus(), { text: "Enter at least one hash.", className: "powstatus error" });
        assert.deepEqual(page.fetched, []);
        assert.equal(page.workersStarted, 0);
        assert.deepEqual(page.submissions, []);
        assert.equal(page.button.disabled, false);
    }

    // The working path, and a second press while the first is still solving.
    {
        const page = loadPage({ hashes: "5f4dcc3b5aa765d61d8327deb882cf99", challengeResponse: () => response(200, EASY_CHALLENGE) });
        assert.equal(page.pressSubmit(), true);
        assert.equal(page.button.disabled, true, "the button is disabled while solving");
        assert.equal(page.pressSubmit(), true);
        assert.equal(await page.settled, "submitted");

        assert.deepEqual(page.fetched, [
            { url: "/pow/challenge", cache: "no-store" },
            { url: "/wasm/pow.wasm", cache: "default" },
        ], "a second press must not start a second solve");
        assert.equal(page.workersStarted, 3, "one worker per reported core");
        assert.equal(page.submissions.length, 1);
        assert.equal(page.submissions[0].challenge, "1800000000.000102030405060708090a0b0c0d0e0f.aa");
        assertWellFormedNonces(page.submissions[0].nonces);
        assert.deepEqual(page.latestStatus(), { text: "Submitting\u2026", className: "powstatus" });
        assert.deepEqual(page.statuses.slice(0, 3), [
            { text: "", className: "powstatus" },
            { text: "Preparing proof of work\u2026", className: "powstatus" },
            { text: "Computing proof of work\u2026 0 of 4", className: "powstatus" },
        ]);
        assert.ok(
            page.statuses.some((status) => status.text === "Computing proof of work\u2026 4 of 4"),
            "progress must reach 4 of 4",
        );
        assert.equal(page.button.disabled, true, "the button stays disabled once submitted");

        // The browser restores this page from its back/forward cache exactly as it was
        // left. It must come back usable, and without the spent proof of work.
        page.listeners.window.pageshow({ persisted: false });
        assert.equal(page.button.disabled, true, "an ordinary pageshow changes nothing");
        page.listeners.window.pageshow({ persisted: true });
        assert.equal(page.button.disabled, false);
        assert.equal(page.fields["pow-challenge"].value, "");
        assert.equal(page.fields["pow-nonces"].value, "");
        assert.deepEqual(page.latestStatus(), { text: "", className: "powstatus" });

        // And pressing again solves a fresh challenge, reusing the compiled solver.
        page.rearm();
        page.pressSubmit();
        assert.equal(await page.settled, "submitted");
        assert.equal(page.submissions.length, 2);
        assert.deepEqual(page.fetched.slice(2), [{ url: "/pow/challenge", cache: "no-store" }]);
    }

    // The number of workers follows the core count up to a cap of eight, past which
    // more threads were measured to solve no faster; a browser that reports no core
    // count gets four.
    for (const [cores, expectedWorkers] of [[1, 1], [8, 8], [9, 8], [32, 8], [null, 4]]) {
        const page = loadPage({ hashes: "abc", cores, challengeResponse: () => response(200, EASY_CHALLENGE) });
        page.pressSubmit();
        assert.equal(await page.settled, "submitted");
        assert.equal(page.workersStarted, expectedWorkers, `${cores} cores`);
        assertWellFormedNonces(page.submissions[0].nonces);
    }

    // The server will not issue a challenge: say so, and leave the form usable.
    {
        const page = loadPage({ hashes: "abc", challengeResponse: () => response(503, "") });
        page.pressSubmit();
        assert.equal(await page.settled, "error");
        assert.deepEqual(page.latestStatus(), {
            text: "Proof of work failed (/pow/challenge answered 503). Please try again.",
            className: "powstatus error",
        });
        assert.deepEqual(page.submissions, []);
        assert.equal(page.button.disabled, false);
        assert.equal(page.fields["pow-challenge"].value, "");
        assert.equal(page.fields["pow-nonces"].value, "");
        assert.equal(page.workersStarted, 0);

        // The failure is not sticky: the next press tries again.
        page.rearm();
        page.pressSubmit();
        assert.equal(await page.settled, "error");
        assert.equal(page.fetched.filter((request) => request.url === "/pow/challenge").length, 2);
    }

    // A worker fails. The real worker does, given a challenge id of the wrong length.
    {
        const badChallenge = JSON.stringify({ challenge: "1.00.aa", id: "00", difficulty: 1, solutions: 4 });
        const page = loadPage({ hashes: "abc", challengeResponse: () => response(200, badChallenge) });
        page.pressSubmit();
        assert.equal(await page.settled, "error");
        assert.deepEqual(page.latestStatus(), {
            text: "Proof of work failed (proof-of-work worker failed: a challenge id must be 16 bytes, got 1). Please try again.",
            className: "powstatus error",
        });
        assert.deepEqual(page.submissions, []);
        assert.equal(page.button.disabled, false);
    }

    // A browser with WebAssembly or workers switched off cannot ever do the proof of
    // work. It is told so once, specifically, and is not offered a button that can
    // only fail: the button stays disabled and nothing listens for a submission.
    for (const [feature, named] of [["WebAssembly", "WebAssembly"], ["Worker", "web workers"]]) {
        const page = loadPage({ hashes: "abc", without: [feature], challengeResponse: () => response(200, EASY_CHALLENGE) });
        assert.deepEqual(page.latestStatus(), {
            text: `This browser has ${named} turned off, or does not support it. Submitting hashes needs it: your browser does a short computation in place of a captcha.`,
            className: "powstatus error",
        });
        assert.equal(page.button.disabled, true, `${feature}: the button must stay disabled`);
        assert.equal(page.listeners.form.submit, undefined, `${feature}: nothing may handle a submission`);
        assert.deepEqual(page.fetched, []);
    }

    // A worker whose script cannot be fetched fails with an event that carries no
    // message; the page must still say something meaningful.
    {
        const page = loadPage({
            hashes: "abc",
            challengeResponse: () => response(200, EASY_CHALLENGE),
            makeWorker: () => {
                const worker = { onmessage: null, onerror: null, terminate: () => {} };
                worker.postMessage = () => setTimeout(() => worker.onerror({}), 0);
                return worker;
            },
        });
        page.pressSubmit();
        assert.equal(await page.settled, "error");
        assert.deepEqual(page.latestStatus(), {
            text: "Proof of work failed (proof-of-work worker failed: the worker script could not be loaded). Please try again.",
            className: "powstatus error",
        });
        assert.deepEqual(page.submissions, []);
        assert.equal(page.button.disabled, false);
    }

    // A browser that cannot start workers at all.
    {
        const page = loadPage({
            hashes: "abc",
            challengeResponse: () => response(200, EASY_CHALLENGE),
            makeWorker: () => {
                throw new Error("workers are disabled");
            },
        });
        page.pressSubmit();
        assert.equal(await page.settled, "error");
        assert.deepEqual(page.latestStatus(), {
            text: "Proof of work failed (proof-of-work worker failed: workers are disabled). Please try again.",
            className: "powstatus error",
        });
        assert.deepEqual(page.submissions, []);
    }
}

const [command, ...args] = process.argv.slice(2);

if (command === "solve" && args.length === 4) {
    const solved = await solve(
        hexToBytes(args[0]),
        wholeNumber(args[1], "difficulty"),
        wholeNumber(args[2], "solutions"),
        wholeNumber(args[3], "workers"),
    );
    console.log(solved.nonces.join(","));
} else if (command === "benchmark" && args.length === 2) {
    const workers = wholeNumber(args[0], "workers");
    const evaluations = wholeNumber(args[1], "evaluations");
    // One solution at a difficulty equal to the evaluation budget takes that many
    // evaluations on average; the rate is measured from however many it really took.
    const solved = await solve(hexToBytes("000102030405060708090a0b0c0d0e0f"), evaluations, 1, workers);
    const rate = (solved.evaluations * 1000) / solved.milliseconds;
    console.log(
        `${solved.evaluations} evaluations in ${Math.round(solved.milliseconds)} ms ` +
        `on ${workers} workers: ${Math.round(rate)} evaluations/s`,
    );
} else if (command === "submit" && args.length === 1) {
    const page = loadPage({ hashes: "5f4dcc3b5aa765d61d8327deb882cf99", challengeResponse: () => response(200, args[0]) });
    page.pressSubmit();
    const outcome = await page.settled;
    if (outcome !== "submitted") {
        throw new Error(`the page did not submit: ${page.latestStatus().text}`);
    }
    console.log(page.submissions[0].challenge);
    console.log(page.submissions[0].nonces);
} else if (command === "check-page" && args.length === 0) {
    await checkPage();
    console.log("ok");
} else {
    console.error(
        "usage: node dev/pow-node.mjs solve <id-hex> <difficulty> <solutions> <workers>\n" +
        "       node dev/pow-node.mjs benchmark <workers> <evaluations>\n" +
        "       node dev/pow-node.mjs submit <challenge-json>\n" +
        "       node dev/pow-node.mjs check-page",
    );
    process.exit(2);
}
