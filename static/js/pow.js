// Solves a proof-of-work challenge by running static/js/pow-worker.js on several
// threads at once. No DOM in here: static/js/crackform.js supplies the workers and shows
// the progress, and dev/pow-node.mjs drives this same file under Node for the tests.
"use strict";

// Find `solutionsRequired` distinct nonces that solve the challenge.
//
//   module             compiled static/wasm/pow.wasm (a WebAssembly.Module)
//   challengeId        the challenge's 16-byte id, as a Uint8Array
//   difficulty         average evaluations per solution, from the challenge
//   solutionsRequired  how many nonces the server wants
//   workerCount        how many threads to search on
//   createWorker       makes one worker running pow-worker.js
//   onProgress         called with the number of solutions found so far
//
// Resolves to { nonces, evaluations, milliseconds }, the nonces in increasing order,
// which is the order the server requires. Rejects if any worker fails: a worker only
// fails on a bug or a browser that cannot run the solver, and carrying on with the
// rest would hide either.
function solveProofOfWork(options) {
    return new Promise(function (resolve, reject) {
        const started = performance.now();
        const workers = [];
        const nonces = [];
        let evaluations = 0;
        let finished = false;

        function finish(settle) {
            finished = true;
            workers.forEach(function (worker) {
                worker.terminate();
            });
            settle();
        }

        function fail(message) {
            if (!finished) {
                finish(function () {
                    reject(new Error("proof-of-work worker failed: " + message));
                });
            }
        }

        function onMessage(event) {
            // Workers keep reporting until they are terminated, and a message already
            // in flight when that happens still arrives.
            if (finished) {
                return;
            }
            evaluations += event.data.evaluations;
            if (event.data.nonce === null) {
                return;
            }

            nonces.push(event.data.nonce);
            options.onProgress(nonces.length);
            if (nonces.length === options.solutionsRequired) {
                finish(function () {
                    resolve({
                        nonces: nonces.sort(function (a, b) {
                            return a - b;
                        }),
                        evaluations: evaluations,
                        milliseconds: performance.now() - started,
                    });
                });
            }
        }

        try {
            for (let workerIndex = 0; workerIndex < options.workerCount; workerIndex++) {
                const worker = options.createWorker();
                workers.push(worker);
                worker.onmessage = onMessage;
                worker.onerror = function (event) {
                    // An exception thrown in the worker arrives with its message. A
                    // worker whose script could not be fetched arrives as a bare event
                    // with none.
                    fail(event.message || "the worker script could not be loaded");
                };
                worker.postMessage({
                    module: options.module,
                    challengeId: options.challengeId,
                    difficulty: options.difficulty,
                    workerIndex: workerIndex,
                });
            }
        } catch (error) {
            fail(error.message);
        }
    });
}
