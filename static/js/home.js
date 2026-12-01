// LEGACY -- NOT USED BY THE CURRENT PAGE. The cracking form's script is now
// /js/crackform.js, and the reCAPTCHA this file served is gone.
//
// This file is kept, unchanged below, for exactly one reason: a deploy replaces the
// files under static/ the moment the checkout is updated, minutes before the new server
// is built and started. Until then the old server is still rendering the reCAPTCHA page,
// which loads this URL and cannot enable its submit button without it. Deleting it in
// the same change that removes reCAPTCHA would leave the form dead for that window, and
// for good if the build failed.
//
// Delete this file once the proof-of-work build is live.

// Enables the submit button once the reCAPTCHA checkbox is solved, and disables it
// again when the token expires. Google's api.js calls these by name, wired up through
// the data-callback / data-expired-callback attributes on the widget.
//
// This lives in a file rather than inline in home.html so the Content-Security-Policy
// can allow scripts with `script-src 'self'` and no `'unsafe-inline'`. Inlining it again
// would silently stop it running: the button would never enable and nobody could submit
// a hash.
function onRecaptchaChecked() {
    document.getElementById("submitbutton").disabled = false;
}

function onRecaptchaExpired() {
    document.getElementById("submitbutton").disabled = true;
}
