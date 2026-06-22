const express = require("express");
const crypto = require("crypto");

const app = express();

app.use(express.json());

const MERCHANT_PUBLIC_KEY =
  process.env.MERCHANT_PUBLIC_KEY || "0oa70WuefiddqLjqlTlp";

const MERCHANT_PRIVATE_KEY =
  process.env.MERCHANT_PRIVATE_KEY || "m2vQxqNixqrEDcQ2heVr";

const PBKDF2_ITERATIONS = 100_000;
const KEY_LENGTH = 32;
const DIGEST = "sha256";
const ALGORITHM = "aes-256-cbc";

function encryptAesCbc(plaintext, privateKey) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.pbkdf2Sync(
    Buffer.from(privateKey, "utf8"),
    salt,
    100_000,
    48,
    "sha256"
  );
  const key = derived.subarray(0, 32);
  const iv = derived.subarray(32, 48);
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(Buffer.from(plaintext, "utf16le")),
    cipher.final(),
  ]);
  return Buffer.concat([salt, encrypted]).toString("base64");
}

function encryptParams(plaintext, merchantPrivateKey) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(16);

  const key = crypto.pbkdf2Sync(
    merchantPrivateKey,
    salt,
    PBKDF2_ITERATIONS,
    KEY_LENGTH,
    DIGEST
  );

  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

  const encrypted = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final()
  ]);

  return [
    salt.toString("base64"),
    iv.toString("base64"),
    encrypted.toString("base64")
  ].join(".");
}

app.post("/merchant/auth", (req, res) => {
  const uuid = crypto.randomUUID();
  const timestamp = new Date().toISOString();

  const language = req.query.lang || req.body?.language || "en";
  const paymentElementId = req.body?.paymentElementId || "pay-button";

  const plaintext =
    `UUID=${uuid}` +
    `&Timestamp=${timestamp}` +
    `&Language=${language}` +
    `&PaymentElementId=${paymentElementId}`;

const encryptedParams = encryptAesCbc(plaintext, MERCHANT_PRIVATE_KEY);
const signature = `${MERCHANT_PUBLIC_KEY}:${encryptedParams}`;

  return res.status(200).json({
    signature
  });
});

app.post("/merchant/auth/invalid", (req, res) => {
  const uuid = crypto.randomUUID();
  const timestamp = new Date().toISOString();

  const language = req.query.lang || req.body?.language || "en";
  const paymentElementId = req.body?.paymentElementId || "pay-button";

  const plaintext =
    `UUID=${uuid}` +
    `&Timestamp=${timestamp}` +
    `&Language=${language}` +
    `&PaymentElementId=${paymentElementId}`;

const encryptedParams = encryptAesCbc(plaintext, MERCHANT_PRIVATE_KEY);
const signature = `$"0oa70WuefiddqLjqlTlpp:${encryptedParams}`;

  return res.status(200).json({
    signature
  });
});

app.get("/health", (req, res) => {
  res.json({
    status: "ok"
  });
});

// Operator-return bridge page for the tpay mobile SDK.
//
// Operators redirect here at the end of the carrier-billing flow. This page
// hands control back to the SDK by 302'ing the browser to the SDK's custom
// scheme `tpaysdk://operator-return`, preserving the entire query string and
// fragment so the SDK gets the operator's status/txId/etc. verbatim.
//
// Eventually deployed at https://sdk.tpay.me/mobile/operator-return — this
// Vercel route is the staging stand-in while that production page is built.
app.get("/mobile/operator-return", (req, res) => {
  res.set("Content-Type", "text/html; charset=utf-8");
  res.set("Cache-Control", "no-store");
  res.send(
`<!doctype html>
<meta charset="utf-8">
<title>Returning to app…</title>
<script>
  // 302 via JS so the original query string is preserved verbatim.
  location.replace("tpaysdk://operator-return" + location.search + location.hash);
</script>
<noscript>
  <meta http-equiv="refresh" content="0; url=tpaysdk://operator-return">
  <p>Open the app to continue.</p>
</noscript>
`
  );
});

// Operator-submit bridge page for the tpay mobile SDK.
//
// Replaces the SDK-internal 127.0.0.1 loopback HTTP server that previously
// hosted the auto-submitting form. The SDK now opens
//   https://sdk.tpay.me/mobile/operator-submit#p=<base64url-json>
// in ASWebAuthenticationSession / Chrome Custom Tabs. The URL FRAGMENT is
// never sent to this server (RFC 3986) — it exists only inside the browser
// process. This page decodes the payload, builds an HTML form, and auto-
// submits it to the operator.
//
// User-visible URL bar is "sdk.tpay.me/mobile/operator-submit" instead of
// "127.0.0.1:<random-port>" — same security envelope as the loopback page,
// minus residual-risk B4 (loopback readable by other apps on the device).
//
// Note: this page accepts any http(s) submission URL by design. The trust
// boundary is the /start backend response (which is the source of the
// submissionUrl) — not this page. If a future threat model wants to close
// the "open form-submitter" risk under sdk.tpay.me, swap in a signed
// payload or a backend-issued allowlist.
//
// Eventually deployed at https://sdk.tpay.me/mobile/operator-submit — this
// Vercel route is the staging stand-in while that production page is built.
app.get("/mobile/operator-submit", (req, res) => {
  res.set("Content-Type", "text/html; charset=utf-8");
  res.set("Cache-Control", "no-store");
  res.send(
`<!doctype html>
<meta charset="utf-8">
<title>Continuing to operator…</title>
<body>
<noscript><p>JavaScript is required to continue.</p></noscript>
<script>
(function () {
  function fail(msg) {
    document.body.textContent = msg;
  }

  // Payload lives in the fragment: #p=<base64url-json>
  // Fragments are not sent to the server, so the operator signature / msisdn
  // never hit our access logs.
  var hash = location.hash.replace(/^#/, "");
  if (!hash) { fail("Missing payload."); return; }

  var params = new URLSearchParams(hash);
  var b64 = params.get("p");
  if (!b64) { fail("Missing payload parameter."); return; }

  // base64url -> base64
  b64 = b64.replace(/-/g, "+").replace(/_/g, "/");
  while (b64.length % 4) { b64 += "="; }

  var payload;
  try {
    var json = decodeURIComponent(escape(atob(b64)));
    payload = JSON.parse(json);
  } catch (e) {
    fail("Malformed payload."); return;
  }

  var submissionUrl = payload && payload.submissionUrl;
  var formFields = payload && payload.formFields;
  if (typeof submissionUrl !== "string" || !formFields || typeof formFields !== "object") {
    fail("Invalid payload shape."); return;
  }

  var parsed;
  try { parsed = new URL(submissionUrl); }
  catch (e) { fail("Invalid submission URL."); return; }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    fail("Unsupported submission scheme."); return;
  }

  // Build and submit the form. Use value assignment (not innerHTML) so
  // operator-controlled strings cannot break out of the attribute context.
  var form = document.createElement("form");
  form.method = "POST";
  form.action = submissionUrl;
  form.enctype = "application/x-www-form-urlencoded";

  Object.keys(formFields).forEach(function (name) {
    var value = formFields[name];
    if (typeof value !== "string") return;
    var input = document.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = value;
    form.appendChild(input);
  });

  document.body.appendChild(form);
  form.submit();
})();
</script>
</body>
`
  );
});

module.exports = app;
