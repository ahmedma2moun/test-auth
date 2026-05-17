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

module.exports = app;
