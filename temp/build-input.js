"use strict";
const crypto = require("crypto");
const fs = require("fs");
const PUB = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvxXa98E1uWXnBzXkS2yHUfnBM6n3PCwLdfIox03T91joBvjtoDqiQ5x3tTOfpHs3LtiqMMEafls6b0YWtgB1dse1W5m+FpeusVkCOkQxB4SZDH6tuerIknnmB/Hsq5wgEkIvO5Pff9biig6AyoAkdWpSek/1/B7zYIepYY0lxKQIDAQAB";
const jwk = crypto.createPublicKey({ key: Buffer.from(PUB, "base64"), format: "der", type: "spki" }).export({ format: "jwk" });
const nHex = Buffer.from(jwk.n, "base64url").toString("hex");
const eHex = Buffer.from(jwk.e, "base64url").toString("hex");
const input = {
  dataJson: '{"limit":"20","page":"3"}',
  requestId: "0123456789abcdef0123456789abcdef",
  timestamp: "1798218384000",
  aesKeyUtf8: "C8EB5514AF5ADDB94B2207B08C66601C",
  aesIvUtf8: "55DD79C6F04E1A67",
  aesCiphertextB64: fs.readFileSync(process.argv[2], "utf8").trim(),
  powSalt: "c04fc587e9a60cdf",
  powTargetHex: "e452",
  powNonce: 25772,
  rsaModulusHex: nHex,
  rsaExponentHex: eHex
};
fs.writeFileSync(process.argv[3], JSON.stringify(input, null, 2), "utf8");
console.log("n bits:", nHex.length * 4, " nHead:", nHex.slice(0, 40), " e:", eHex, " ctLen:", input.aesCiphertextB64.length);