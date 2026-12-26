"use strict";
const crypto = require("crypto");
const PUB = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvxXa98E1uWXnBzXkS2yHUfnBM6n3PCwLdfIox03T91joBvjtoDqiQ5x3tTOfpHs3LtiqMMEafls6b0YWtgB1dse1W5m+FpeusVkCOkQxB4SZDH6tuerIknnmB/Hsq5wgEkIvO5Pff9biig6AyoAkdWpSek/1/B7zYIepYY0lxKQIDAQAB";
const r = {};
// A. MD5 同输入
const md5In = '{"limit":"20","page":"3"}' + "0123456789abcdef0123456789abcdef" + "1798218384000";
r.md5InputLen = Buffer.byteLength(md5In, "utf8");
r.md5 = crypto.createHash("md5").update(md5In, "utf8").digest("hex");
// B. SHA-256 同输入（真实挑战 salt+nonce）
r.sha256 = crypto.createHash("sha256").update("c04fc587e9a60cdf" + "25772", "utf8").digest("hex");
// D. RSA 同一固定 EM 的模幂（128 字节: 0002 + AB*100 + 00 + 25 字节明文）
const msg = Buffer.from('{"limit":"20","page":"3"}', "utf8");
const em = Buffer.concat([Buffer.from("0002AB" + "AB".repeat(100) + "00", "hex".slice(0,0) || "hex"), msg]);
const emFixed = Buffer.concat([Buffer.from("0002", "hex"), Buffer.alloc(100, 0xAB), Buffer.from("00", "hex"), msg]);
const keyObj = crypto.createPublicKey({ key: Buffer.from(PUB, "base64"), format: "der", type: "spki" });
const sig = crypto.publicEncrypt({ key: keyObj, padding: crypto.constants.RSA_NO_PADDING }, emFixed);
r.emLenBytes = emFixed.length;
r.msgLen = msg.length;
r.rsaHex = sig.toString("hex");
// 附: n 的前 20 字节 hex 用于公钥一致性核对
const nBuf = Buffer.from(PUB, "base64");
r.nHead = nBuf.slice(nBuf.length - 128, nBuf.length - 128 + 20).toString("hex");
process.stdout.write(JSON.stringify(r) + "\n");