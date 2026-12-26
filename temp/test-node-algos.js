"use strict";
const crypto = require("crypto");
const fs = require("fs");
// ---- 独立风格 MD5（标准 F/G/H/I 轮 + sin 常数表，与页面 pajhome blks 风格不同源）----
function md5HexOfBytes(bytes) {
  const S = [7,12,17,22,5,9,14,20,4,11,16,23,6,10,15,21];
  const K = new Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) >>> 0;
  const bitLenHi = Math.floor(bytes.length / 536870912);
  const bitLenLo = (bytes.length << 3) >>> 0;
  const paddedLen = (((bytes.length + 8) >> 6) + 1) << 6;
  const msg = new Uint8Array(paddedLen);
  msg.set(bytes);
  msg[bytes.length] = 0x80;
  const dv = new DataView(msg.buffer);
  dv.setUint32(paddedLen - 8, bitLenLo, true);
  dv.setUint32(paddedLen - 4, bitLenHi, true);
  const rotl = (x, c) => ((x << c) | (x >>> (32 - c))) >>> 0;
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  for (let off = 0; off < paddedLen; off += 64) {
    const M = [];
    for (let i = 0; i < 16; i++) M.push(dv.getUint32(off + i * 4, true));
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      const shift = S[(i >> 4) * 4 + (i & 3)];
      F = (F + A + K[i] + M[g]) >>> 0;
      A = D; D = C; C = B;
      B = (B + rotl(F, shift)) >>> 0;
    }
    a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
  }
  const out = new Uint8Array(16);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, a0, true); odv.setUint32(4, b0, true); odv.setUint32(8, c0, true); odv.setUint32(12, d0, true);
  return Buffer.from(out).toString("hex");
}
const te = new TextEncoder();
// 已知向量
const t1 = md5HexOfBytes(te.encode("abc"));
const t2 = md5HexOfBytes(te.encode(""));
console.log("md5(abc) =", t1, t1 === "900150983cd24fb0d6963f7d28e17f72" ? "PASS" : "FAIL");
console.log('md5("")  =', t2, t2 === "d41d8cd98f00b204e9800998ecf8427e" ? "PASS" : "FAIL");
// 固定输入应得 f1e2f337c457392f9dcbb168cd08b139
const input = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const t3 = md5HexOfBytes(te.encode(input.dataJson + input.requestId + input.timestamp));
console.log("md5(sign输入) =", t3, t3 === "f1e2f337c457392f9dcbb168cd08b139" ? "PASS" : "FAIL");
// node webcrypto AES-CBC 解密路径（沙箱 subtle 同为 webcrypto）
(async () => {
  const key = await crypto.subtle.importKey("raw", Buffer.from(input.aesKeyUtf8, "utf8"), { name: "AES-CBC" }, false, ["decrypt"]);
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv: Buffer.from(input.aesIvUtf8, "utf8") }, key, Buffer.from(input.aesCiphertextB64, "base64")));
  const sha = crypto.createHash("sha256").update(plain).digest("hex");
  console.log("subtle aes len =", plain.length, "sha256 =", sha, sha === "245ece8c8ea487be96ffc1cf345350aa73bdddbdd4e867603ae5507921fdfc3f" ? "PASS" : "FAIL");
})();