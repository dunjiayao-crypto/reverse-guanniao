async ({ input, fixed }) => {
  // browser-adapter — birdreport.cn 固定环境对照（在 CDP isolated world 内纯计算）
  // MD5: 忠实移植目标页面 https://www.birdreport.cn/assets/js/md5.js（pajhome RFC1321 实现，变量局部化）
  const hexChr = '0123456789abcdef';
  const addMd = (x, y) => { const lsw = (x & 0xFFFF) + (y & 0xFFFF); const msw = (x >> 16) + (y >> 16) + (lsw >> 16); return (msw << 16) | (lsw & 0xFFFF); };
  const rol = (num, cnt) => (num << cnt) | (num >>> (32 - cnt));
  const cmn = (q, a, b, x, s, t) => addMd(rol(addMd(addMd(a, q), addMd(x, t)), s), b);
  const ff = (a, b, c, d, x, s, t) => cmn((b & c) | (~b & d), a, b, x, s, t);
  const gg = (a, b, c, d, x, s, t) => cmn((b & d) | (c & ~d), a, b, x, s, t);
  const hh = (a, b, c, d, x, s, t) => cmn(b ^ c ^ d, a, b, x, s, t);
  const ii = (a, b, c, d, x, s, t) => cmn(c ^ (b | ~d), a, b, x, s, t);
  const rhex = (num) => { let str = ''; for (let j = 0; j <= 3; j++) str += hexChr.charAt((num >> (j * 8 + 4)) & 0x0F) + hexChr.charAt((num >> (j * 8)) & 0x0F); return str; };
  const str2blks = (str) => {
    const nblk = ((str.length + 8) >> 6) + 1;
    const blks = new Array(nblk * 16).fill(0);
    let i;
    for (i = 0; i < str.length; i++) blks[i >> 2] |= str.charCodeAt(i) << ((i % 4) * 8);
    blks[i >> 2] |= 0x80 << ((i % 4) * 8);
    blks[nblk * 16 - 2] = str.length * 8;
    return blks;
  };
  const calcMD5 = (str) => {
    const x = str2blks(str);
    let a = 1732584193, b = -271733879, c = -1732584194, d = 271733878;
    for (let i = 0; i < x.length; i += 16) {
      const olda = a, oldb = b, oldc = c, oldd = d;
      a = ff(a, b, c, d, x[i+ 0], 7 , -680876936);
      d = ff(d, a, b, c, x[i+ 1], 12, -389564586);
      c = ff(c, d, a, b, x[i+ 2], 17,  606105819);
      b = ff(b, c, d, a, x[i+ 3], 22, -1044525330);
      a = ff(a, b, c, d, x[i+ 4], 7 , -176418897);
      d = ff(d, a, b, c, x[i+ 5], 12,  1200080426);
      c = ff(c, d, a, b, x[i+ 6], 17, -1473231341);
      b = ff(b, c, d, a, x[i+ 7], 22, -45705983);
      a = ff(a, b, c, d, x[i+ 8], 7 ,  1770035416);
      d = ff(d, a, b, c, x[i+ 9], 12, -1958414417);
      c = ff(c, d, a, b, x[i+10], 17, -42063);
      b = ff(b, c, d, a, x[i+11], 22, -1990404162);
      a = ff(a, b, c, d, x[i+12], 7 ,  1804603682);
      d = ff(d, a, b, c, x[i+13], 12, -40341101);
      c = ff(c, d, a, b, x[i+14], 17, -1502002290);
      b = ff(b, c, d, a, x[i+15], 22,  1236535329);

      a = gg(a, b, c, d, x[i+ 1], 5 , -165796510);
      d = gg(d, a, b, c, x[i+ 6], 9 , -1069501632);
      c = gg(c, d, a, b, x[i+11], 14,  643717713);
      b = gg(b, c, d, a, x[i+ 0], 20, -373897302);
      a = gg(a, b, c, d, x[i+ 5], 5 , -701558691);
      d = gg(d, a, b, c, x[i+10], 9 ,  38016083);
      c = gg(c, d, a, b, x[i+15], 14, -660478335);
      b = gg(b, c, d, a, x[i+ 4], 20, -405537848);
      a = gg(a, b, c, d, x[i+ 9], 5 ,  568446438);
      d = gg(d, a, b, c, x[i+14], 9 , -1019803690);
      c = gg(c, d, a, b, x[i+ 3], 14, -187363961);
      b = gg(b, c, d, a, x[i+ 8], 20,  1163531501);
      a = gg(a, b, c, d, x[i+13], 5 , -1444681467);
      d = gg(d, a, b, c, x[i+ 2], 9 , -51403784);
      c = gg(c, d, a, b, x[i+ 7], 14,  1735328473);
      b = gg(b, c, d, a, x[i+12], 20, -1926607734);

      a = hh(a, b, c, d, x[i+ 5], 4 , -378558);
      d = hh(d, a, b, c, x[i+ 8], 11, -2022574463);
      c = hh(c, d, a, b, x[i+11], 16,  1839030562);
      b = hh(b, c, d, a, x[i+14], 23, -35309556);
      a = hh(a, b, c, d, x[i+ 1], 4 , -1530992060);
      d = hh(d, a, b, c, x[i+ 4], 11,  1272893353);
      c = hh(c, d, a, b, x[i+ 7], 16, -155497632);
      b = hh(b, c, d, a, x[i+10], 23, -1094730640);
      a = hh(a, b, c, d, x[i+13], 4 ,  681279174);
      d = hh(d, a, b, c, x[i+ 0], 11, -358537222);
      c = hh(c, d, a, b, x[i+ 3], 16, -722521979);
      b = hh(b, c, d, a, x[i+ 6], 23,  76029189);
      a = hh(a, b, c, d, x[i+ 9], 4 , -640364487);
      d = hh(d, a, b, c, x[i+12], 11, -421815835);
      c = hh(c, d, a, b, x[i+15], 16,  530742520);
      b = hh(b, c, d, a, x[i+ 2], 23, -995338651);

      a = ii(a, b, c, d, x[i+ 0], 6 , -198630844);
      d = ii(d, a, b, c, x[i+ 7], 10,  1126891415);
      c = ii(c, d, a, b, x[i+14], 15, -1416354905);
      b = ii(b, c, d, a, x[i+ 5], 21, -57434055);
      a = ii(a, b, c, d, x[i+12], 6 ,  1700485571);
      d = ii(d, a, b, c, x[i+ 3], 10, -1894986606);
      c = ii(c, d, a, b, x[i+10], 15, -1051523);
      b = ii(b, c, d, a, x[i+ 1], 21, -2054922799);
      a = ii(a, b, c, d, x[i+ 8], 6 ,  1873313359);
      d = ii(d, a, b, c, x[i+15], 10, -30611744);
      c = ii(c, d, a, b, x[i+ 6], 15, -1560198380);
      b = ii(b, c, d, a, x[i+13], 21,  1309151649);
      a = ii(a, b, c, d, x[i+ 4], 6 , -145523070);
      d = ii(d, a, b, c, x[i+11], 10, -1120210379);
      c = ii(c, d, a, b, x[i+ 2], 15,  718787259);
      b = ii(b, c, d, a, x[i+ 9], 21, -343485551);

      a = addMd(a, olda); b = addMd(b, oldb); c = addMd(c, oldc); d = addMd(d, oldd);
    }
    return rhex(a) + rhex(b) + rhex(c) + rhex(d);
  };

  const bytesToHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const te = new TextEncoder();
  const sha256Hex = async (bytes) => bytesToHex(new Uint8Array(await fixed.crypto.subtle.digest('SHA-256', bytes)));

  // 1. sign = MD5(排序JSON + requestId + timestamp)（输入 ASCII，charCodeAt 与 utf8 同口径）
  const sign = calcMD5(input.dataJson + input.requestId + input.timestamp);

  // 2. PoW 单任务哈希
  const powHashHex = await sha256Hex(te.encode(input.powSalt + String(input.powNonce)));

  // 3. AES-256-CBC/Pkcs7 解密（本世界 WebCrypto，自动去 padding）
  const ct = Uint8Array.from(atob(input.aesCiphertextB64), (ch) => ch.charCodeAt(0));
  const aesKey = await fixed.crypto.subtle.importKey('raw', te.encode(input.aesKeyUtf8), { name: 'AES-CBC' }, false, ['decrypt']);
  const plain = new Uint8Array(await fixed.crypto.subtle.decrypt({ name: 'AES-CBC', iv: te.encode(input.aesIvUtf8) }, aesKey, ct));
  const aesPlainSha256 = await sha256Hex(plain);

  // 4. RSA：显式 EME-PKCS1v1.5（jsbn pkcs1pad2 语义，PS 取受控 tape 且零字节替换）+ RSAEP（BigInt 模幂）
  const msg = te.encode(input.dataJson);
  const k = input.rsaModulusHex.length / 2;
  const psLen = k - 3 - msg.length;
  const ps = fixed.random.bytes(psLen, 'pkcs1-ps');
  for (let i = 0; i < ps.length; i++) if (ps[i] === 0) ps[i] = 0x01;
  const em = new Uint8Array(k);
  em[0] = 0; em[1] = 2; em.set(ps, 2); em[2 + psLen] = 0; em.set(msg, 3 + psLen);
  const bytesToBigInt = (bytes) => BigInt('0x' + bytesToHex(bytes));
  const hexToBytes = (h) => Uint8Array.from({ length: h.length / 2 }, (_, i) => Number.parseInt(h.slice(i * 2, i * 2 + 2), 16));
  const modPow = (base, exp, mod) => { let r = 1n; base %= mod; while (exp > 0n) { if (exp & 1n) r = (r * base) % mod; base = (base * base) % mod; exp >>= 1n; } return r; };
  const bigIntToBytes = (value, len) => { const h = value.toString(16).padStart(len * 2, '0'); return Uint8Array.from({ length: len }, (_, i) => Number.parseInt(h.slice(i * 2, i * 2 + 2), 16)); };
  const cipher = bigIntToBytes(modPow(bytesToBigInt(em), bytesToBigInt(hexToBytes(input.rsaExponentHex)), bytesToBigInt(hexToBytes(input.rsaModulusHex))), k);

  return {
    sign,
    powHashHex,
    powHit: powHashHex.startsWith(input.powTargetHex),
    aesPlainSha256,
    aesPlainUtf8Len: plain.length,
    rsaEmHex: bytesToHex(em),
    rsaCipherHex: bytesToHex(cipher),
    clock: { epochMs: Date.now(), timezone: Intl.DateTimeFormat().resolvedOptions().timeZone },
  };
};
