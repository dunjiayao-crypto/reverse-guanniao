async ({ input, fixed }) => {
  // node-adapter — birdreport.cn 固定环境对照（Node 侧独立实现：
  //   MD5 = 本文件内独立 F/G/H/I 轮实现（非页面 pajhome 风格），已过 RFC1321 已知向量
  //   SHA-256 = fixed.crypto.sha256（node:crypto/OpenSSL）
  //   AES-256-CBC = fixed.crypto.subtle（node WebCrypto，自动去 padding）
  //   RSA = 显式 EME-PKCS1v1.5（同语义同 tape）+ fixed.crypto.rsaPublicEncrypt（OpenSSL NO_PADDING 模幂））
  function md5HexOfBytes(bytes) {
    const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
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
    return Array.from(out, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  const bytesToHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const te = new TextEncoder();

  // 1. sign（与浏览器侧同输入、不同实现）
  const sign = md5HexOfBytes(te.encode(input.dataJson + input.requestId + input.timestamp));

  // 2. PoW 单任务哈希（node:crypto）
  const powHashHex = Buffer.from(fixed.crypto.sha256(te.encode(input.powSalt + String(input.powNonce)))).toString('hex');

  // 3. AES-256-CBC/Pkcs7 解密（node WebCrypto subtle）
  const aesKey = await fixed.crypto.subtle.importKey('raw', te.encode(input.aesKeyUtf8), { name: 'AES-CBC' }, false, ['decrypt']);
  const plain = new Uint8Array(await fixed.crypto.subtle.decrypt({ name: 'AES-CBC', iv: te.encode(input.aesIvUtf8) }, aesKey, Buffer.from(input.aesCiphertextB64, 'base64')));
  const aesPlainSha256 = bytesToHex(fixed.crypto.sha256(plain));

  // 4. RSA：显式 EME-PKCS1v1.5（与浏览器侧同语义、同 tape 标签）+ OpenSSL NO_PADDING 模幂
  const msg = te.encode(input.dataJson);
  const k = input.rsaModulusHex.length / 2;
  const psLen = k - 3 - msg.length;
  const ps = Buffer.from(fixed.random.bytes(psLen, 'pkcs1-ps'));
  for (let i = 0; i < ps.length; i++) if (ps[i] === 0) ps[i] = 0x01;
  const em = Buffer.concat([Buffer.from([0, 2]), ps, Buffer.from([0]), msg]);
  const jwk = {
    kty: 'RSA',
    n: Buffer.from(input.rsaModulusHex, 'hex').toString('base64url'),
    e: Buffer.from(input.rsaExponentHex, 'hex').toString('base64url'),
  };
  const cipher = Buffer.from(fixed.crypto.rsaPublicEncrypt(jwk, em));

  return {
    sign,
    powHashHex,
    powHit: powHashHex.startsWith(input.powTargetHex),
    aesPlainSha256,
    aesPlainUtf8Len: plain.length,
    rsaEmHex: em.toString('hex'),
    rsaCipherHex: cipher.toString('hex'),
    clock: { epochMs: Date.now(), timezone: Intl.DateTimeFormat().resolvedOptions().timeZone },
  };
};
