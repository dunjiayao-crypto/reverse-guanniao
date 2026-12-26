/**
 * crypto.js — birdreport.cn 接口加解密底层工具（第1层工具）
 *
 * 逆向来源（2026-12-26 动态取证）：
 *   1. PoW 验证码（pow-verify-tool.min.js）：
 *      挑战 gen-code 返回 {id, data:{POW:[d,s,c]}}。
 *      对 i = 1..c：
 *        salt_i   = sha256hex(id + String(i)).slice(0, s)      // s 个 hex 字符
 *        target_i = sha256hex(id + String(i) + 'd').slice(0, d) // d 个 hex 字符
 *      Worker 枚举 nonce = 0,1,2,...：
 *        sha256(utf8(salt_i) || utf8(String(nonce))) 的前 ceil(d/8) 字节
 *        与 hexToBytes(target_i) 逐字节相等（含 d 非 8 倍数时的位对齐）即为解。
 *      提交 check：{"id":id,"data":{"data":"n1-n2-...-nc"}} → data 即 ticket。
 *   2. 请求签名（jqueryAjax.js $.ajaxSetup.beforeSend）：
 *        data      = JSON.stringify(sort_ASCII(dataTojson(form)))  // 键排序 JSON
 *        requestId = uuid4 去 32 位 hex
 *        timestamp = 毫秒时间戳
 *        sign      = MD5(data + requestId + timestamp)
 *   3. 请求体加密：RSA-1024 PKCS#1 v1.5（JSEncrypt encryptLong）：
 *        明文按 117 字符分块，每块加密 128 字节，hex 顺序拼接后整体 Base64。
 *        公钥: MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvxXa98E1uWXnBzXkS2yHUfnBM6n3P...
 *
 * 用法：
 *   node crypto.js selftest                    —— 全部自测
 *   node crypto.js pow <id> <d> <s> <c>        —— 求解 PoW，输出 JSON {"data":"a-b-c-d"}
 *   node crypto.js envelope <dataJson>         —— 生成 {requestId,timestamp,sign,body}
 *   node crypto.js encrypt <text>              —— RSA encryptLong，输出 Base64
 * 输出统一为 JSON 走 stdout，日志走 stderr。
 */

'use strict';

const crypto = require('crypto');

const RSA_PUBLIC_KEY_B64 =
  'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvxXa98E1uWXnBzXkS2yHUfnBM6n3PCwLdfIox03T91joBvjtoDqiQ5x3tTOfpHs3LtiqMMEafls6b0YWtgB1dse1W5m+FpeusVkCOkQxB4SZDH6tuerIknnmB/Hsq5wgEkIvO5Pff9biig6AyoAkdWpSek/1/B7zYIepYY0lxKQIDAQAB';

/* ---------- 中工具：哈希 ---------- */

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function md5Hex(str) {
  return crypto.createHash('md5').update(str, 'utf8').digest('hex');
}

/* ---------- 中工具：PoW 求解器 ---------- */

/** 由挑战参数生成 c 个子任务的 salt/target（hexToBytes 与位对齐规则见文件头注释） */
function buildPowTasks(id, d, s, c) {
  const tasks = [];
  for (let i = 1; i <= c; i++) {
    const salt = sha256Hex(id + String(i)).slice(0, s);
    const targetHex = sha256Hex(id + String(i) + 'd').slice(0, d);
    tasks.push({ index: i - 1, salt, targetHex });
  }
  return tasks;
}

/** 复现 Worker 的 match()：前 fullBytes 字节全等 + 剩余位掩码对齐 */
function hashMatchesTarget(hash, targetBytes, targetBits) {
  const fullBytes = targetBits >> 3;
  const remBits = targetBits & 7;
  for (let i = 0; i < fullBytes; i++) {
    if (hash[i] !== targetBytes[i]) return false;
  }
  if (remBits && fullBytes < targetBytes.length) {
    const mask = 0xff << (8 - remBits);
    if ((hash[fullBytes] & mask) !== (targetBytes[fullBytes] & mask)) return false;
  }
  return true;
}

/**
 * 求解 PoW：对每个子任务枚举 nonce 直至命中。
 * 返回浏览器 check 接口要求的 "n1-n2-...-nc"。
 */
function solvePow(id, d, s, c, log) {
  const tasks = buildPowTasks(id, d, s, c);
  const nonces = new Array(c).fill(null);
  const targetBitsOf = (t) => 4 * t.targetHex.length;

  tasks.forEach((task) => {
    const targetBytes = Buffer.from(task.targetHex, 'hex');
    const targetBits = targetBitsOf(task);
    let nonce = 0;
    const started = Date.now();
    for (;;) {
      const hash = crypto
        .createHash('sha256')
        .update(task.salt + String(nonce), 'utf8')
        .digest();
      if (hashMatchesTarget(hash, targetBytes, targetBits)) {
        nonces[task.index] = nonce;
        if (log) {
          log(`  子任务${task.index}: salt=${task.salt} target=${task.targetHex} nonce=${nonce} (${Date.now() - started}ms)`);
        }
        break;
      }
      nonce++;
    }
  });
  return nonces.join('-');
}

/* ---------- 中工具：签名与信封 ---------- */

/** uuid4 去 32 位 hex，与 getUuid() 一致（s[14]='4'，s[19]=8/9/a/b） */
function makeRequestId() {
  const hexDigits = '0123456789abcdef';
  const s = [];
  for (let i = 0; i < 32; i++) {
    s[i] = hexDigits.substr(Math.floor(Math.random() * 16), 1);
  }
  s[14] = '4';
  s[19] = hexDigits.substr((parseInt(s[19], 16) & 3) | 8, 1);
  return s.join('');
}

/** sign = MD5(data + requestId + timestamp)，data 为键排序后的 JSON 字符串 */
function makeSign(data, requestId, timestamp) {
  return md5Hex(data + requestId + timestamp);
}

/* ---------- 中工具：RSA encryptLong ---------- */

function getRsaPublicKey() {
  return crypto.createPublicKey({
    key: Buffer.from(RSA_PUBLIC_KEY_B64, 'base64'),
    format: 'der',
    type: 'spki',
  });
}

/**
 * RSA-1024 PKCS#1 v1.5，明文按 117 字符分块（JS 端 text.match(/.{1,117}/g)
 * 按 UTF-16 码元切分；本接口明文为 ASCII JSON，与 Buffer 切分等价），
 * 每块密文 hex 顺序拼接后整体 Base64，与 hex2b64 一致。
 */
function encryptLong(text) {
  const publicKey = getRsaPublicKey();
  const chunks = text.match(/[\s\S]{1,117}/g) || [];
  let hexAll = '';
  for (const chunk of chunks) {
    const encrypted = crypto.publicEncrypt(
      { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
      Buffer.from(chunk, 'utf8')
    );
    hexAll += encrypted.toString('hex');
  }
  return Buffer.from(hexAll, 'hex').toString('base64');
}

/**
 * 生成 search 请求信封：
 *   dataJson 应已是键排序后的 JSON 字符串（排序规则见 main.py sort_ascii）。
 * 返回 { requestId, timestamp, sign, body }。
 */
function makeEnvelope(dataJson) {
  const requestId = makeRequestId();
  const timestamp = String(Date.now());
  const sign = makeSign(dataJson, requestId, timestamp);
  const body = encryptLong(dataJson);
  return { requestId, timestamp, sign, body };
}

/* ---------- 自测 ---------- */

function selftest() {
  const results = [];
  const check = (name, ok, detail) => {
    results.push({ name, ok, detail });
    process.stderr.write(`[selftest] ${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' — ' + detail : ''}\n`);
  };

  // 1. SHA-256 已知向量（"abc"）
  const sha = sha256Hex('abc');
  check('sha256("abc")', sha === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', sha);

  // 2. MD5 已知向量
  const md5 = md5Hex('abc');
  check('md5("abc")', md5 === '900150983cd24fb0d6963f7d28e17f72', md5);

  // 3. PoW 求解器逻辑：自造小挑战（已知答案）
  {
    // 选 nonce=7，target 取 sha256('f00d7') 前 1 字节 → d=2（2 个 hex 字符，8 bit）
    const salt = 'f00d';
    const nonce = 7;
    const targetHex = sha256Hex(salt + String(nonce)).slice(0, 2);
    const rebuilt = solvePowWithFixedParams(salt, targetHex);
    check('pow 求解器（自造挑战）', Number(rebuilt) === nonce, `expect nonce=${nonce}, got ${rebuilt}`);
  }

  // 4. PoW 真实样本回归：gen-code 抓包样本（POW_5c81...）的已知解
  {
    const id = 'POW_5c810d30d1f240db9c02f1d1dd75857c';
    const known = '25772-77970-230056-17029';
    const tasks = buildPowTasks(id, 4, 16, 4);
    const sols = known.split('-').map(Number);
    let allHit = true;
    tasks.forEach((task, i) => {
      const targetBytes = Buffer.from(task.targetHex, 'hex');
      const hash = crypto.createHash('sha256').update(task.salt + String(sols[i]), 'utf8').digest();
      if (!hashMatchesTarget(hash, targetBytes, 16)) allHit = false;
    });
    check('pow 真实样本回归（抓包挑战）', allHit, `id=${id} solution=${known}`);
  }

  // 5. requestId 形状：32 位 hex、版本 4、variant 位
  {
    const rid = makeRequestId();
    const ok = /^[0-9a-f]{32}$/.test(rid) && rid[14] === '4' && '89ab'.includes(rid[19]);
    check('requestId 形状', ok, rid);
  }

  // 6. sign 形状与确定性
  {
    const s1 = makeSign('{"limit":"20","page":"2"}', '0123456789abcdef0123456789abcdef', '1798218384000');
    const s2 = makeSign('{"limit":"20","page":"2"}', '0123456789abcdef0123456789abcdef', '1798218384000');
    check('sign 确定性', s1 === s2 && /^[0-9a-f]{32}$/.test(s1), s1);
  }

  // 7. RSA encryptLong 形状：单块 24 字符明文 → 172 Base64 字符（128 字节密文）
  {
    const b64 = encryptLong('{"limit":"20","page":"3"}');
    const raw = Buffer.from(b64, 'base64');
    check('RSA 单块密文长度', b64.length === 172 && raw.length === 128, `b64=${b64.length} raw=${raw.length}`);
  }

  // 8. RSA 多块：250 字符明文 → 3 块 → 384 字节 → 512 Base64 字符
  {
    const plain = 'a'.repeat(250);
    const b64 = encryptLong(plain);
    const raw = Buffer.from(b64, 'base64');
    check('RSA 多块密文长度', raw.length === 128 * 3, `raw=${raw.length}`);
  }

  // 9. envelope 整体形状
  {
    const env = makeEnvelope('{"limit":"20","page":"1"}');
    const ok = /^[0-9a-f]{32}$/.test(env.requestId) && /^\d{13}$/.test(env.timestamp) && /^[0-9a-f]{32}$/.test(env.sign) && typeof env.body === 'string' && env.body.length > 0;
    check('envelope 形状', ok, `requestId=${env.requestId} timestamp=${env.timestamp}`);
  }

  const failed = results.filter((r) => !r.ok);
  process.stdout.write(
    JSON.stringify({ total: results.length, passed: results.length - failed.length, failed: failed.length }, null, 0) + '\n'
  );
  return failed.length === 0 ? 0 : 1;
}

/** 自造挑战求解（固定 salt/target，仅自测用） */
function solvePowWithFixedParams(salt, targetHex) {
  const targetBytes = Buffer.from(targetHex, 'hex');
  for (let nonce = 0; ; nonce++) {
    const hash = crypto.createHash('sha256').update(salt + String(nonce), 'utf8').digest();
    if (hashMatchesTarget(hash, targetBytes, 4 * targetHex.length)) return String(nonce);
  }
}

/* ---------- CLI ---------- */

function main() {
  const [, , cmd, ...args] = process.argv;
  const log = (m) => process.stderr.write(`[crypto.js] ${m}\n`);

  if (cmd === 'selftest') {
    process.exit(selftest());
  } else if (cmd === 'pow') {
    const [id, d, s, c] = args;
    if (!id || !d || !s || !c) {
      process.stderr.write('用法: node crypto.js pow <id> <d> <s> <c>\n');
      process.exit(1);
    }
    const started = Date.now();
    const data = solvePow(id, Number(d), Number(s), Number(c), log);
    log(`PoW 求解完成，耗时 ${Date.now() - started}ms`);
    process.stdout.write(JSON.stringify({ data }) + '\n');
  } else if (cmd === 'envelope') {
    const dataJson = args[0];
    if (!dataJson) {
      process.stderr.write('用法: node crypto.js envelope <dataJson>\n');
      process.exit(1);
    }
    process.stdout.write(JSON.stringify(makeEnvelope(dataJson)) + '\n');
  } else if (cmd === 'encrypt') {
    const text = args[0];
    if (!text) {
      process.stderr.write('用法: node crypto.js encrypt <text>\n');
      process.exit(1);
    }
    process.stdout.write(JSON.stringify({ body: encryptLong(text) }) + '\n');
  } else {
    process.stderr.write('未知命令，可用: selftest | pow | envelope | encrypt\n');
    process.exit(1);
  }
}

main();
