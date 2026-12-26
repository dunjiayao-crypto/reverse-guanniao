const crypto = require('crypto');
const id = 'POW_5c810d30d1f240db9c02f1d1dd75857c';
const d = 4, s = 16, c = 4;
const sols = '25772-77970-230056-17029'.split('-').map(Number);
const sha256hex = (str) => crypto.createHash('sha256').update(str, 'utf8').digest('hex');
const results = [];
for (let i = 0; i < c; i++) {
  const salt = sha256hex(id + (i + 1)).slice(0, s);
  const targetHex = sha256hex(id + (i + 1) + 'd').slice(0, d);
  const targetBytes = Buffer.from(targetHex, 'hex');
  const nonce = sols[i];
  const hash = crypto.createHash('sha256').update(salt + String(nonce), 'utf8').digest();
  const inputBytes = Buffer.concat([Buffer.from(salt, 'utf8'), Buffer.from(String(nonce), 'utf8')]);
  const hash2 = crypto.createHash('sha256').update(inputBytes).digest();
  results.push({
    i, salt, targetHex,
    nonce,
    match: hash.slice(0, targetBytes.length).equals(targetBytes),
    hashPrefix: hash.slice(0, 3).toString('hex'),
    concatEqual: hash.equals(hash2)
  });
}
console.log(JSON.stringify(results, null, 1));