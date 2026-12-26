const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const words = process.argv.slice(3);
for (const w of words) {
  let idx = 0, found = 0;
  while ((idx = src.indexOf(w, idx)) !== -1 && found < 6) {
    console.log(`\n=== [${w}] @${idx} ===`);
    console.log(src.slice(Math.max(0, idx - 260), idx + 380));
    idx += w.length; found++;
  }
  if (!found) console.log(`\n=== [${w}] 未找到 ===`);
}