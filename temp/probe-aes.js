(function(){
  var u = window.aes_util;
  var sample = "RTdRPygqtVo9CVFdFAnl0nYPCTFyQRgGN0DtPsYwl81WPkbQlAYjAhrdE6TsF7SXWsgJjaYlgXFHYSHbsEh5/M9vapsfWABHKDaoNdFUVHmWrqa3mohc9cRS";
  var r = { keys: Object.keys(u), keyHex: u.key, ivHex: u.iv };
  try { r.keyStr = u.hex2char(u.key); r.ivStr = u.hex2char(u.iv); } catch(e) { r.hexErr = String(e); }
  try { r.decodedSample = u.decode(sample).slice(0, 500); } catch(e) { r.decodeErr = String(e); }
  return JSON.stringify(r);
})()