(function(){
  var u = window.BIRDREPORT_APIJS;
  var r = { key: u.key, iv: u.iv };
  try { r.mappedKey = u.getMapping(u.key); } catch(e) { r.errKey = String(e); }
  try { r.mappedIv = u.getMapping(u.iv); } catch(e) { r.errIv = String(e); }
  r.mappedKeyLen = (r.mappedKey || '').length;
  r.mappedIvLen = (r.mappedIv || '').length;
  return JSON.stringify(r);
})()