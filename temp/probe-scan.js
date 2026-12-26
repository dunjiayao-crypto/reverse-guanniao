(function(){
  var found = [];
  var seen = Object.getOwnPropertyNames(window);
  for (var i = 0; i < seen.length; i++) {
    try {
      var v = window[seen[i]];
      if (v && typeof v === 'object' && typeof v.decode === 'function' && typeof v.encode === 'function' && v.key !== undefined) {
        found.push({name: seen[i], key: String(v.key), iv: String(v.iv), keyDec: v.hex2char(String(v.key)), ivDec: v.hex2char(String(v.iv))});
      }
    } catch(e) {}
  }
  return JSON.stringify(found);
})()