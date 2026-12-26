(function(){
  var found = [];
  var names = Object.getOwnPropertyNames(window);
  for (var i = 0; i < names.length; i++) {
    try {
      var v = window[names[i]];
      if (v && typeof v === 'object' && typeof v.decode === 'function') {
        var props = {};
        for (var k in v) { props[k] = typeof v[k] === 'string' ? v[k].slice(0,80) : typeof v[k]; }
        found.push({name: names[i], props: props});
      }
    } catch(e) {}
  }
  return JSON.stringify(found);
})()