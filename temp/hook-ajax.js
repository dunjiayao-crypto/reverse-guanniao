(function(){
  if (window.__hooked) return JSON.stringify({already: true, captured: window.__captured});
  var orig = window.jQuery.ajax;
  window.__captured = [];
  window.jQuery.ajax = function() {
    var url, opts;
    if (typeof arguments[0] === 'string') { url = arguments[0]; opts = arguments[1] || {}; }
    else { opts = arguments[0] || {}; url = opts.url; }
    window.__captured.push({url: url, data: opts.data, type: opts.type});
    return orig.apply(this, arguments);
  };
  window.__hooked = true;
  return JSON.stringify({hooked: true});
})()