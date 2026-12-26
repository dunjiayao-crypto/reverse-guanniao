(function(){
  var r = {};
  try { if (window.__hooked && window.jQuery) { delete window.jQuery.ajax; window.jQuery.ajax = window.__origAjax || window.jQuery.ajax; r.ajaxRestored = true; } } catch(e) { r.err1 = String(e); }
  try { delete window.__captured; delete window.__hooked; } catch(e) { r.err2 = String(e); }
  return JSON.stringify(r);
})()