(function(){
  var PUB = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCvxXa98E1uWXnBzXkS2yHUfnBM6n3PCwLdfIox03T91joBvjtoDqiQ5x3tTOfpHs3LtiqMMEafls6b0YWtgB1dse1W5m+FpeusVkCOkQxB4SZDH6tuerIknnmB/Hsq5wgEkIvO5Pff9biig6AyoAkdWpSek/1/B7zYIepYY0lxKQIDAQAB";
  var enc = new JSEncrypt();
  enc.setPublicKey(PUB);
  var k = enc.getKey();
  var BI = k.n.constructor;
  var msgHex = Array.from(new TextEncoder().encode('{"limit":"20","page":"3"}')).map(function(b){return ("0"+b.toString(16)).slice(-2)}).join("");
  var em = "0002" + "AB".repeat(128 - 3 - msgHex.length/2) + "00" + msgHex;
  var c = k.doPublic(new BI(em, 16)).toString(16);
  while (c.length < 256) c = "0" + c;
  return JSON.stringify({emLenBytes: em.length/2, msgLen: msgHex.length/2, rsaHex: c, nHead: k.n.toString(16).slice(0,40)});
})()