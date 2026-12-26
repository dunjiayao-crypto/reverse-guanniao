# -*- coding: utf-8 -*-
import json, sys, base64
sys.path.insert(0, r"D:\admin\OneDriver\OneDrive\Desktop\土五研究院\reverse-together\技能逆向测试\b\观鸟")
sys.stdout.reconfigure(encoding="utf-8")
from main import search_once, pow_get_ticket

ticket = pow_get_ticket()
res = search_once(2, 20, ticket)
body = res["json"]
data = body.get("data") or ""
print("HTTP:", res["http"], "code:", body.get("code"), "count:", body.get("count"), "msg:", body.get("msg"))
if isinstance(data, str) and len(data) > 0:
    print("data长度:", len(data), "模4:", len(data) % 4)
    print("头48:", repr(data[:48]))
    print("尾24:", repr(data[-24:]))
    bad = sorted(set(ch for ch in data if ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="))
    print("非法Base64字符:", bad)
    open(r"D:\admin\OneDriver\OneDrive\Desktop\土五研究院\reverse-together\技能逆向测试\b\观鸟\temp\debug-ct.txt", "w").write(data)
    raw = base64.b64decode(data)
    print("密文字节:", len(raw), "模16:", len(raw) % 16)
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad
    cipher = AES.new(b"gVifSSIRepSehhfWRfPPHUfHVgTTTHIg", AES.MODE_CBC, b"SShhUWgTpHRiIeTU")
    dec = cipher.decrypt(raw)
    print("解密首16hex:", dec[:16].hex())
    print("解密首80repr:", repr(dec[:80]))
    try:
        p = unpad(dec, 16)
        print("unpad OK 长度:", len(p), "首60:", p[:60])
    except Exception as e:
        print("unpad fail:", e)
else:
    print("data字段:", repr(body.get("data"))[:200])