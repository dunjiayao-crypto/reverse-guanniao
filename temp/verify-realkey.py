# -*- coding: utf-8 -*-
import sys, base64, hashlib
sys.stdout.reconfigure(encoding="utf-8")
key_hex = "6756696653534952657053656868665752665050485566485667545454484967"
iv_hex = "53536868555767547048526949655455"
print("MD5(key_hex) =", hashlib.md5(key_hex.encode()).hexdigest().upper(), "  期望 C8EB5514AF5ADDB94B2207B08C66601C")
print("MD5(iv_hex)  =", hashlib.md5(iv_hex.encode()).hexdigest().upper(), "  期望 55DD79C6F04E1A67")
data = open(r"D:\admin\OneDriver\OneDrive\Desktop\土五研究院\reverse-together\技能逆向测试\b\观鸟\temp\debug-ct.txt").read()
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
cipher = AES.new(b"C8EB5514AF5ADDB94B2207B08C66601C", AES.MODE_CBC, b"55DD79C6F04E1A67")
p = unpad(cipher.decrypt(base64.b64decode(data)), 16)
print("解密成功! 长度:", len(p))
print("明文前200:", p[:200].decode("utf-8"))