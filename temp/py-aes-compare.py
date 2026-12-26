# -*- coding: utf-8 -*-
import sys, base64, hashlib
sys.stdout.reconfigure(encoding="utf-8")
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
data = open(r"D:\admin\OneDriver\OneDrive\Desktop\土五研究院\reverse-together\技能逆向测试\b\观鸟\temp\debug-ct.txt").read().strip()
cipher = AES.new(b"C8EB5514AF5ADDB94B2207B08C66601C", AES.MODE_CBC, b"55DD79C6F04E1A67")
plain = unpad(cipher.decrypt(base64.b64decode(data)), 16)
print("python_aes_plain_utf8_bytes:", len(plain))
print("python_aes_plain_sha256:", hashlib.sha256(plain).hexdigest())
print("python_chars_utf16_units:", len(plain.decode("utf-8")))