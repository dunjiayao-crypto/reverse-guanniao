# 中国观鸟记录中心（birdreport.cn）活动列表翻页爬取 — 逆向交付

**目标**：`POST https://api.birdreport.cn/front/activity/search`（活动列表翻页接口），含 PoW 验证码突破，成功爬取 5 页 × 20 条 = 100 条数据。

**交付时间**：2026-12-26　**冒烟结果**：`python main.py` 退出码 0，五页 serialId 全部唯一（100/100）。

## 一、逆向结论（全部经动态实证）

### 1. 翻页接口协议

```
POST https://api.birdreport.cn/front/activity/search
Content-Type: application/x-www-form-urlencoded; charset=UTF-8
Referer: https://www.birdreport.cn/
timestamp:  <毫秒时间戳>
requestId:  <uuid4 去横线 32 位 hex>
sign:       MD5(<明文JSON> + requestId + timestamp)
X-Captcha-Ticket: <PoW 换取的 ticket>

请求体: RSA-1024/PKCS#1v1.5 加密的明文 JSON（Base64）
明文JSON: {"limit":"20","page":"N"}   ← 键 ASCII 排序、值为字符串
```

响应：
```
{"code":0,"count":1603066,"data":"<AES-256-CBC 密文 Base64>"}
data 解密 → 活动列表 JSON 数组（address/serialId/startTime/taxonCount/username 等）
```

### 2. PoW 验证码（验证码突破）

```
① POST /front/captcha/pow/gen-code   body:{}      → {id, data:{POW:[d,s,c]}}
② 本地挖矿：对 i=1..c
     salt_i   = sha256hex(id+String(i)).slice(0,s)
     target_i = sha256hex(id+String(i)+"d").slice(0,d)
     枚举 nonce 使 sha256(utf8(salt_i)+utf8(String(nonce))) 前 2·ceil(d/8) 位 hex == target_i
③ POST /front/captcha/pow/check      body:{"id":id,"data":{"data":"n1-n2-..-nc"}}
④ data 即 ticket → 放入 X-Captcha-Ticket 头
```
实测 `[d,s,c]=[4,16,4]`，Node 单线程挖矿 0.2~1.0 秒。**ticket 疑似一次性**：本脚本策略为每次请求前重新挖矿换新 ticket，403(errorCode 4001) 时自动重挖重试。

### 3. 响应 AES 密钥（实测提取，勿再用 hex 直转）

`aes.util.js`（OB 混淆）挂载 `window.BIRDREPORT_APIJS`，其 `decode` = AES-256-CBC/Pkcs7。
密钥不是 `key`/`iv` 原始 hex 串直接转 ASCII，而是经 `getMapping()` 变换后的结果：

- **key = `C8EB5514AF5ADDB94B2207B08C66601C`**（getMapping(keyHex) 实测输出，32B）
- **iv = `55DD79C6F04E1A67`**（getMapping(ivHex) 实测输出，16B）

验证：用该密钥解密脚本实抓密文，明文首条 `{"address":"河南省洛阳市洛龙区隋唐城遗址植物园",...}`。

### 4. 失效响应识别

无有效 ticket 时：HTTP **403**，body `{"code":200,"errorCode":4001,"msg":"验证码已失效或查询次数已用完…"}`。

## 二、目录结构

```
main.py       编排：PoW 客户端 + search 信封 + AES 解密 + 5 页翻页 + 落盘
js/crypto.js  第1层工具：sha256/md5/PoW 求解器/RSA encryptLong/签名（node crypto.js selftest 九项自测）
data/         page_1.json .. page_5.json、summary.json（含 server_count 与唯一性校验）
temp/         过程证据：抓包响应样本、JS 原文、PoW 验证脚本、工作台 trace、初始截图
```

## 三、复现步骤

```powershell
node js\crypto.js selftest   # 9 项自测应全部 PASS
python main.py               # 五页爬取，日志全程输出，数据写入 data/
```

依赖：Python(requests, pycryptodome)、Node、网络可达 api.birdreport.cn。

## 四、本地 ↔ 浏览器字节级对照（可变参数全部固定）

对照报告全文见 `temp/compare-report.json`，四组同输入双端运算全部**逐字节一致**：

| 组 | 固定输入 | 浏览器原语 | 本地原语 | 结果 |
|---|---|---|---|---|
| MD5 | 排序JSON+requestId+timestamp（70B） | `window.MD5` | node:crypto md5 | hex 一致 |
| SHA-256 | 真实挑战 `salt+nonce` | `PowVerify.sha256Hex` | node:crypto sha256 | hex 一致（前缀即 target，闭环） |
| AES-256-CBC | 同一实抓密文 7584B | `BIRDREPORT_APIJS.decode` | pycryptodome | 明文 SHA-256 一致（6324 字符 / 7570 UTF-8 字节） |
| RSA 模幂 | 固定 EM 128B（PS=AB×100 消除随机） | `JSEncrypt.getKey().doPublic` | `publicEncrypt(NO_PADDING)` | 密文 256 hex 一致（同时证明公钥同模数） |

注：生产请求密文因 PKCS#1v1.5 随机 PS 每次不同属预期，固定 EM 后即字节一致；服务端解密时剥离 padding。

### 4.1 典籍标准流程（compare-fixed-environment.mjs）已补跑通过

按 `reverse/references/browser/javascript-environment.md` 规定补跑标准两步流程，报告存档 `temp/fixed-report.json`：

```
capture: node compare-fixed-environment.mjs capture <target> --out temp/fixed-fixture.json --input-file temp/fixed-input.json --seed 000102...1e1f
compare: node compare-fixed-environment.mjs compare <target> --fixture temp/fixed-fixture.json --browser-file temp/browser-adapter.js --node-file temp/node-adapter.js --out temp/fixed-report.json
```

结果（固定 Date/时区/语言/环境基线 + 同源 SHA-256 随机 tape）：

- `passed: true`，`outputsEqual: true`，`randomCallsEqual: true`，`randomBytesEqual: true`，`noUncontrolledInputs: true`
- 两份自包含 adapter（浏览器侧跑在 CDP isolated world，Node 侧跑在固定 vm 沙箱）四任务输出逐字节一致：
  sign=`f1e2f337...`、powHash=`e4524572...`、aes 明文 SHA-256=`245ece8c...`（7570B）、rsaEM 与 rsaCipher hex 全同
- 对照构成（每项均为两份独立实现）：MD5=页面 pajhome 移植版 vs 沙箱内独立 F/G/H/I 轮实现；SHA-256=WebCrypto vs OpenSSL；AES-CBC=WebCrypto vs node WebCrypto；RSA=BigInt 模幂 vs OpenSSL NO_PADDING（EM 由同一受控 tape 构造）
- 两侧随机调用序列一致（各 1 次 `pkcs1-ps` 100 字节，offset 0），无不可控随机输入

## 五、边界与未验证项

- `getMapping` 的具体变换公式未逆向（直接实测取其输出作为常量；算法更迭时需重取）。
- ticket 的服务端有效策略未完全摸清（疑似一次性/短时效，脚本以"每次重挖+403自动重试"兜底，实测每页第一次请求均 403、重挖后成功）。
- RSA 生产密文的随机填充按协议设计不可复现，以固定 EM 字节对照 + 服务端 accept 双重证明等价。
- 会话 Cookie 未携带（CORS `Allow-Origin:*` 模式，浏览器亦不发送），非必要条件。
