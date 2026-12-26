# -*- coding: utf-8 -*-
"""
main.py — 中国观鸟记录中心活动列表翻页爬取（第2层编排工具）

逆向结论（2026-12-26 动态取证，证据见 temp/ 与工作台日志）：
  1. 业务接口:  POST https://api.birdreport.cn/front/activity/search
     明文参数:  {"limit":"20","page":"N"}   （键 ASCII 排序 JSON，值为字符串）
     请求体:    RSA-1024/PKCS1v1.5 加密后 Base64（js/crypto.js encryptLong）
     请求头:    timestamp(毫秒) / requestId(uuid4hex32) / sign=MD5(data+requestId+timestamp)
                X-Captcha-Ticket(PoW 换取) / Referer / Content-Type: x-www-form-urlencoded
  2. 验证码:    PoW 工作量证明（/front/captcha/pow/gen-code → 本地挖矿 → /check 换 ticket）
  3. 响应:      {"code":0,"count":..,"data":"<AES-256-CBC 密文Base64>"}
     AES key:   gVifSSIRepSehhfWRfPPHUfHVgTTTHIg   (32B)
     AES iv :   SShhUWgTpHRiIeTU                    (16B)
     明文:      活动列表 JSON 数组
  4. 无效 ticket 返回 HTTP 403 / errorCode 4001「验证码已失效或查询次数已用完」，
     此时重新走一轮 PoW 再重试（与浏览器 pow-guard 自动重试一致）。

运行:  python main.py          （需 node 在 PATH，js/crypto.js 已通过 selftest）
输出:  data/page_1.json .. page_5.json、data/summary.json，全程日志到 stdout/stderr。
"""

import json
import subprocess
import sys
import time
from pathlib import Path

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# 常量区 ----------------------------------------------------------------------

BASE = "https://api.birdreport.cn"
URL_SEARCH = BASE + "/front/activity/search"
URL_POW_GEN = BASE + "/front/captcha/pow/gen-code"
URL_POW_CHECK = BASE + "/front/captcha/pow/check"

AES_KEY = b"C8EB5514AF5ADDB94B2207B08C66601C"  # 32B，AES-256（浏览器 getMapping(keyHex) 实测提取）
AES_IV = b"55DD79C6F04E1A67"                   # 16B（浏览器 getMapping(ivHex) 实测提取）

PAGES = 5
LIMIT = 20
POW_MAX_ROUNDS = 3          # 单次获取 ticket 最多换挑战轮数
SEARCH_MAX_RETRY = 3        # 单页 search 最多重试次数

HERE = Path(__file__).resolve().parent
CRYPTO_JS = HERE / "js" / "crypto.js"
DATA_DIR = HERE / "data"

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)

session = requests.Session()
session.headers.update({"User-Agent": UA, "Referer": "https://www.birdreport.cn/"})


# 日志 ------------------------------------------------------------------------

def log(tool: str, msg: str) -> None:
    """统一工具日志: [时间][工具] 内容"""
    print(f"[{time.strftime('%H:%M:%S')}][{tool}] {msg}", file=sys.stderr)


# 小工具 ----------------------------------------------------------------------

def sort_ascii_json(obj: dict) -> str:
    """复现 sort_ASCII + JSON.stringify：键 ASCII 排序、无空格紧凑输出"""
    return json.dumps({k: obj[k] for k in sorted(obj)}, separators=(",", ":"), ensure_ascii=False)


def aes_decrypt_b64(ciphertext_b64: str) -> str:
    """AES-256-CBC/Pkcs7 解密，输入 Base64 密文，返回 UTF-8 明文"""
    cipher = AES.new(AES_KEY, AES.MODE_CBC, AES_IV)
    raw = cipher.decrypt(__import__("base64").b64decode(ciphertext_b64))
    return unpad(raw, AES.block_size).decode("utf-8")


def call_crypto_js(args: list) -> dict:
    """调用第1层工具 js/crypto.js（子进程，JSON 走 stdout）"""
    proc = subprocess.run(
        ["node", str(CRYPTO_JS)] + args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=str(HERE),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"crypto.js {args[0]} 失败: {proc.stderr.strip()}")
    for line in proc.stderr.strip().splitlines():
        log("crypto.js", line)
    return json.loads(proc.stdout.strip().splitlines()[-1])


# 中工具: PoW 验证码客户端 ------------------------------------------------------

def pow_get_ticket() -> str:
    """gen-code → 本地挖矿 → check → ticket；失败自动换新挑战重来"""
    for attempt in range(1, POW_MAX_ROUNDS + 1):
        r = session.post(URL_POW_GEN, data="{}", headers={"Content-Type": "application/json;charset=UTF-8"}, timeout=30)
        gen = r.json()
        if gen.get("code") != 200:
            log("PoW", f"第{attempt}轮取挑战失败: {gen}")
            time.sleep(1)
            continue
        ch = gen["data"]
        cid, (d, s, c) = ch["id"], ch["data"]["POW"]
        log("PoW", f"挑战 id={cid} POW=[{d},{s},{c}]（难度d 前缀s 份数c），开始本地挖矿…")
        t0 = time.time()
        solved = call_crypto_js(["pow", cid, str(d), str(s), str(c)])["data"]
        log("PoW", f"挖矿完成 {solved}，耗时 {time.time() - t0:.2f}s，提交 check…")
        cr = session.post(
            URL_POW_CHECK,
            data=json.dumps({"id": cid, "data": {"data": solved}}, separators=(",", ":")),
            headers={"Content-Type": "application/json;charset=UTF-8"},
            timeout=30,
        )
        ck = cr.json()
        if ck.get("code") == 200 and isinstance(ck.get("data"), str):
            ticket = ck["data"]
            log("PoW", f"验证通过，ticket={ticket[:8]}…{ticket[-8:]}")
            return ticket
        log("PoW", f"第{attempt}轮 check 被拒: {ck}，换新挑战重试")
        time.sleep(1)
    raise RuntimeError("PoW 连续失败，放弃")


# 中工具: search 客户端 ---------------------------------------------------------

def search_once(page: int, limit: int, ticket: str) -> dict:
    """单次 search 请求（信封由 crypto.js 生成），返回原始 JSON"""
    data_json = sort_ascii_json({"page": str(page), "limit": str(limit)})
    env = call_crypto_js(["envelope", data_json])
    headers = {
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "timestamp": env["timestamp"],
        "requestId": env["requestId"],
        "sign": env["sign"],
        "X-Captcha-Ticket": ticket,
        "Accept": "application/json, text/javascript, */*; q=0.01",
    }
    r = session.post(URL_SEARCH, data=env["body"].encode("utf-8"), headers=headers, timeout=60)
    try:
        return {"http": r.status_code, "json": r.json()}
    except ValueError:
        return {"http": r.status_code, "json": {"raw": r.text[:300]}}


def search_page(page: int, limit: int, ticket_box: list) -> tuple:
    """带自动验证码续期的翻页；ticket 严格一次性使用（403 或成功后均作废重取）
    返回 (rows, 服务端count总数)"""
    for attempt in range(1, SEARCH_MAX_RETRY + 1):
        ticket_box[0] = pow_get_ticket()  # 每次尝试都取新 ticket
        res = search_once(page, limit, ticket_box[0])
        ticket_box[0] = None
        body = res["json"]
        if res["http"] == 200 and body.get("code") == 0:
            plain = aes_decrypt_b64(body["data"])
            rows = json.loads(plain)
            log("search", f"第{page}页成功: HTTP 200 code=0 count={body.get('count')} 本页{len(rows)}条")
            return rows, body.get("count")
        code = body.get("errorCode")
        log("search", f"第{page}页第{attempt}次失败: HTTP {res['http']} code={body.get('code')} errorCode={code} msg={body.get('msg')}")
        if res["http"] == 403 or code == 4001:
            log("search", "ticket 失效，重新走 PoW…")
            ticket_box[0] = None
            continue
        time.sleep(2)
    raise RuntimeError(f"第{page}页连续 {SEARCH_MAX_RETRY} 次失败")


# 大工具: 主流程 ----------------------------------------------------------------

def main() -> int:
    t0 = time.time()
    log("main", "=== 中国观鸟记录中心 · 五页爬取开始 ===")
    DATA_DIR.mkdir(exist_ok=True)
    ticket_box = [None]  # 首次进入 search_page 时自动 PoW
    all_rows, count_total = [], None

    for page in range(1, PAGES + 1):
        rows, server_count = search_page(page, LIMIT, ticket_box)
        (DATA_DIR / f"page_{page}.json").write_text(
            json.dumps({"page": page, "server_count": server_count, "rows": rows}, ensure_ascii=False, indent=1),
            encoding="utf-8",
        )
        log("main", f"page_{page}.json 已保存（{len(rows)} 条）")
        all_rows.extend(rows)
        if page == 1:
            count_total = server_count
        time.sleep(1)  # 温和翻页，避免高频

    # 汇总校验：五页 serialId 不得重复（翻页正确性的业务证据）
    serials = [str(r.get("serialId")) for r in all_rows]
    summary = {
        "pages": PAGES,
        "server_count": count_total,
        "rows_total": len(all_rows),
        "serial_unique": len(set(serials)),
        "first_serial": serials[0],
        "last_serial": serials[-1],
        "elapsed_sec": round(time.time() - t0, 2),
    }
    (DATA_DIR / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    log("main", f"summary.json 已保存: {summary}")
    log("main", "=== 五页爬取全部完成 ===")
    return 0 if len(all_rows) == PAGES * LIMIT and summary["serial_unique"] == len(serials) else 1


if __name__ == "__main__":
    sys.exit(main())
