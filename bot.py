#!/usr/bin/env python3
"""crk912_status_bot: Telegram bot that checks Tsai's nodes on /status.

Stdlib only, no third-party packages. Long-polls Telegram getUpdates.

Environment:
  TELEGRAM_BOT_TOKEN  Bot API token (Altare secret variable).
  ALLOWED_USER_IDS    Comma-separated Telegram user ids allowed to use the
                      bot. Empty = nobody allowed; /start replies with the
                      sender's id so it can be allowlisted.
  UR_PROXY_URL        Optional. The UR Japan proxy URL, used to check that
                      node (https://<token-host>.fireside.bringyour.com:7125).

Usage:
  python3 bot.py            Run the bot (long polling).
  python3 bot.py --check    Run the four node checks once and print results.
"""
import json
import os
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
ALLOWED = {x.strip() for x in os.environ.get("ALLOWED_USER_IDS", "").split(",") if x.strip()}
UR_PROXY_URL = os.environ.get("UR_PROXY_URL", "").strip()

API = "https://api.telegram.org/bot" + TOKEN

VPS = "38.207.191.28"
CLOADY_HOST = "xray-n0mvaayd-rongkang.cloady.io"


def tg(method, params):
    data = json.dumps(params).encode()
    req = urllib.request.Request(
        API + "/" + method, data=data,
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=35) as r:
        return json.load(r)


# ---------- TLS ClientHello builder (for the Reality probe) ----------

def _u16(n):
    return struct.pack(">H", n)


def _u24(n):
    return bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


def build_client_hello(sni):
    exts = b""
    name = sni.encode()
    sn = b"\x00" + _u16(len(name)) + name
    exts += _u16(0x0000) + _u16(len(sn) + 2) + _u16(len(sn)) + sn
    sv = b"\x02\x03\x04\x03\x03"  # supported_versions: TLS 1.3, 1.2
    exts += _u16(0x002b) + _u16(len(sv)) + sv
    sg = _u16(2) + _u16(0x001d)  # supported_groups: x25519
    exts += _u16(0x000a) + _u16(len(sg)) + sg
    sa = _u16(4) + _u16(0x0804) + _u16(0x0403)  # signature_algorithms
    exts += _u16(0x000d) + _u16(len(sa)) + sa
    body = b"\x03\x03" + os.urandom(32) + b"\x00"
    suites = b"".join(_u16(c) for c in (0x1301, 0x1302, 0x1303, 0xC02F, 0xC030))
    body += _u16(len(suites)) + suites
    body += b"\x01\x00"  # compression: null
    body += _u16(len(exts)) + exts
    hs = b"\x01" + _u24(len(body)) + body
    return b"\x16\x03\x01" + _u16(len(hs)) + hs


# ---------- node checks: each returns (ok, detail) ----------

def _unchunk(body):
    """Decode a chunked HTTP body into plain bytes."""
    out = b""
    pos = 0
    while pos < len(body):
        end = body.find(b"\r\n", pos)
        if end < 0:
            break
        try:
            size = int(body[pos:end].split(b";")[0].strip(), 16)
        except ValueError:
            break
        pos = end + 2
        if size == 0:
            break
        out += body[pos:pos + size]
        pos += size + 2
    return out

def check_reality(host=VPS, port=8443, servername="www.apple.com", timeout=8):
    """TCP connect, then send a ClientHello and wait for a ServerHello.
    Reality never completes a stock TLS handshake, so any TLS record back
    is the liveness signal."""
    t = time.time()
    s = socket.create_connection((host, port), timeout=timeout)
    connect_ms = int((time.time() - t) * 1000)
    s.sendall(build_client_hello(servername))
    s.settimeout(timeout)
    try:
        data = s.recv(4096)
    except socket.timeout:
        data = b""
    finally:
        s.close()
    responded = len(data) >= 5 and data[0] in (0x15, 0x16) and data[1] == 0x03
    if responded:
        return True, f"通，TCP {connect_ms}ms，TLS 有响应"
    return False, f"端口通（TCP {connect_ms}ms）但 TLS 无响应"


def check_tls(host, port, servername, timeout=8):
    """Full TLS handshake (Cloady terminates TLS with a valid cert)."""
    t = time.time()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        ss = ctx.wrap_socket(raw, server_hostname=servername)
        ss.do_handshake()
    finally:
        raw.close()
    return True, f"通，TLS {int((time.time() - t) * 1000)}ms"


def check_hy2(host=VPS, port=4347, timeout=5):
    """QUIC Version Negotiation probe. Send a long-header packet with a
    reserved version (0x0a0a0a0a); a QUIC server must answer with a Version
    Negotiation packet. Any UDP reply proves the server is up.
    Note: quic-go ignores Initials shorter than 1200 bytes, so pad."""
    dcid = os.urandom(8)
    pkt = (b"\xc0" + struct.pack(">I", 0x0A0A0A0A) + bytes([len(dcid)]) + dcid
           + b"\x00" + b"\x00" + b"\x01" + b"\x00")
    pkt += b"\x00" * (1200 - len(pkt))
    t = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (host, port))
        data, _ = s.recvfrom(2048)
    except socket.timeout:
        return False, "无响应（UDP 超时）"
    finally:
        s.close()
    dt = int((time.time() - t) * 1000)
    is_vn = len(data) >= 5 and (data[0] & 0x80) and struct.unpack(">I", data[1:5])[0] == 0
    if is_vn:
        return True, f"通，UDP {dt}ms（版本协商有响应）"
    return True, f"通，UDP {dt}ms（收到响应）"


def check_ur(proxy_url, timeout=10):
    """GET http://ip-api.com/json/ through the UR proxy (TLS to the proxy,
    plain HTTP target). Returns the exit IP, city and ISP."""
    if not proxy_url:
        return False, "未配置"
    u = urllib.parse.urlparse(proxy_url)
    host, port = u.hostname, u.port or 443
    t = time.time()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        ss = ctx.wrap_socket(raw, server_hostname=host)
        ss.do_handshake()
        ss.sendall(b"GET http://ip-api.com/json/ HTTP/1.1\r\n"
                   b"Host: ip-api.com\r\nConnection: close\r\n\r\n")
        ss.settimeout(timeout)
        buf = b""
        while True:
            try:
                chunk = ss.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            buf += chunk
            if len(buf) > 65536:
                break
    finally:
        raw.close()
    dt = int((time.time() - t) * 1000)
    head, _, body = buf.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" in head.lower():
        body = _unchunk(body)
    info = json.loads(body.decode("utf-8", "replace"))
    if info.get("status") != "success":
        return False, f"代理通但出口查询失败：{info.get('message', '')}"[:80]
    return True, (f"通，出口 {info.get('query')} "
                  f"{info.get('city')} {info.get('isp')}，{dt}ms")


def run_checks():
    jobs = {
        "reality": lambda: check_reality(),
        "cloady": lambda: check_tls(CLOADY_HOST, 443, CLOADY_HOST),
        "ur": lambda: check_ur(UR_PROXY_URL),
        "hy2": lambda: check_hy2(),
    }
    results = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {k: ex.submit(fn) for k, fn in jobs.items()}
        for k, f in futs.items():
            try:
                results[k] = f.result(timeout=20)
            except Exception as e:  # noqa: BLE001 - report any failure as down
                results[k] = (False, f"不通（{type(e).__name__}）")
    return results


NAMES = [
    ("reality", "VPS Reality 8443"),
    ("hy2", "Hysteria2 4347"),
    ("cloady", "Cloady 443"),
    ("ur", "UR 日本"),
]


def format_status(results):
    now = datetime.now(timezone(timedelta(hours=8))).strftime("%H:%M")
    lines = [f"节点状态 {now}："]
    for key, name in NAMES:
        ok, detail = results[key]
        lines.append(("✅ " if ok else "❌ ") + name + "：" + detail)
    return "\n".join(lines)


# ---------- Telegram loop ----------

HELP = "节点状态机器人。\n/status 检查四个节点。\n/start 显示这个帮助。"


def handle_message(msg):
    text = (msg.get("text") or "").strip()
    uid = (msg.get("from") or {}).get("id")
    cid = (msg.get("chat") or {}).get("id")
    if not text or uid is None or cid is None:
        return
    if str(uid) not in ALLOWED:
        if text.startswith("/start"):
            tg("sendMessage", {
                "chat_id": cid,
                "text": f"未授权。你的 Telegram ID 是 {uid}，发给 Juno 加白名单后才能用。"})
        return
    if text.startswith("/status"):
        tg("sendMessage", {"chat_id": cid, "text": format_status(run_checks())})
    elif text.startswith("/start") or text.startswith("/help"):
        tg("sendMessage", {"chat_id": cid, "text": HELP})


def main():
    while not TOKEN:
        print("TELEGRAM_BOT_TOKEN is not set, waiting for it to be added as a secret variable...",
              flush=True)
        time.sleep(60)
    offset = 0
    while True:
        try:
            resp = tg("getUpdates", {"offset": offset, "timeout": 25})
        except Exception:  # noqa: BLE001 - network blip, retry
            time.sleep(5)
            continue
        for upd in resp.get("result", []):
            offset = upd["update_id"] + 1
            if "message" in upd:
                try:
                    handle_message(upd["message"])
                except Exception:  # noqa: BLE001 - one bad message must not kill the bot
                    time.sleep(1)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--check":
        print(format_status(run_checks()))
    else:
        main()
