#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""临时邮箱桥接：给 generic_api 提供一个「GET 就返回验证码」的 code_url。

为什么需要它：
    ChatGPT 注册收不到验证码，逐个排查后确认邮箱侧完全正常（token 有效、
    收件箱可读），是 OpenAI **根本没发**。而这批邮箱全是 outlook.com ——
    在 OpenAI 那边属于批量注册重灾区，按域名限流的可能性很大。
    换一个不在黑名单里的域名是最直接的破局点。

原理：
    turp 的 generic_api 邮箱源只要求 `email----code_url`，注册时 GET 这个
    URL 并从响应里提取 6 位验证码。这里起一个本地 HTTP 服务，用 mail.tm
    的公开 API 收发信：
        GET /new?count=N   → 生成 N 个邮箱，每行输出 email----code_url
        GET /code?email=x  → 取该邮箱最新验证码（纯文本，含 6 位数字）
        GET /health        → 存活检查

    实测可用性：1secmail 在本机不可达；mail.tm 与 guerrillamail 均 200。

用法：
    python tools/tempmail_bridge.py --port 18090
    curl 'http://127.0.0.1:18090/new?count=2'
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import string
import secrets
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("tempmail")

API = "https://api.mail.tm"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36")
CODE_RE = re.compile(r"\b(\d{6})\b")
_PAYCORE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORE = os.environ.get("PAYCORE_TEMPMAIL_STORE") or os.path.join(os.environ.get("PAYCORE_HOME") or _PAYCORE_ROOT, "data", "tempmail_accounts.json")
_LOCK = threading.Lock()


def _req(path: str, method: str = "GET", body: dict | None = None,
         token: str = "", timeout: int = 20) -> tuple[int, dict | list | str]:
    url = path if path.startswith("http") else f"{API}{path}"
    data = json.dumps(body).encode() if body is not None else None
    headers = {"User-Agent": UA, "Accept": "application/json"}
    if data:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw)
            except ValueError:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw


def _load() -> dict:
    try:
        with open(STORE, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:  # noqa: BLE001
        return {}


def _save(data: dict) -> None:
    try:
        os.makedirs(os.path.dirname(STORE), exist_ok=True)
        with open(STORE, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
    except Exception as exc:  # noqa: BLE001
        logger.warning("保存账号映射失败: %s", exc)


def _domain() -> str:
    code, data = _req("/domains")
    if code == 200 and isinstance(data, list) and data:
        # 优先 active 且非 private
        for d in data:
            if d.get("isActive") and not d.get("isPrivate"):
                return str(d.get("domain") or "")
        return str(data[0].get("domain") or "")
    raise RuntimeError(f"取域名失败 HTTP {code}")


def _rand(n: int = 10) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def create_mailbox() -> dict:
    domain = _domain()
    address = f"{_rand()}@{domain}"
    password = _rand(16)
    code, data = _req("/accounts", "POST", {"address": address, "password": password})
    if code not in (200, 201):
        raise RuntimeError(f"创建邮箱失败 HTTP {code}: {str(data)[:120]}")
    with _LOCK:
        store = _load()
        store[address.lower()] = {"password": password, "created": __import__("time").time()}
        _save(store)
    logger.info("新建邮箱 %s", address)
    return {"email": address, "password": password}


def _token(address: str) -> str:
    with _LOCK:
        info = _load().get(address.lower())
    if not info:
        raise RuntimeError("未知邮箱，请先 /new 生成")
    code, data = _req("/token", "POST", {"address": address, "password": info["password"]})
    if code != 200 or not isinstance(data, dict) or not data.get("token"):
        raise RuntimeError(f"取 token 失败 HTTP {code}: {str(data)[:100]}")
    return str(data["token"])


def fetch_code(address: str) -> dict:
    out = {"email": address, "code": "", "mails": 0, "detail": ""}
    tok = _token(address)
    code, data = _req("/messages", token=tok)
    if code != 200 or not isinstance(data, list):
        out["detail"] = f"列邮件失败 HTTP {code}"
        return out
    out["mails"] = len(data)
    if not data:
        return out

    def rank(m):
        frm = json.dumps(m.get("from") or {}, ensure_ascii=False).lower()
        subj = str(m.get("subject") or "").lower()
        score = 0
        if "openai" in frm or "noreply" in frm:
            score += 10
        if "chatgpt" in subj or "verif" in subj or "code" in subj:
            score += 5
        return (score, str(m.get("createdAt") or ""))

    for m in sorted(data, key=rank, reverse=True)[:6]:
        mid = m.get("id")
        if not mid:
            continue
        c2, detail = _req(f"/messages/{mid}", token=tok)
        if c2 != 200 or not isinstance(detail, dict):
            continue
        parts = [str(detail.get(k) or "") for k in ("subject", "text", "intro", "html")]
        for att in (detail.get("html") or []):
            parts.append(str(att))
        text = " ".join(parts)
        m6 = CODE_RE.search(text)
        if m6:
            out["code"] = m6.group(1)
            frm = ((detail.get("from") or {}).get("address") or "")[:40]
            out["detail"] = f"from={frm} subject={str(detail.get('subject') or '')[:50]}"
            return out
    out["detail"] = "有邮件但未提取到 6 位码"
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        logger.debug(fmt, *args)

    def _send(self, code: int, body: str, ctype: str = "text/plain; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query or "")

        if parsed.path == "/health":
            self._send(200, "ok")
            return

        if parsed.path == "/new":
            try:
                n = min(20, max(1, int((qs.get("count") or ["1"])[0])))
            except ValueError:
                n = 1
            lines = []
            for _ in range(n):
                try:
                    mb = create_mailbox()
                except Exception as exc:  # noqa: BLE001
                    self._send(502, f"生成失败: {type(exc).__name__}: {exc}")
                    return
                e = mb["email"]
                lines.append(f"{e}----http://127.0.0.1:{self.server.server_port}/code?email={e}")
            self._send(200, "\n".join(lines) + "\n")
            return

        if parsed.path == "/code":
            email = (qs.get("email") or [""])[0].strip()
            if not email:
                self._send(400, "缺少 email")
                return
            try:
                res = fetch_code(email)
            except Exception as exc:  # noqa: BLE001
                logger.warning("取码异常 %s: %s", email, exc)
                self._send(200, f"code=\nerror={type(exc).__name__}: {str(exc)[:120]}\n")
                return
            logger.info("取码 %s -> code=%s mails=%s", email, res["code"] or "-", res["mails"])
            self._send(200, f"code={res['code']}\nmails={res['mails']}\n{res['detail']}\n")
            return

        self._send(404, "not found")


def main() -> int:
    ap = argparse.ArgumentParser(description="临时邮箱桥接（mail.tm → generic_api）")
    ap.add_argument("--listen", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18090)
    args = ap.parse_args()
    srv = ThreadingHTTPServer((args.listen, args.port), Handler)
    logger.info("临时邮箱桥接已监听 http://%s:%s", args.listen, args.port)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
