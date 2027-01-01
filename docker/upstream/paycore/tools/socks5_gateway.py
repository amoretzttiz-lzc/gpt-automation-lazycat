#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本地 HTTP → SOCKS5 网关：让 Chromium 能用上带账号密码的静态 socks5 专线。

为什么需要它：
    Chromium 的代理实现只支持 `http://`（可带认证）和 `socks5://`（**不支持认证**）。
    实测直接给 Playwright 传带账密的 socks5 会报：
        BrowserType.launch: Browser does not support socks5 proxy authentication
    而我们的静态专线 `socks5h://user:pass@host:port` 正是带认证的。

    所以在本机起一个轻量 HTTP 代理（支持 CONNECT），它把流量转给上游 socks5。
    Chromium 只看到 `http://127.0.0.1:PORT` 这个无认证的本地代理，认证由网关完成。

用法：
    python tools/socks5_gateway.py --upstream 'socks5h://user:pass@host:port' --port 18080
    # 然后给 driver 传 http://127.0.0.1:18080

    # 常用：为每条静态专线各起一个（端口递增），driver 侧按出口选端口
    python tools/socks5_gateway.py --upstream 'socks5h://...' --port 18081 --daemon

说明：
    * 只做 CONNECT（HTTPS 走它），以及普通 HTTP 转发
    * 上游 socks5 用 username/password 认证（RFC 1929）
    * DNS 由上游解析（socks5h 语义），避免本机 DNS 泄漏
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import socket
import struct
import sys
from urllib.parse import unquote, urlsplit

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("socks5gw")


class Upstream:
    def __init__(self, host: str, port: int, user: str = "", pwd: str = ""):
        self.host = host
        self.port = port
        self.user = user
        self.pwd = pwd

    @classmethod
    def parse(cls, url: str) -> "Upstream":
        raw = url if "://" in url else f"socks5://{url}"
        p = urlsplit(raw)
        if not p.hostname or not p.port:
            raise ValueError(f"上游地址无效: {url}")
        return cls(p.hostname, p.port, unquote(p.username or ""), unquote(p.password or ""))


async def _open_socks5(up: Upstream, dst_host: str, dst_port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """与上游 socks5 建连并完成认证 + CONNECT。"""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(up.host, up.port), timeout=20)

    # 1) 协商认证方式
    if up.user:
        writer.write(b"\x05\x02\x00\x02")
    else:
        writer.write(b"\x05\x01\x00")
    await writer.drain()
    resp = await asyncio.wait_for(reader.readexactly(2), timeout=15)
    if resp[0] != 0x05:
        raise ConnectionError(f"上游不是 socks5: {resp!r}")
    method = resp[1]
    if method == 0x02:
        u = up.user.encode()
        p = up.pwd.encode()
        writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
        await writer.drain()
        ar = await asyncio.wait_for(reader.readexactly(2), timeout=15)
        if ar[1] != 0x00:
            raise ConnectionError("上游 socks5 认证失败")
    elif method != 0x00:
        raise ConnectionError(f"上游拒绝认证方式: {method:#x}")

    # 2) 请求目标（域名交给上游解析，等同 socks5h）
    host_b = dst_host.encode("idna") if dst_host.isascii() else dst_host.encode()
    writer.write(
        b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", dst_port))
    await writer.drain()
    head = await asyncio.wait_for(reader.readexactly(4), timeout=20)
    if head[1] != 0x00:
        raise ConnectionError(f"上游 CONNECT 失败: rep={head[1]:#x}")
    atyp = head[3]
    if atyp == 0x01:
        await reader.readexactly(4 + 2)
    elif atyp == 0x03:
        ln = (await reader.readexactly(1))[0]
        await reader.readexactly(ln + 2)
    elif atyp == 0x04:
        await reader.readexactly(16 + 2)
    return reader, writer


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter,
                 up: Upstream) -> None:
    try:
        head = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=20)
        first = head.split(b"\r\n", 1)[0].decode("latin-1")
        parts = first.split()
        if len(parts) < 2:
            client_writer.close()
            return
        method, target = parts[0].upper(), parts[1]

        if method == "CONNECT":
            host, _, port_s = target.rpartition(":")
            port = int(port_s or 443)
        else:
            from urllib.parse import urlsplit as _us
            u = _us(target if "://" in target else f"http://{target}")
            host, port = u.hostname or "", u.port or 80
            if not host:
                client_writer.close()
                return

        ur, uw = await _open_socks5(up, host, port)

        if method == "CONNECT":
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
        else:
            # 普通 HTTP：把原始请求头转给上游，后续双向透传
            uw.write(head)
            await uw.drain()

        await asyncio.gather(
            _pipe(client_reader, uw),
            _pipe(ur, client_writer),
            return_exceptions=True,
        )
    except Exception as exc:  # noqa: BLE001
        logger.debug("连接处理失败: %s: %s", type(exc).__name__, exc)
        try:
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
        except Exception:
            pass
    finally:
        try:
            client_writer.close()
        except Exception:
            pass


async def serve(up: Upstream, host: str, port: int) -> None:
    server = await asyncio.start_server(
        lambda r, w: handle(r, w, up), host, port, limit=1 << 20)
    logger.info("HTTP→SOCKS5 网关已监听 %s:%s → %s:%s（认证=%s）",
                host, port, up.host, up.port, "有" if up.user else "无")
    async with server:
        await server.serve_forever()


def main() -> int:
    ap = argparse.ArgumentParser(description="HTTP → SOCKS5 本地网关")
    ap.add_argument("--upstream", required=True, help="上游 socks5: socks5h://user:pass@host:port")
    ap.add_argument("--listen", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18080)
    args = ap.parse_args()
    try:
        up = Upstream.parse(args.upstream)
    except ValueError as exc:
        print(f"上游地址错误: {exc}")
        return 2
    try:
        asyncio.run(serve(up, args.listen, args.port))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
