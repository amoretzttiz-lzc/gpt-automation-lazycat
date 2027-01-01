# -*- coding: utf-8 -*-
"""GPT 协议注册编排层（唯一注册内核：register-engine / sms_tool）。

职责：
- 维护面板 run 队列 / SSE 状态事件 / 结束回调；
- 把 `start_registration` 统一委托给 `grt_engine`；
- 统一错误分类（network / account / unknown）。

旧的 Dango `auth_flow`、短信接码、Roxy 浏览器注册分支已从核心移除。
"""
from __future__ import annotations

import json
import logging
import queue
import re
import threading
from typing import Optional

from mail_providers import MailProviderError, get_provider_class
from safe_diagnostics import sanitize_observable

# run_id -> queue of log strings; sentinel = None 表示流结束
_run_queues: dict[str, queue.Queue] = {}
_run_cancel_events: dict[str, threading.Event] = {}
# run_id -> callback invoked exactly once after the background task exits
_run_finalizers: dict[str, object] = {}
_lock = threading.Lock()

# GPT 协议注册（邮箱 OTP/passwordless）的等待上限。
REGISTRATION_OTP_TIMEOUT_SECONDS = 180
REGISTERED_REAUTH_OTP_TIMEOUT_SECONDS = REGISTRATION_OTP_TIMEOUT_SECONDS
REGISTRATION_OTP_TIMEOUT_MIN_SECONDS = 10
REGISTRATION_OTP_TIMEOUT_MAX_SECONDS = 600
REGISTERED_REAUTH_OTP_MAX_SECONDS = REGISTRATION_OTP_TIMEOUT_MAX_SECONDS


def _run_registration_finalizer(run_id: str) -> None:
    """Release resources owned by a registration after every exit path."""
    with _lock:
        callback = _run_finalizers.pop(run_id, None)
    if callback is None:
        return
    try:
        callback()
    except Exception:
        logging.getLogger("registrar").exception(
            "注册任务收尾回调执行失败: run_id=%s", run_id
        )


def normalize_otp_timeout(value=None) -> int:
    """Return an adjustable mailbox OTP wait clamped to the supported range."""
    try:
        timeout = int(value)
    except (TypeError, ValueError):
        timeout = REGISTRATION_OTP_TIMEOUT_SECONDS
    return max(
        REGISTRATION_OTP_TIMEOUT_MIN_SECONDS,
        min(timeout, REGISTRATION_OTP_TIMEOUT_MAX_SECONDS),
    )


def _emit_status(run_id: str, kind: str, payload: dict | str = ""):
    """前端约定：以 `__EVENT__:` 开头的行被解析成 JSON 状态事件。"""
    q = _run_queues.get(run_id)
    if q is None:
        return
    body = dict(payload) if isinstance(payload, dict) else {"message": str(payload)}
    body = sanitize_observable(body)
    body["kind"] = kind
    q.put("__EVENT__:" + json.dumps(body, ensure_ascii=False))


# 网络/环境层错误特征：命中任一就把号放回 available（号本身没问题，是环境炸了）
_NETWORK_ERROR_PATTERNS = [
    "tls", "ssl", "sslerror", "connection", "connect error", "timeout", "timed out",
    "proxy", "socks", "dns", "name resolution", "name or service",
    "cloudflare", "just a moment", "403 forbidden",
    "csrf token 获取失败", "csrf token 失败",
    "/sentinel/req", "sentinel /req", "sentinel quickjs",
    "check_proxy 失败", "网络预检查",
    "curl: (35)", "curl: (28)", "curl: (6)", "curl: (7)",
    "remote disconnected", "connection reset", "connection aborted",
    "max retries exceeded",
    "invalid_state",
    "chrome-error://chromewebdata/", "http 500",
]


def classify_error(err: str, mail_source: str = "") -> str:
    """分类错误：'network'（环境/代理问题，号无辜）/ 'account'（号本身有问题）/ 'unknown'."""
    s = (err or "").lower()

    if mail_source == "icloud_relay" and any(
        marker in s
        for marker in (
            "failure_cause=relay_mailbox_missing",
            "failure_cause=relay_link_unauthorized",
        )
    ):
        return "account"

    if (
        mail_source == "icloud_relay"
        and "failure_phase=otp_wait" in s
        and "chrome-error://chromewebdata/" not in s
    ):
        if "failure_cause=relay_sync_unavailable" in s:
            return "network"
        return "account"

    if "failure_cause=auth_session_missing" in s:
        return "account"
    if "error_code=account_deactivated" in s:
        return "account"

    primary_exception = re.search(
        r"\bexception_type=([a-z_][a-z0-9_]{0,79})\b",
        s,
    )
    if primary_exception:
        exception_name = primary_exception.group(1)
        if exception_name in {
            "timeouterror", "timeoutexception", "connectionerror",
            "connectionreseterror", "connectionabortederror",
            "connecttimeout", "readtimeout", "readtimeouterror", "proxyerror", "sslerror",
        }:
            return "network"
        if exception_name not in {"error", "exception", "runtimeerror"}:
            return "unknown"

    account_patterns = [
        "wrong_email_otp_code", "account_deactivated", "invalid_grant", "imap xoauth2",
        "outlook imap account unusable", "user is authenticated but not connected",
        "outlook refresh failed", "authentication failed", "authenticate failed",
        "outlook otp timeout", "registration_disallowed",
        "已有账号", "账号被", "refresh_token 失效",
    ]
    if mail_source:
        try:
            exempt = get_provider_class(mail_source).accepts_existing_account
        except MailProviderError:
            exempt = False
        if exempt and "已有账号" in account_patterns:
            account_patterns.remove("已有账号")

    if any(p in s for p in account_patterns):
        return "account"
    if any(p in s for p in _NETWORK_ERROR_PATTERNS):
        return "network"
    return "unknown"


def start_registration(
    account: dict,
    options: dict,
    *,
    required_registered_emails: list[str] | None = None,
    claim_account_email: str = "",
    on_finished=None,
) -> str:
    """启动一次 GPT 协议注册任务，返回 run_id。

    唯一执行后端：`grt_engine` -> `/opt/register-engine-main` 的 `sms_tool`
    （`--registration-driver protocol --registration-mode passwordless`）。
    """
    from . import grt_engine

    if not grt_engine.should_handle(account, options):
        kind = str((account or {}).get("kind") or (options or {}).get("mail_source") or "").strip().lower()
        raise ValueError(
            f"不支持的邮箱来源/注册后端: {kind or 'unknown'}；"
            "当前仅支持 GPT 协议注册引擎（outlook / icloud_relay 邮箱来源）"
        )
    return grt_engine.start_registration(
        account,
        options,
        required_registered_emails=required_registered_emails,
        claim_account_email=claim_account_email,
        on_finished=on_finished,
    )


def get_run_queue(run_id: str) -> Optional[queue.Queue]:
    return _run_queues.get(run_id)


def remove_run_queue(run_id: str) -> None:
    with _lock:
        _run_queues.pop(run_id, None)
