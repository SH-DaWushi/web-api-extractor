"""Playwright/CDP network capture with immediate redaction and JSONL flushes."""

from __future__ import annotations

import asyncio
import base64
import json
import mimetypes
import time
from pathlib import Path
from typing import Any

from . import dialog
from .domain import same_site
from .proxy_env import (
    DEFAULT_PROXY_MODE,
    auto_fallback_notice,
    both_modes_failed_detail,
    browser_proxy_args,
    fallback_proxy_mode,
    proxy_failure_hint,
    proxy_failure_kind,
)
from .redaction import (
    STANDARD,
    RedactionPolicy,
    is_auth_candidate,
    redact_headers,
    redact_payload,
    redact_response_body,
    redact_url_query,
)
from .storage import SessionStore, utc_now


# Chromium M117+ 把 Cookie/Sec-* 等「浏览器合成头」从 requestWillBeSent 移到
# requestWillBeSentExtraInfo。两个事件共用 requestId，ExtraInfo 通常先到。
# 未配对的 ExtraInfo 缓存上限与存活时长（防止长会话内存膨胀）。
_MAX_PENDING_EXTRA = 2048
_PENDING_EXTRA_TTL = 300.0


def _merge_headers(base: dict[str, Any] | None, extra: dict[str, Any] | None) -> dict[str, Any]:
    """合并两批头，大小写不敏感；ExtraInfo（Cookie/Sec-* 的权威来源）优先。"""
    merged: dict[str, tuple[str, Any]] = {}
    for source in (base, extra):
        for name, value in (source or {}).items():
            merged[name.lower()] = (name, value)
    return {name: value for name, value in merged.values()}


class CaptureSession:
    _CONFIRM_PROMPT = (
        "已在浏览器里完成登录？\n\n"
        "是 = 开始记录抓包\n"
        "否 = 还没登好（浏览器保持打开）"
    )

    def __init__(
        self,
        session_id: str,
        url: str,
        store: SessionStore,
        response_limit: int,
        idle_timeout: int,
        auth_state_path: str | None = None,
        *,
        policy: RedactionPolicy | None = None,
        over_limit_behavior: str = "drop",
        script_save_limit: int = 2 * 1024 * 1024,
        max_queue_bytes: int = 64 * 1024 * 1024,
        proxy_mode: str = DEFAULT_PROXY_MODE,
    ) -> None:
        self.session_id = session_id
        self.url = url
        self.store = store
        # 0 = 不限制（改造后新增的语义：此前 0 会被配置校验直接拒绝）。
        self.response_limit = response_limit
        self.idle_timeout = idle_timeout
        self.auth_state_path = auth_state_path
        # 脱敏策略在会话创建时固定：中途改设置不会让同一次抓包前后写法不一致。
        self.policy = policy or STANDARD
        self.over_limit_behavior = over_limit_behavior
        self.script_save_limit = script_save_limit
        self.status = "authenticating" if not auth_state_path else "capturing"
        self.auth_ready = bool(auth_state_path)
        # 仅上报：目标域上是否出现名字像凭据的 Cookie。**不驱动状态流转**——
        # 何时开始记录只由显式确认决定（confirm_login_ready）。
        self.auth_evidence = False
        # 确认对话框是否正在显示：用于拒绝重复弹出。
        self.dialog_open = False
        self.stop_reason: str | None = None
        self.pause_reason: str | None = None
        self.endpoint_count = 0
        self.started_at = time.monotonic()
        self.last_activity = self.started_at
        self.browser: Any = None
        self.context: Any = None
        self.pages: set[Any] = set()
        self.cdp_sessions: dict[Any, Any] = {}
        self.request_targets: dict[str, Any] = {}
        self.request_meta: dict[str, dict[str, Any]] = {}
        # requestId -> 已写入 capture.jsonl 的 request 事件；ExtraInfo 后到时原地补丁。
        self.emitted_requests: dict[str, dict[str, Any]] = {}
        # requestId -> (monotonic, ExtraInfo headers)；ExtraInfo 先到时暂存待配对。
        self.pending_extra: dict[str, tuple[float, dict[str, Any]]] = {}
        # ExtraInfo 已到、requestWillBeSent 未到：合并逻辑交给 on_request 处理，
        # 这里只需在 on_request 取用后清理，避免长会话内存泄漏。
        self.event_queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self.writer_task: asyncio.Task[Any] | None = None
        self.idle_task: asyncio.Task[Any] | None = None
        self.login_task: asyncio.Task[Any] | None = None
        self.stop_lock = asyncio.Lock()
        self.script_bytes = 0
        # 启动阶段与清理原因：失败时能说清「卡在哪一步」「是否已清理」。
        self.startup_phase: str = "init"
        self.cleanup_reason: str | None = None
        # 队列内存预算与丢弃计数（超预算时丢最旧的事件）。
        self.max_queue_bytes = max_queue_bytes
        self.queued_bytes = 0
        self.dropped_events = 0
        self.stored_bytes = 0
        # 代理模式：auto（先直连，代理类失败自动回退系统代理）/ direct / system。
        self.proxy_mode = proxy_mode
        self.proxy_fallback: dict[str, Any] | None = None

    @property
    def directory(self) -> Path:
        return self.store.session_path(self.session_id)

    @property
    def capture_path(self) -> Path:
        return self.directory / "capture.jsonl"

    async def start(self) -> None:
        """打开浏览器并导航到目标页。

        任何一个环节失败都必须**收拾干净再抛**：改造前这是一条直线，只要
        ``launch`` / ``new_context`` / ``goto`` 中途抛异常，已经起的三个后台任务
        （writer / idle / login）与 playwright 驱动进程就会残留——下一次抓包时
        你会看到多出来的 Chromium、停不掉的会话，而日志里只有一个原始的 Playwright 错误。
        """
        from playwright.async_api import async_playwright

        if self.auth_state_path and Path(self.auth_state_path).exists():
            self.status = "capturing"
            self.auth_ready = True
        else:
            self.status = "authenticating"
            self.auth_ready = False
        self.directory.mkdir(parents=True, exist_ok=True)
        # 记下卡在哪一步，便于排错时区分「浏览器没起来」与「目标站点打不开」。
        self.startup_phase = "writer"
        try:
            self.writer_task = asyncio.create_task(self._writer())
            self.idle_task = asyncio.create_task(self._idle_monitor())
            if not self.auth_ready:
                self.login_task = asyncio.create_task(self._login_monitor())
            self.startup_phase = "playwright"
            self.playwright = await async_playwright().start()
            state = self.auth_state_path if self.auth_state_path and Path(self.auth_state_path).exists() else None
            try:
                await self._open_browser_and_first_page(self.proxy_mode, state)
            except BaseException as first_error:
                # auto 模式下，若失败信息**像代理问题**，改用系统代理重试**一次**。
                # 这是本项目最容易踩的坑：Chromium 静默跟随系统代理时，请求被代理吃掉
                # 只表现为 net::ERR_EMPTY_RESPONSE，看起来像目标站挂了。
                retry_mode = fallback_proxy_mode(self.proxy_mode)
                if retry_mode is None or proxy_failure_kind(first_error) is None:
                    hint = proxy_failure_hint(first_error, mode=self.proxy_mode)
                    if hint:
                        raise type(first_error)(f"{first_error}\n\n{hint}") from first_error
                    raise
                # 先把上一轮可能留下的浏览器/上下文清掉，否则会同时开两个 Chromium。
                await self._close_browser_only()
                try:
                    await self._open_browser_and_first_page(retry_mode, state)
                except BaseException as second_error:
                    raise RuntimeError(both_modes_failed_detail(
                        self.proxy_mode, retry_mode, first_error, second_error)) from second_error
                self.proxy_fallback = {
                    "from": self.proxy_mode,
                    "to": retry_mode,
                    "first_error": " ".join(str(first_error).split())[:300],
                    "notice": auto_fallback_notice(self.proxy_mode, retry_mode),
                }
            self.startup_phase = "ready"
        except BaseException:
            await self._cleanup(reason="startup_failed")
            raise

    async def _open_browser_and_first_page(self, mode: str, state: Any) -> None:
        """按给定代理模式启动浏览器并导航到目标页。

        抽成独立方法是为了让 auto 回退能**重放整个流程**——改造前这段是内联的，
        想重试只能复制一遍，两份实现必然漂移。
        """
        self.startup_phase = "launch"
        self.browser = await self.playwright.chromium.launch(
            headless=False, args=browser_proxy_args(mode))
        # Issue #14: 不再向目标页面注入任何脚本（原页内控制条已移除）。
        # 减少侵入、避免被目标站检测，也让 CSP/iframe 场景不再有失效面。
        self.startup_phase = "context"
        # no_viewport=True：Playwright 默认给页面一个固定的 1280x720 viewport，用户拖动
        # 窗口时 viewport **不跟随**，页面因此不重排——响应式站点还会以移动端/窄屏布局
        # 渲染，连带着把抓到的内容也变了。设为 True 后 viewport 跟随真实窗口，
        # 和普通浏览器行为一致。**这个修复曾丢失过一次**：它以「独立分支上的加固」形式
        # 存在过，但从未合入 main，于是这个 bug 又回来了。
        #
        # ignore_https_errors=True：抓包目标常是自签名证书的内网设备，不放开校验则
        # 第一个 goto 就失败，表现为「浏览器一闪就没了」。
        self.context = await self.browser.new_context(
            storage_state=state, ignore_https_errors=True, no_viewport=True)
        # Issue #13: 用户直接关闭浏览器时自动收尾。
        self.browser.on("disconnected", lambda *_: asyncio.create_task(self._on_browser_closed()))
        self.context.on("page", lambda page: asyncio.create_task(self.attach_page(page)))
        self.startup_phase = "page"
        page = await self.context.new_page()
        await self.attach_page(page)
        self.startup_phase = "navigate"
        await page.goto(self.url, wait_until="domcontentloaded", timeout=30000)

    async def _close_browser_only(self) -> None:
        """只关闭浏览器与上下文，保留 playwright 驱动（供代理回退时重用）。"""
        try:
            if self.context is not None:
                await self.context.close()
        except Exception:
            pass
        self.context = None
        try:
            if self.browser is not None:
                await self.browser.close()
        except Exception:
            pass
        self.browser = None
        self.pages.clear()
        self.cdp_sessions.clear()

    async def _cleanup(self, reason: str = "cleanup") -> None:
        """释放这个会话持有的全部资源。**幂等**：重复调用安全。

        ``stop()`` 与 ``start()`` 的失败路径共用这一份实现——两份各自实现会像
        auth.py / capture.py 那份登录判定一样「修一漏二」。
        """
        self.status = "stopping" if self.status not in {"stopped", "failed"} else self.status
        # 1. 让 writer 收尾并落盘（它负责把队列里的事件写完）
        try:
            if self.writer_task is not None and not self.writer_task.done():
                await self.event_queue.put(None)
                await asyncio.wait_for(self.writer_task, timeout=10)
        except (asyncio.TimeoutError, asyncio.CancelledError, Exception):
            pass
        if self.writer_task is not None and not self.writer_task.done():
            self.writer_task.cancel()
        # 2. 取消常驻监控任务
        for task in (self.idle_task, self.login_task):
            if task is not None and not task.done():
                task.cancel()
        # 3. 关闭上下文、浏览器与 playwright 驱动进程（顺序不能反）
        try:
            if self.context is not None:
                await self.context.close()
        except Exception:
            pass
        try:
            if self.browser is not None:
                await self.browser.close()
        except Exception:
            pass
        self.browser = None
        self.context = None
        try:
            playwright = getattr(self, "playwright", None)
            if playwright is not None:
                await playwright.stop()
        except Exception:
            pass
        self.playwright = None
        self.pages.clear()
        self.cdp_sessions.clear()
        self.emitted_requests.clear()
        self.pending_extra.clear()
        self.request_targets.clear()
        self.request_meta.clear()
        self.cleanup_reason = reason

    @property
    def has_live_resources(self) -> bool:
        """是否还持有任何需要释放的资源（供测试与诊断使用）。"""
        tasks = [t for t in (self.writer_task, self.idle_task, self.login_task)
                 if t is not None and not t.done()]
        return bool(tasks or self.browser is not None or getattr(self, "playwright", None) is not None)

    def mark_auth_ready(self) -> None:
        self.auth_ready = True
        if self.status == "authenticating":
            self.status = "capturing"
            self.pause_reason = None

    async def _enter_capturing(self) -> None:
        """登录完成：开始记录。"""
        self.mark_auth_ready()
        self.last_activity = time.monotonic()

    async def _on_browser_closed(self) -> None:
        """Issue #13: 用户关闭浏览器 → 自动收尾，保留已抓数据。

        此前无此处理：会话卡在 capturing、元数据不落盘、list_sessions 看不到它，
        用户会以为整轮采集白干（实际 capture.jsonl 是逐条落盘、数据完整的）。
        """
        if self.status in {"stopped", "failed", "stopping"}:
            return
        prev = self.status
        try:
            # 复用 stop() 的收尾流程；stop() 内部对 browser.close() 是幂等的。
            await self.stop("browser_closed")
        except Exception as exc:  # 收尾失败也要保证状态与元数据可用
            self.status = "stopped"
            self.stop_reason = "browser_closed"
            self.pause_reason = f"auto_stop_error:{type(exc).__name__}"
            try:
                self.store.write_metadata(self.session_id, self.metadata())
            except OSError:
                pass
        # 记录一条可读提示，随 list_sessions 一并返回
        try:
            meta = self.store.read_metadata(self.session_id) or {}
            size = self.capture_path.stat().st_size if self.capture_path.exists() else 0
            meta["captured_bytes"] = size
            meta["recovered"] = size > 0
            meta["recovered_hint"] = (
                f"检测到浏览器已关闭（原状态 {prev}），已自动收尾。"
                f"已落盘 {size / 1024:.1f} KB 数据，可直接对该会话调用 analyze_traffic。"
            )
            meta.setdefault("status_history", []).append(
                {"status": "stopped", "ts": utc_now(), "reason": "browser_closed"}
            )
            self.store.write_metadata(self.session_id, meta)
        except OSError:
            pass

    async def _login_monitor(self) -> None:
        """只观察登录旁证，**从不自动开始记录**。

        旧实现沿用「目标域上出现名字像凭据的 Cookie，稳定 5 秒」就自动
        ``_enter_capturing()``。但登录页**自己就会设** JSESSIONID /
        JSESSIONID / PHPSESSID，于是 ``start_capture`` 之后约 6 秒——
        用户人还在登录页——会话就翻成 ``capturing``；Agent 轮询到 capturing,
        自然以为可以往下走。（这段注释过去还声称「与 auth.py 同一证据标准」，
        其实从未同步 Issue #20 的 Cookie 基线比对，两份实现早已分叉。）

        现在这里只把观察结果写进 ``auth_evidence``，由 ``get_capture_status``
        上报给 Agent 作参考；真正开始记录必须显式确认：
        ``confirm_login_ready(session_id)``（Agent 问过用户之后再调）。
        """
        from urllib.parse import urlparse as _urlparse

        target_host = _urlparse(self.url).hostname or ""
        while self.status == "authenticating":
            await asyncio.sleep(1)
            if not getattr(self, "context", None):
                continue
            try:
                cookies = await self.context.cookies()
                self.auth_evidence = any(
                    any(marker in (c.get("name") or "").lower() for marker in ("token", "session", "sid", "auth"))
                    and same_site(c.get("domain") or "", target_host)
                    for c in cookies
                )
            except Exception:
                pass

    async def request_confirm_dialog(self) -> dict[str, Any]:
        """按需弹出系统确认对话框，用户点「是」才开始记录。

        与 ``confirm_login_ready`` 等价，只是把「问用户」这一步交给系统对话框，
        供 Agent 不便在对话里询问时使用（例如用户要求用弹窗）。语义与登录环节
        ``LoginManager.request_confirm_dialog`` 保持一致：

        * 只在调用方明确请求时弹出；
        * 「否」不丢弃——会话保持 ``authenticating``，可再次请求弹出；
        * 已不在等待登录态的会话直接拒绝，不弹出必然变成死物的对话框。
        """
        if self.status != "authenticating":
            return {"success": False, "error": "not_authenticating", "status": self.status,
                    "message": "会话已不在等待登录态，不会弹出会变成死物的对话框。"}
        if self.dialog_open:
            return {"success": False, "error": "dialog_already_open", "status": self.status}

        self.dialog_open = True
        try:
            answer = await dialog.run_blocking(self._ask_native)
        finally:
            self.dialog_open = False

        if answer is None:
            return {"success": False, "error": "dialog_unavailable", "status": self.status,
                    "message": "无法显示系统对话框，请在对话里直接向用户确认后调用 confirm_login_ready。"}
        if not answer:
            return {"success": True, "confirmed": False, "status": self.status,
                    "message": "用户表示还没登录完成；浏览器保持打开，可稍后再次请求确认。"}
        # 对话框开着的时候用户可能直接关掉了浏览器（_on_browser_closed 已收尾），
        # 此时不能把已结束的会话翻回去继续记录。
        if self.status != "authenticating":
            return {"success": False, "error": "session_no_longer_authenticating",
                    "status": self.status, "stop_reason": self.stop_reason}
        await self._enter_capturing()
        return {"success": True, "confirmed": True, "session_id": self.session_id,
                "status": self.status}

    def _ask_native(self) -> bool | None:
        """弹出阻塞式确认对话框（与登录环节共用 dialog 模块的实现）。"""
        return dialog.ask_yes_no(self._CONFIRM_PROMPT, dialog.DEFAULT_TITLE)

    async def attach_page(self, page: Any) -> None:
        if page in self.pages:
            return
        self.pages.add(page)
        # Issue #14: 不再暴露 __mcp_control 绑定（页内控制条已移除）
        cdp = await self.context.new_cdp_session(page)
        self.cdp_sessions[page] = cdp
        await cdp.send("Network.enable")
        await cdp.send("Network.setCacheDisabled", {"cacheDisabled": True})
        await cdp.send("Runtime.enable")
        await cdp.send("Target.setAutoAttach", {"autoAttach": True, "flatten": True, "waitForDebuggerOnStart": False})
        cdp.on("Network.requestWillBeSent", lambda event: asyncio.create_task(self.on_request(event, cdp)))
        # Issue #1: M117+ 的 Cookie/Sec-* 合成头只在 ExtraInfo 事件里，必须一并订阅。
        cdp.on("Network.requestWillBeSentExtraInfo", lambda event: asyncio.create_task(self.on_request_extra_info(event, cdp)))
        cdp.on("Network.responseReceived", lambda event: asyncio.create_task(self.on_response(event, cdp)))
        cdp.on("Network.loadingFinished", lambda event: asyncio.create_task(self.on_finished(event, cdp)))
        cdp.on("Network.loadingFailed", lambda event: asyncio.create_task(self.emit({"type": "loading_failed", **event})))
        cdp.on("Network.webSocketCreated", lambda event: asyncio.create_task(self.emit({"type": "websocket", **event})))

    def _redacted_headers(self, headers: dict[str, Any] | None) -> dict[str, str]:
        """合并后的头必须统一走 redact_headers——Cookie 脱敏成 ``name=***``，
        analyzer 正是靠它提取 cookie_names 判定站点鉴权。"""
        return redact_headers(headers or {}, self.policy)

    def _redacted_url(self, url: Any) -> Any:
        """按策略抹掉 URL query 里的凭据值（仅 strict / custom 开启时生效）。

        路径与参数名保持不变，端点归并因此不受影响。
        """
        return redact_url_query(url, self.policy) if isinstance(url, str) else url

    async def on_request(self, event: dict[str, Any], cdp: Any) -> None:
        if self.status != "capturing":
            return
        self.last_activity = time.monotonic()
        request = event.get("request", {})
        body = request.get("postData")
        redacted_body, token_paths, shape_meta = redact_payload(body, self.policy)
        request_id = event.get("requestId", "")
        # Issue #1: 合并 requestWillBeSent 与（通常先到的）ExtraInfo 里的头。
        extra = self._take_pending_extra(request_id)
        extra_headers = (extra or {}).get("headers", {}) if isinstance(extra, dict) else {}
        record = {
            "type": "request", "ts": utc_now(), "requestId": request_id,
            "url": self._redacted_url(request.get("url")), "method": request.get("method"),
            "headers": self._redacted_headers(_merge_headers(request.get("headers", {}), extra_headers)),
            "postData": redacted_body,
            "resourceType": event.get("type"), "auth_candidate": is_auth_candidate(request.get("url", ""), body),
            "token_paths": token_paths,
            "redaction_meta": shape_meta,
        }
        # ExtraInfo 后到时会原地补丁这条记录，writer 需要拿到同一对象引用。
        self.request_targets[request_id] = cdp
        self.request_meta[request_id] = {"url": request.get("url", ""), "resourceType": event.get("type")}
        self.emitted_requests[request_id] = record
        await self.emit(record)
        if event.get("hasUserGesture") and request.get("url", "").startswith("http"):
            self.endpoint_count += 1

    def _take_pending_extra(self, request_id: str) -> dict[str, Any] | None:
        """取走并清理暂存的 ExtraInfo（附带过期清理，防止无配对的请求泄漏）。"""
        self._prune_pending_extra()
        entry = self.pending_extra.pop(request_id, None)
        return entry[1] if entry else None

    def _prune_pending_extra(self) -> None:
        now = time.monotonic()
        for key in [k for k, (ts, _) in self.pending_extra.items() if now - ts > _PENDING_EXTRA_TTL]:
            del self.pending_extra[key]
        # 极端情况下（ExtraInfo 永远等不到 requestWillBeSent）按 FIFO 丢弃最旧的。
        while len(self.pending_extra) > _MAX_PENDING_EXTRA:
            del self.pending_extra[next(iter(self.pending_extra))]

    async def on_request_extra_info(self, event: dict[str, Any], cdp: Any) -> None:
        """Chromium M117+ 的 Cookie/Sec-* 等浏览器合成头只在此事件中出现。

        时序：ExtraInfo 通常早于 requestWillBeSent 到达，此时暂存待配对；
        若 requestWillBeSent 已经发出记录（ExtraInfo 后到的少数情况），
        直接对已入队/已落盘的 request 记录做**原地补丁**并补发一条
        ``headers_patch`` 事件——writer 按引用读取，故两种时序都能覆盖。
        """
        if self.status != "capturing":
            return
        request_id = event.get("requestId", "")
        headers = event.get("headers", {}) or {}
        if not request_id:
            return
        record = self.emitted_requests.get(request_id)
        if record is None:
            self.pending_extra[request_id] = (time.monotonic(), event)
            self._prune_pending_extra()
            return
        merged = self._redacted_headers(_merge_headers(record.get("headers"), headers))
        if merged == record.get("headers"):
            return  # 无新增（如纯重定向重发），不必产生噪音事件
        record["headers"] = merged
        await self.emit({"type": "headers_patch", "ts": utc_now(), "requestId": request_id,
                         "headers": merged, "reason": "requestWillBeSentExtraInfo_late"})

    async def on_response(self, event: dict[str, Any], cdp: Any) -> None:
        if self.status != "capturing":
            return
        response = event.get("response", {})
        await self.emit({
            "type": "response", "ts": utc_now(), "requestId": event.get("requestId"),
            "status": response.get("status"), "url": self._redacted_url(response.get("url")),
            "headers": redact_headers(response.get("headers", {}), self.policy),
            "mimeType": response.get("mimeType"), "resourceType": event.get("type"),
        })

    async def on_finished(self, event: dict[str, Any], cdp: Any) -> None:
        if self.status != "capturing":
            return
        request_id = event.get("requestId")
        try:
            body_result = await cdp.send("Network.getResponseBody", {"requestId": request_id})
            body = body_result.get("body", "")
            encoded = body_result.get("base64Encoded", False)
            if encoded:
                decoded = base64.b64decode(body)
                size = len(decoded)
            else:
                decoded = body.encode("utf-8")
                size = len(body.encode("utf-8"))
            meta = self.request_meta.get(request_id, {})
            if meta.get("resourceType") in {"Script", "Document"} and decoded:
                scripts_dir = self.directory / "scripts"
                scripts_dir.mkdir(parents=True, exist_ok=True)
                script_path = scripts_dir / f"{request_id.replace(':', '_')}.js"
                # script_save_limit = 0 表示不限制（加密检测可能要看完整 JS 找公钥）。
                if self.script_save_limit > 0:
                    script_path.write_bytes(decoded[: self.script_save_limit])
                else:
                    script_path.write_bytes(decoded)
            # 响应体上限：0 = 不限制。超限时按 over_limit_behavior 处理：
            #   drop     整条丢弃，只留元数据（改造前的行为，默认）；
            #   truncate 保留前 N 字节并标记 body_truncated（有内容总比没有强）；
            #   store    完整保留（等价于上限填 0，但保留「本应收紧」的语义）。
            over_limit = self.response_limit > 0 and size > self.response_limit
            behavior = self.over_limit_behavior if over_limit else "store"
            if behavior == "drop":
                await self.emit({"type": "response_body", "requestId": request_id, "body": None,
                                 "body_truncated": True, "body_dropped": True,
                                 "size": size, "stored_size": 0, "base64Encoded": encoded,
                                 "over_limit_behavior": "drop"})
            elif behavior == "truncate":
                if encoded:
                    kept_body = base64.b64encode(decoded[: self.response_limit]).decode("ascii")
                    kept_size = len(decoded[: self.response_limit])
                else:
                    kept_text = decoded[: self.response_limit].decode("utf-8", errors="replace")
                    kept_body = kept_text
                    kept_size = len(kept_text.encode("utf-8"))
                await self.emit({"type": "response_body", "requestId": request_id, "body": kept_body,
                                 "body_truncated": True, "body_dropped": False,
                                 "size": size, "stored_size": kept_size, "base64Encoded": encoded,
                                 "over_limit_behavior": "truncate"})
            else:
                # 完整保留。strict / custom 开启 response_body 时才对 **JSON** 体脱敏，
                # 且脱敏后原始格式会变（重新紧凑序列化）——这是 strict 的已知代价。
                stored_body = body
                if not encoded:
                    stored_body = redact_response_body(body, self.policy)
                await self.emit({"type": "response_body", "requestId": request_id, "body": stored_body,
                                 "body_truncated": False, "body_dropped": False,
                                 "size": size, "stored_size": size, "base64Encoded": encoded,
                                 "over_limit_behavior": "store"})
        except Exception as exc:
            await self.emit({"type": "response_body", "requestId": request_id, "body_unavailable_reason": type(exc).__name__})
        finally:
            # 请求结束：释放 Issue #1 的配对缓存，避免长会话内存泄漏。
            self.emitted_requests.pop(request_id, None)
            self.pending_extra.pop(request_id, None)

    def _event_cost(self, event: dict[str, Any]) -> int:
        """粗略估计一条事件在内存里的体积（字节）。

        只需要「同量级」：用途是给队列设总量预算，不是精确计量。
        响应体是唯一可能很大的字段，优先按它的长度算，其余按事件条数计一个常数。
        """
        body = event.get("body")
        if isinstance(body, str):
            return len(body) + 512
        return 512

    async def emit(self, event: dict[str, Any]) -> None:
        """把事件放进写入队列；**超出内存预算时丢最旧的并计数**。

        改造前队列无上限：上限设成 0（不限制）或 store 之后，一个大响应就能让队列
        堆到几百 MB，而磁盘写入是分批的。这里给队列一个总字节预算，超了就丢最旧的
        事件——丢掉的条数会落到会话元数据里，不会无声无息。
        """
        if self.status != "capturing":
            return
        cost = self._event_cost(event)
        if self.queued_bytes + cost > self.max_queue_bytes and not self.event_queue.empty():
            # 丢最旧的，直到腾出空间（单条就超预算时允许它独自进队，否则会永远丢不完）
            while (not self.event_queue.empty()
                   and self.queued_bytes + cost > self.max_queue_bytes):
                try:
                    dropped = self.event_queue.get_nowait()
                    self.queued_bytes -= self._event_cost(dropped)
                    self.dropped_events += 1
                except asyncio.QueueEmpty:
                    break
        self.queued_bytes += cost
        await self.event_queue.put(event)

    async def _writer(self) -> None:
        batch: list[dict[str, Any]] = []
        batch_cost = 0
        while True:
            try:
                item = await asyncio.wait_for(self.event_queue.get(), timeout=1)
            except asyncio.TimeoutError:
                item = None
            if item is not None:
                # 出队即归还预算，否则队列会「进得去、出不来」，越跑越满。
                self.queued_bytes = max(0, self.queued_bytes - self._event_cost(item))
                batch.append(item)
                batch_cost += self._event_cost(item)
            # 批次也按体积切：50 条大响应一起序列化会瞬间吃掉一大块内存。
            if batch and (len(batch) >= 50 or batch_cost >= 8 * 1024 * 1024 or item is None):
                with self.capture_path.open("a", encoding="utf-8") as stream:
                    for event in batch:
                        stream.write(json.dumps(event, ensure_ascii=False) + "\n")
                    stream.flush()
                batch.clear()
                batch_cost = 0
            if item is None and self.status == "stopping" and self.event_queue.empty():
                break

    async def _idle_monitor(self) -> None:
        while self.status in {"capturing", "paused"}:
            await asyncio.sleep(1)
            if self.status == "capturing" and time.monotonic() - self.last_activity >= self.idle_timeout:
                await self.pause("idle_timeout")

    # Issue #14: 页内控制条已移除，control() / _broadcast_state() 一并删除。
    # 认证完成只由**显式确认**决定：confirm_login_ready()（Agent 问过用户后调用）。
    # _login_monitor() 只把登录旁证写进 auth_evidence 供上报，不驱动状态流转。
    # 采集结束由「用户关闭浏览器」自动触发（见 _on_browser_closed）。

    async def pause(self, reason: str) -> None:
        if self.status != "capturing":
            return
        self.status = "paused"
        self.pause_reason = reason

    async def resume(self) -> None:
        if self.status != "paused":
            return
        self.status = "capturing"
        self.pause_reason = None
        self.last_activity = time.monotonic()

    async def stop(self, reason: str = "agent_requested") -> dict[str, Any]:
        async with self.stop_lock:
            if self.status in {"stopped", "failed"}:
                return self.metadata()
            self.stop_reason = reason
            await self._cleanup(reason=reason)
            self.status = "stopped"
            self.store.write_metadata(self.session_id, self.metadata())
            return self.metadata()

    def metadata(self) -> dict[str, Any]:
        metadata = {
            "session_id": self.session_id, "url": self.url, "status": self.status,
            "stop_reason": self.stop_reason, "pause_reason": self.pause_reason,
            "endpoint_count": self.endpoint_count, "created_at": utc_now(),
            "auth_state_path": self.auth_state_path, "auth_evidence": self.auth_evidence,
            # 抓包时用的设置快照摘要——事后能说清「这份数据是在什么模式下抓的」。
            "redaction_level": self.policy.level_name,
            "capture_settings": {
                "response_body_limit": self.response_limit,
                "over_limit_behavior": self.over_limit_behavior,
                "script_save_limit": self.script_save_limit,
                "max_queue_bytes": self.max_queue_bytes,
                "proxy_mode": self.proxy_mode,
            },
            # 丢弃/截断计数：内容丢失必须可见，而不是让人事后才发现「怎么少了一截」。
            "dropped_events": self.dropped_events,
            "queued_bytes": self.queued_bytes,
        }
        if self.proxy_fallback:
            metadata["proxy_fallback"] = self.proxy_fallback
            metadata["proxy_fallback_note"] = self.proxy_fallback.get("notice")
        if self.dropped_events:
            metadata["dropped_events_note"] = (
                f"写入队列超出内存预算（{self.max_queue_bytes // 1024} KB），"
                f"已丢弃最旧的 {self.dropped_events} 条事件。"
                "如需完整保留，可调大 capture.max_queue_bytes 或分批抓包。"
            )
        if not self.policy.active:
            metadata["redaction_full"] = True
            metadata["warning"] = (
                "本会话使用「完整保留」模式：capture.jsonl 含真实凭据与业务数据，"
                "请仅用于测试账号与测试数据，分享前先人工清洗。"
            )
        return metadata