# -*- coding: utf-8 -*-
"""回归测试：抓包浏览器的窗口/代理行为（两个都曾「修好后又丢了」）。

## 为什么会有这个文件

`no_viewport=True` 和 `ignore_https_errors=True` 曾经被修过，修在**另一条分支**上
（`release/stage-2026-09` 的 `c079b55`），那条分支从未合入 main。于是：

- 用户拖动浏览器窗口时，Playwright 的固定 1280x720 viewport 不跟随，**页面不重排**；
- 响应式站点还会以窄屏布局渲染，连抓到的内容都变了；
- 自签名证书的内网站点第一个 goto 就失败，表现为「浏览器一闪就没了」。

这两条**没有任何测试守护**——所以它们能悄悄消失。本文件就是那个守护。

## 还覆盖代理回退

Chromium 不加参数时会**静默跟随系统代理**，请求被代理吃掉只回报
`net::ERR_EMPTY_RESPONSE`（看起来像目标站挂了）。默认 `auto`：先直连，代理类失败
自动改用系统代理重试一次。这条同样没有任何测试。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.capture import CaptureSession  # noqa: E402
from webapi_extractor.proxy_env import (  # noqa: E402
    BUILTIN_DIRECT_ARG,
    DEFAULT_PROXY_MODE,
    PROXY_MODES,
    browser_proxy_args,
    fallback_proxy_mode,
    proxy_failure_hint,
    proxy_failure_kind,
)
from webapi_extractor.storage import SessionStore  # noqa: E402


# --------------------------------------------------------------------------- #

class _FakeCDP:
    def on(self, *a, **k):
        pass

    async def send(self, *a, **k):
        pass

class TestViewportAndCert:
    """**核心回归**：窗口尺寸必须跟随真实窗口，自签名证书必须放行。"""

    def test_new_context_gets_no_viewport(self, monkeypatch, tmp_path: Path):
        """no_viewport=True 缺少时，拖窗口页面不重排（本次报告的 bug）。"""
        captured: dict[str, Any] = {}

        class FakePage:
            async def goto(self, url, **kw):
                pass

        class FakeContext:
            def on(self, *a, **k):
                pass

            async def new_cdp_session(self, page):
                return _FakeCDP()

            async def new_page(self):
                return FakePage()

        class FakeBrowser:
            def on(self, *a, **k):
                pass

            async def new_context(self, **kwargs):
                captured.update(kwargs)
                return FakeContext()

            async def close(self):
                pass

        class FakeChromium:
            async def launch(self, **kwargs):
                captured["launch_kwargs"] = kwargs
                return FakeBrowser()

        class FakePlaywright:
            chromium = FakeChromium()

            async def stop(self):
                pass

        import playwright.async_api as real

        class Manager:
            async def start(self):
                return FakePlaywright()

        monkeypatch.setattr(real, "async_playwright", lambda: Manager())

        session = CaptureSession("s", "https://example.com/", SessionStore(tmp_path),
                                 256 * 1024, 300)
        asyncio.run(session.start())

        assert captured.get("no_viewport") is True, (
            "new_context 没有 no_viewport=True → 拖动窗口时页面不会重排（回归）"
        )
        assert captured.get("ignore_https_errors") is True, (
            "new_context 没有 ignore_https_errors=True → 自签名证书站点打不开（回归）"
        )

        async def teardown():
            await session.stop("test")
            tasks = [t for t in (session.writer_task, session.idle_task, session.login_task)
                     if t is not None]
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

        asyncio.run(teardown())


# --------------------------------------------------------------------------- #
class TestProxyModes:
    def test_default_is_auto(self):
        assert DEFAULT_PROXY_MODE == "auto"

    @pytest.mark.parametrize("mode,expect_direct", [
        ("auto", True), ("direct", True), ("system", False),
    ])
    def test_browser_args(self, mode, expect_direct):
        args = browser_proxy_args(mode)
        assert (BUILTIN_DIRECT_ARG in args) is expect_direct

    def test_only_auto_falls_back(self):
        """direct / system 是显式人工控制，偷偷改成另一种等于违抗用户设置。"""
        assert fallback_proxy_mode("auto") == "system"
        assert fallback_proxy_mode("direct") is None
        assert fallback_proxy_mode("system") is None

    @pytest.mark.parametrize("code,kind", [
        ("net::ERR_PROXY_CONNECTION_FAILED", "proxy"),
        ("net::ERR_TUNNEL_CONNECTION_FAILED", "proxy"),
        ("net::ERR_EMPTY_RESPONSE", "possible"),
        ("net::ERR_CONNECTION_TIMED_OUT", "possible"),
        ("net::ERR_ABORTED", None),
        ("something totally unrelated", None),
    ])
    def test_failure_classification(self, code, kind):
        assert proxy_failure_kind(code) == kind

    def test_hint_only_for_proxy_shaped_failures(self):
        assert proxy_failure_hint("net::ERR_EMPTY_RESPONSE") is not None
        assert proxy_failure_hint("net::ERR_ABORTED") is None, (
            "与代理无关的失败不该给代理提示，否则会把目标站故障误导成代理问题"
        )

    def test_launch_uses_proxy_args(self, monkeypatch, tmp_path: Path):
        """launch 必须带上模式对应的参数，否则 Chromium 会静默跟随系统代理。"""
        seen: dict[str, Any] = {}

        class FakePage:
            async def goto(self, url, **kw):
                pass

        class FakeContext:
            def on(self, *a, **k):
                pass

            async def new_cdp_session(self, page):
                return _FakeCDP()

            async def new_page(self):
                return FakePage()

        class FakeBrowser:
            def on(self, *a, **k):
                pass

            async def new_context(self, **kw):
                return FakeContext()

            async def close(self):
                pass

        class FakeChromium:
            async def launch(self, **kwargs):
                seen.update(kwargs)
                return FakeBrowser()

        class FakePlaywright:
            chromium = FakeChromium()

            async def stop(self):
                pass

        import playwright.async_api as real

        class Manager:
            async def start(self):
                return FakePlaywright()

        monkeypatch.setattr(real, "async_playwright", lambda: Manager())

        session = CaptureSession("s", "https://example.com/", SessionStore(tmp_path),
                                 256 * 1024, 300, proxy_mode="direct")
        asyncio.run(session.start())
        assert BUILTIN_DIRECT_ARG in seen.get("args", [])

        async def teardown():
            await session.stop("test")
            tasks = [t for t in (session.writer_task, session.idle_task, session.login_task)
                     if t is not None]
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

        asyncio.run(teardown())


# --------------------------------------------------------------------------- #
class TestProxyAutoFallback:
    """auto 模式：直连失败（代理类错误）时自动改用系统代理重试一次。"""

    def _install(self, monkeypatch, *, fail_first: bool,
                 error_code: str = "net::ERR_EMPTY_RESPONSE"):
        calls: list[dict] = []

        class FakePage:
            async def goto(self, url, **kw):
                if fail_first and len(calls) == 1:
                    raise RuntimeError(error_code)

        class FakeContext:
            def on(self, *a, **k):
                pass

            async def new_cdp_session(self, page):
                return _FakeCDP()

            async def new_page(self):
                return FakePage()

            async def close(self):
                pass

        class FakeBrowser:
            def on(self, *a, **k):
                pass

            async def new_context(self, **kw):
                return FakeContext()

            async def close(self):
                pass

        class FakeChromium:
            async def launch(self, **kwargs):
                calls.append(kwargs)
                return FakeBrowser()

        class FakePlaywright:
            chromium = FakeChromium()

            async def stop(self):
                pass

        import playwright.async_api as real

        class Manager:
            async def start(self):
                return FakePlaywright()

        monkeypatch.setattr(real, "async_playwright", lambda: Manager())
        return calls

    def _run(self, session):
        async def go():
            await session.start()
            return session

        result = asyncio.run(go())

        async def teardown():
            await result.stop("test")
            tasks = [t for t in (result.writer_task, result.idle_task, result.login_task)
                     if t is not None]
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

        asyncio.run(teardown())
        return result

    def test_falls_back_to_system_proxy(self, monkeypatch, tmp_path: Path):
        calls = self._install(monkeypatch, fail_first=True)
        session = CaptureSession("s", "https://example.com/", SessionStore(tmp_path),
                                 256 * 1024, 300, proxy_mode="auto")
        self._run(session)

        assert len(calls) == 2, f"应当重试一次，实际启动 {len(calls)} 次"
        assert BUILTIN_DIRECT_ARG in calls[0]["args"], "第一次应直连"
        assert BUILTIN_DIRECT_ARG not in calls[1]["args"], "回退后应跟随系统代理"
        assert session.proxy_fallback is not None
        assert session.proxy_fallback["from"] == "auto"
        assert session.proxy_fallback["to"] == "system"
        # 回退必须写进会话元数据——用户要知道服务在背后换了代理方式
        meta = session.metadata()
        assert "proxy_fallback" in meta
        assert "自动改用" in meta["proxy_fallback_note"]

    def test_no_retry_when_not_proxy_shaped(self, monkeypatch, tmp_path: Path):
        """非代理形态的失败不该重试（避免把目标站故障当成代理问题反复试）。"""
        # 让首次导航失败于「与代理无关」的错误码
        calls = self._install(monkeypatch, fail_first=True, error_code="net::ERR_ABORTED")
        session = CaptureSession("s", "https://example.com/", SessionStore(tmp_path),
                                 256 * 1024, 300, proxy_mode="auto")

        async def go():
            with pytest.raises(BaseException):
                await session.start()
            tasks = [t for t in (session.writer_task, session.idle_task, session.login_task)
                     if t is not None]
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

        asyncio.run(go())
        assert len(calls) == 1, f"非代理类失败不应重试，实际启动 {len(calls)} 次"

    def test_direct_mode_never_falls_back(self, monkeypatch, tmp_path: Path):
        calls = self._install(monkeypatch, fail_first=True)
        session = CaptureSession("s", "https://example.com/", SessionStore(tmp_path),
                                 256 * 1024, 300, proxy_mode="direct")

        async def go():
            with pytest.raises(BaseException):
                await session.start()
            tasks = [t for t in (session.writer_task, session.idle_task, session.login_task)
                     if t is not None]
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)

        asyncio.run(go())
        assert len(calls) == 1, "direct 模式失败不应回退（用户显式要求直连）"


class TestSettingsWiring:
    def test_proxy_mode_setting_exists(self):
        from webapi_extractor.settings import SPEC, default_values
        values = default_values()
        assert values["capture.proxy_mode"] == "auto"
        assert SPEC["capture.proxy_mode"].choices == PROXY_MODES

    def test_flows_into_settings_snapshot(self, tmp_path: Path):
        from webapi_extractor.settings import SettingsStore
        store = SettingsStore(tmp_path, environ={})
        store.save_partial({"capture.proxy_mode": "system"})
        assert store.to_settings().proxy_mode == "system"