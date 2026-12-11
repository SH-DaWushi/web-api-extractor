# -*- coding: utf-8 -*-
"""回归测试：浏览器启动中途失败必须释放资源（#7）。

改造前 ``CaptureSession.start()`` 是一条直线：

    writer_task / idle_task / login_task   ← 先起三个后台任务
    playwright.chromium.launch()           ← 这里失败
    browser.new_context()                  ← 或这里
    page.goto(url)                         ← 或这里

任意一处抛异常，已起的任务与 playwright 驱动进程都会残留。用户看到的是「浏览器
一闪就没了」，再次抓包时内存里多出几个停不掉的会话与 Chromium 进程，而日志里只有
一个原始 Playwright 错误。

修复后 ``start()`` 在任何异常时调 ``_cleanup()``，与 ``stop()`` 共用同一份实现。
这里对三个失败点分别断言：任务已取消、浏览器已关闭、playwright 已停止。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from webapi_extractor.capture import CaptureSession  # noqa: E402
from webapi_extractor.storage import SessionStore  # noqa: E402


class FakePage:
    def __init__(self, *, fail_goto: bool = False) -> None:
        self.fail_goto = fail_goto
        self.navigated: list[str] = []

    async def goto(self, url: str, **kw) -> None:
        if self.fail_goto:
            raise RuntimeError("net::ERR_NAME_NOT_RESOLVED")
        self.navigated.append(url)


class FakeCDP:
    """CDP 会话替身：attach_page 会订阅事件，这里只需可调用。"""

    def on(self, *a, **k) -> None:
        pass

    async def send(self, *a, **k) -> None:
        pass


class FakeContext:
    def __init__(self, *, fail_context: bool = False, fail_page: bool = False,
                 fail_goto: bool = False) -> None:
        self.fail_context = fail_context
        self.fail_page = fail_page
        self.fail_goto = fail_goto
        self.closed = False

    def on(self, *a, **k) -> None:
        pass

    async def new_cdp_session(self, page) -> FakeCDP:
        return FakeCDP()

    async def new_page(self) -> FakePage:
        if self.fail_page:
            raise RuntimeError("page creation failed")
        return FakePage(fail_goto=self.fail_goto)


class FakeBrowser:
    def __init__(self, *, fail_context: bool = False, fail_page: bool = False,
                 fail_goto: bool = False) -> None:
        self.fail_context = fail_context
        self.fail_page = fail_page
        self.fail_goto = fail_goto
        self.closed = False

    def on(self, *a, **k) -> None:
        pass

    async def new_context(self, **kw) -> FakeContext:
        if self.fail_context:
            raise RuntimeError("context creation failed")
        return FakeContext(fail_context=self.fail_context, fail_page=self.fail_page,
                           fail_goto=self.fail_goto)

    async def close(self) -> None:
        self.closed = True


class FakeChromium:
    def __init__(self, *, fail_launch: bool = False, **ctx_kw) -> None:
        self.fail_launch = fail_launch
        self.ctx_kw = ctx_kw
        self.browser: FakeBrowser | None = None

    async def launch(self, *, headless: bool = False, args=None) -> FakeBrowser:
        if self.fail_launch:
            raise RuntimeError("chromium launch failed")
        self.browser = FakeBrowser(**self.ctx_kw)
        return self.browser


class FakePlaywright:
    def __init__(self, *, fail_launch: bool = False, **ctx_kw) -> None:
        self.chromium = FakeChromium(fail_launch=fail_launch, **ctx_kw)
        self.stopped = False

    async def stop(self) -> None:
        self.stopped = True


class FakePlaywrightManager:
    """模拟 `async_playwright()` 返回的上下文管理器。"""

    def __init__(self, playwright: FakePlaywright) -> None:
        self.playwright = playwright

    async def start(self) -> FakePlaywright:
        return self.playwright


@pytest.fixture()
def patch_playwright(monkeypatch):
    """把 `playwright.async_api.async_playwright` 换成可控的假实现。"""
    import playwright.async_api as real

    def install(**kwargs) -> FakePlaywright:
        fake = FakePlaywright(**kwargs)
        monkeypatch.setattr(real, "async_playwright",
                            lambda: FakePlaywrightManager(fake))
        return fake

    return install


def _session(tmp_path: Path) -> CaptureSession:
    store = SessionStore(tmp_path)
    return CaptureSession("s", "https://example.com/", store, 256 * 1024, 300)


async def _drain(session: CaptureSession, timeout: float = 2.0) -> None:
    """等后台任务真正结束（cancel 是异步生效的）。"""
    tasks = [t for t in (session.writer_task, session.idle_task, session.login_task)
             if t is not None]
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


# --------------------------------------------------------------------------- #
class TestLaunchFailure:
    def test_resources_released(self, tmp_path: Path, patch_playwright):
        fake = patch_playwright(fail_launch=True)
        session = _session(tmp_path)

        async def run() -> None:
            with pytest.raises(RuntimeError, match="launch failed"):
                await session.start()
            await _drain(session)

        asyncio.run(run())

        assert session.has_live_resources is False, "启动失败后仍持有资源"
        assert fake.stopped is True, "playwright 驱动未停止"
        assert session.startup_phase == "launch"
        assert session.cleanup_reason == "startup_failed"

    def test_tasks_cancelled(self, tmp_path: Path, patch_playwright):
        patch_playwright(fail_launch=True)
        session = _session(tmp_path)

        async def run() -> None:
            with pytest.raises(RuntimeError):
                await session.start()
            await _drain(session)
            return [t for t in (session.writer_task, session.idle_task, session.login_task)
                    if t is not None and not t.done()]

        alive = asyncio.run(run())
        assert alive == [], f"仍有任务在跑：{alive}"


class TestContextFailure:
    def test_resources_released(self, tmp_path: Path, patch_playwright):
        fake = patch_playwright(fail_context=True)
        session = _session(tmp_path)

        async def run() -> None:
            with pytest.raises(RuntimeError, match="context creation failed"):
                await session.start()
            await _drain(session)

        asyncio.run(run())

        assert session.has_live_resources is False
        assert fake.stopped is True
        assert fake.chromium.browser is not None
        assert fake.chromium.browser.closed is True, "浏览器未关闭"
        assert session.startup_phase == "context"


class TestNavigateFailure:
    def test_resources_released(self, tmp_path: Path, patch_playwright):
        fake = patch_playwright(fail_goto=True)
        session = _session(tmp_path)

        async def run() -> None:
            with pytest.raises(RuntimeError, match="ERR_NAME_NOT_RESOLVED"):
                await session.start()
            await _drain(session)

        asyncio.run(run())

        assert session.has_live_resources is False
        assert fake.stopped is True
        assert fake.chromium.browser.closed is True
        assert session.startup_phase == "navigate"


class TestCleanupIdempotent:
    def test_double_cleanup_is_safe(self, tmp_path: Path, patch_playwright):
        fake = patch_playwright(fail_launch=True)
        session = _session(tmp_path)

        async def run() -> None:
            with pytest.raises(RuntimeError):
                await session.start()
            await session._cleanup()
            await session._cleanup()
            await _drain(session)

        asyncio.run(run())
        assert session.has_live_resources is False
        assert fake.stopped is True

    def test_stop_after_failed_start(self, tmp_path: Path, patch_playwright):
        fake = patch_playwright(fail_launch=True)
        session = _session(tmp_path)

        async def run() -> dict:
            with pytest.raises(RuntimeError):
                await session.start()
            await _drain(session)
            session.status = "capturing"   # 模拟外部把它当成活会话
            return await session.stop("test")

        meta = asyncio.run(run())
        assert meta["status"] == "stopped"
        assert session.has_live_resources is False
        assert fake.stopped is True


class TestSuccessfulStartUnchanged:
    def test_happy_path_still_works(self, tmp_path: Path, patch_playwright):
        fake = patch_playwright()
        session = _session(tmp_path)

        async def run() -> None:
            await session.start()

        asyncio.run(run())
        assert session.startup_phase == "ready"
        assert session.has_live_resources is True, "正常启动后应持有资源"
        assert fake.chromium.browser is not None

        async def teardown() -> None:
            await session.stop("test")
            await _drain(session)

        asyncio.run(teardown())
        assert session.has_live_resources is False
        assert fake.chromium.browser.closed is True
        assert fake.stopped is True
        assert session.status == "stopped"