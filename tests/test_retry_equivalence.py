# -*- coding: utf-8 -*-
"""回归测试：401 自动重登后重发请求必须与首次请求**完全等价**（#3）。

缺陷：重试分支是逐字段手抄调用参数的，抄漏了 ``form_body`` —— 表单编码接口在重登后的
重发变成**空 body 的 POST**。服务端不报错，却按「没传筛选条件」返回默认结果，
这种错误不会抛异常，只会出现在业务结果里。

同时钉住重试策略：
  * GET/HEAD/OPTIONS 幂等，始终可重发；
  * POST 默认也重发（查询型表单接口的主力，不给重试会让过期表现为神秘失败）；
  * PUT/DELETE/PATCH 默认**不**重发——重复写入不报错，只在对账时浮现；
  * 可用 `__PREFIX___RETRY_UNSAFE_METHODS=true` 打开。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.generator import render_server  # noqa: E402

HOST = "api.example.com"


def _registry(method: str, path: str, form: bool = True) -> dict:
    return {
        "site_name": "portal",
        "registry_version": 1,
        "hosts": {HOST: {"scheme": "Bearer", "cookie_names": []}},
        "endpoints": [{
            "tool_name": "call_api",
            "method": method,
            "host": HOST,
            "path": path,
            "auth_required": True,
            "status": "active",
            "sample_count": 2,
            "query_params": {"page": ["1"]},
            "request_body_params": {"item": ["a"], "qty": ["1"]} if form else {},
            "request_schema": (None if form
                               else {"type": "object", "properties": {"item": {"type": "string"}}}),
        }],
        "auth_login": {"method": "POST", "host": HOST, "path": "/login",
                       "account_field": "u", "password_field": "p",
                       "token_path": ["token"], "query_params": {}},
    }


class Harness:
    """载入生成的 server.py，并用假 httpx 拦截请求。"""

    def __init__(self, method: str, path: str, *, form: bool = True,
                 statuses: list[int] | None = None, env: dict | None = None):
        self.source = render_server(_registry(method, path, form))["server.py"]
        self.statuses = statuses or [401, 200]
        self.calls: list[dict] = []
        self.env = env or {}
        self._load()

    def _load(self) -> None:
        import tempfile

        tmp = Path(tempfile.mkdtemp())
        ns = {"__file__": str(tmp / "server.py"), "__name__": "generated_server"}
        # 环境变量在模板顶层读取，必须在 exec 前设好
        import os
        saved = {}
        for key, value in self.env.items():
            saved[key] = os.environ.get(key)
            os.environ[key] = value
        try:
            exec(compile(self.source, "server.py", "exec"), ns)
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        self.ns = ns

    def install(self, monkeypatch) -> None:
        harness = self

        class FakeResp:
            def __init__(self, code: int) -> None:
                self.status_code = code
                self.content = b'{"ok":true}'
                self.text = '{"ok":true}'

            def json(self):
                return {"ok": True}

            def raise_for_status(self):
                if self.status_code >= 400:
                    raise httpx.HTTPStatusError("err", request=None, response=None)

        class FakeClient:
            def __init__(self, *a, **k) -> None:
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def request(self, method, path, params=None, headers=None, **kw):
                harness.calls.append({
                    "method": method, "path": path, "params": params,
                    "data": kw.get("data"), "json": kw.get("json"),
                    "content_type": (headers or {}).get("Content-Type"),
                })
                code = harness.statuses[min(len(harness.calls) - 1, len(harness.statuses) - 1)]
                return FakeResp(code)

        async def fake_login(account, password):
            return {"success": True}

        monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
        self.ns["httpx"] = httpx
        self.ns["_do_login"] = fake_login
        self.ns["_cached_credentials"] = lambda: ("u", "p")
        self.ns["_log_error"] = lambda *a, **k: None


# --------------------------------------------------------------------------- #
class TestRetryEquivalence:
    """核心回归：重发请求必须与首次请求一模一样。"""

    def test_form_body_survives_retry(self, monkeypatch):
        h = Harness("POST", "/api/orders", form=True)
        h.install(monkeypatch)
        asyncio.run(h.ns["call_api"](item="a", qty="1", page="1", confirm=True))

        assert len(h.calls) == 2, f"应当发生 401 → 重登 → 重发，实际 {len(h.calls)} 次"
        first, second = h.calls
        assert first["data"] == {"item": "a", "qty": "1"}
        assert second["data"] == first["data"], "重发时表单体丢失"
        assert second["data"] is not None, "重发变成空 body"

    def test_every_field_identical(self, monkeypatch):
        h = Harness("POST", "/api/orders", form=True)
        h.install(monkeypatch)
        asyncio.run(h.ns["call_api"](item="a", qty="1", page="1", confirm=True))

        first, second = h.calls
        for field in ("method", "path", "params", "data", "json", "content_type"):
            assert first[field] == second[field], f"重发时 {field} 不一致：{first[field]} vs {second[field]}"

    def test_json_body_survives_retry(self, monkeypatch):
        h = Harness("POST", "/api/orders", form=False)
        h.install(monkeypatch)
        payload = {"item": "a", "qty": 1}
        asyncio.run(h.ns["call_api"](payload=payload, page="1", confirm=True))

        first, second = h.calls
        assert second["json"] == first["json"] == payload

    def test_query_params_survive_retry(self, monkeypatch):
        h = Harness("GET", "/api/items", form=False)
        h.install(monkeypatch)
        asyncio.run(h.ns["call_api"](page="3"))
        assert h.calls[0]["params"] == h.calls[1]["params"] == {"page": "3"}


class TestRetryPolicy:
    """按方法区分是否自动重发。"""

    @pytest.mark.parametrize("method", ["GET", "POST"])
    def test_safe_methods_retry(self, monkeypatch, method):
        h = Harness(method, "/api/x", form=True)
        h.install(monkeypatch)
        kwargs = {"confirm": True} if method not in ("GET", "HEAD", "OPTIONS") else {}
        try:
            asyncio.run(h.ns["call_api"](**kwargs))
        except (RuntimeError, TypeError):
            pass
        assert len(h.calls) == 2, f"{method} 应当重发，实际 {len(h.calls)} 次"

    @pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH"])
    def test_unsafe_methods_do_not_retry(self, monkeypatch, method):
        h = Harness(method, "/api/x", form=True)
        h.install(monkeypatch)
        with pytest.raises(RuntimeError) as exc:
            asyncio.run(h.ns["call_api"](item="a", qty="1", page="1", confirm=True))
        assert len(h.calls) == 1, f"{method} 不应重发，实际 {len(h.calls)} 次"
        assert "未自动重试" in str(exc.value)

    def test_unsafe_methods_can_be_enabled(self, monkeypatch):
        h = Harness("DELETE", "/api/x", form=True,
                    env={"__PREFIX___RETRY_UNSAFE_METHODS": "true"})
        # 环境变量在渲染时未知，直接改模块级集合模拟
        h.install(monkeypatch)
        h.ns["_NEVER_RETRY"] = frozenset()
        asyncio.run(h.ns["call_api"](item="a", qty="1", page="1", confirm=True))
        assert len(h.calls) == 2

    def test_helper_agrees_with_policy(self, monkeypatch):
        h = Harness("GET", "/api/x", form=False)
        h.install(monkeypatch)
        assert h.ns["_may_auto_retry"]("GET") is True
        assert h.ns["_may_auto_retry"]("post") is True
        assert h.ns["_may_auto_retry"]("PUT") is False
        assert h.ns["_may_auto_retry"]("DELETE") is False


class TestNoRetryLoop:
    def test_only_retried_once(self, monkeypatch):
        """重发后仍 401 → 必须放弃，不能无限重试。"""
        h = Harness("GET", "/api/x", form=False, statuses=[401, 401, 401])
        h.install(monkeypatch)
        with pytest.raises(RuntimeError):
            asyncio.run(h.ns["call_api"](page="1"))
        assert len(h.calls) == 2, f"最多重发一次，实际 {len(h.calls)} 次"

    def test_success_needs_no_retry(self, monkeypatch):
        h = Harness("GET", "/api/x", form=False, statuses=[200])
        h.install(monkeypatch)
        asyncio.run(h.ns["call_api"](page="1"))
        assert len(h.calls) == 1


class TestGeneratedSourceShape:
    def test_retry_uses_bundled_kwargs(self):
        """防回归：重试分支必须整包透传，不得再逐字段手抄。"""
        source = render_server(_registry("POST", "/api/orders"))["server.py"]
        lines = source.splitlines()
        idx = next((i for i, l in enumerate(lines) if "_retried_auth=True" in l), None)
        assert idx is not None, "找不到重试调用"
        # 调用跨两行，把重试语句及其后一行拼起来看
        retry_stmt = "\n".join(lines[idx: idx + 3])
        assert "**call_kwargs" in retry_stmt, retry_stmt

    def test_env_example_documents_switch(self):
        files = render_server(_registry("POST", "/api/orders"))
        assert "RETRY_UNSAFE_METHODS" in files[".env.example"]