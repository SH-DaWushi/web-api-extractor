# -*- coding: utf-8 -*-
"""回归测试：生成的冒烟自检必须验证「工具能调用」，而不只是底层 HTTP 通（#6）。

改造前的 `smoke_test.py` 直接调 `server._request()`：
  * 不验证 `mcp.tool()` 是否注册成功、参数绑定是否正确；
  * HTTP 200 的错误页（`{"success": false}` / `{"code": 500}`）会被打印成 "smoke OK"。

使用者据此认为「生成的项目可用」，实际调用工具却拿不到数据。
现在分两段：connectivity（底层连通）+ tool_e2e（经工具入口），并识别业务错误形态。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.generator import render_server  # noqa: E402

HOST = "api.example.com"


def _registry(**extra) -> dict:
    endpoint = {
        "tool_name": "get_api_items", "method": "GET", "host": HOST,
        "path": "/api/items", "auth_required": False, "status": "active",
        "sample_count": 2, "query_params": {"page": ["1"]},
    }
    endpoint.update(extra)
    return {"site_name": "portal", "registry_version": 1,
            "hosts": {HOST: {"scheme": None, "cookie_names": []}},
            "endpoints": [endpoint], "auth_login": None}


def _smoke() -> str:
    return render_server(_registry())["smoke_test.py"]


class TestGeneratedShape:
    def test_is_valid_python(self):
        compile(_smoke(), "smoke_test.py", "exec")

    def test_has_two_stages(self):
        src = _smoke()
        assert "async def connectivity" in src
        assert "async def tool_e2e" in src

    def test_calls_tool_not_only_raw_request(self):
        src = _smoke()
        assert "call_tool" in src or "list_tools" in src, "端到端段未走工具入口"

    def test_returns_exit_code(self):
        """能被 CI / 发布验收直接调用，失败必须体现为退出码。"""
        src = _smoke()
        assert "sys.exit" in src

    def test_detects_business_error_markers(self):
        src = _smoke()
        for marker in ("ERROR_FALSE_FLAGS", "ERROR_CODES", "success"):
            assert marker in src, marker


class TestRuntimeBehavior:
    """真的把生成的脚本跑起来，用替身 server 模块控制返回。"""

    def _run(self, tmp_path: Path, *, raw_result, tool_result=None,
             register_tool: bool = True) -> tuple[int, str]:
        files = render_server(_registry())
        (tmp_path / "smoke_test.py").write_text(files["smoke_test.py"], encoding="utf-8")

        fake = f'''
import asyncio

class _FakeTool:
    name = "get_api_items"

class _FakeManager:
    def get_tool(self, name):
        return _FakeTool() if {register_tool!r} else None

class _FakeMCP:
    _tool_manager = _FakeManager()
    async def list_tools(self):
        return [_FakeTool()] if {register_tool!r} else []
    async def call_tool(self, name, kwargs):
        return {tool_result!r}

mcp = _FakeMCP()

async def _request(host, method, path, params=None, **kw):
    return {raw_result!r}
'''
        (tmp_path / "server.py").write_text(fake, encoding="utf-8")

        import subprocess
        proc = subprocess.run(
            [sys.executable, "smoke_test.py"], cwd=str(tmp_path),
            capture_output=True, text=True, timeout=60,
            encoding="utf-8", errors="replace",
        )
        return proc.returncode, proc.stdout + proc.stderr

    def test_all_pass(self, tmp_path: Path):
        code, out = self._run(tmp_path, raw_result={"items": [1]},
                              tool_result={"items": [1]})
        assert code == 0, out
        assert "[PASS] connectivity" in out
        assert "[PASS] tool_e2e" in out

    def test_business_error_in_raw_request_fails(self, tmp_path: Path):
        """HTTP 200 但业务失败 → connectivity 段必须 FAIL（改造前会 PASS）。"""
        code, out = self._run(tmp_path, raw_result={"success": False, "msg": "token expired"},
                              tool_result={"items": [1]})
        assert code == 1, out
        assert "[FAIL] connectivity" in out

    def test_business_error_in_tool_fails(self, tmp_path: Path):
        code, out = self._run(tmp_path, raw_result={"items": [1]},
                              tool_result={"code": 500, "msg": "internal"})
        assert code == 1, out
        assert "[FAIL] tool_e2e" in out

    def test_unregistered_tool_fails(self, tmp_path: Path):
        """工具没注册成功 → 端到端必须 FAIL。"""
        code, out = self._run(tmp_path, raw_result={"items": [1]},
                              tool_result={"items": [1]}, register_tool=False)
        assert code == 1, out
        assert "[FAIL] tool_e2e" in out

    def test_raw_non_json_response_fails(self, tmp_path: Path):
        """错误页返回 HTML → 只有 raw/status，不能算通过。"""
        code, out = self._run(tmp_path, raw_result={"raw": "<html>error</html>"},
                              tool_result={"items": [1]})
        assert code == 1, out
        assert "[FAIL] connectivity" in out


class TestNoGetEndpoint:
    def test_degrades_gracefully(self):
        registry = _registry(method="POST", path="/api/orders", tool_name="post_api_orders")
        src = render_server(registry)["smoke_test.py"]
        compile(src, "smoke_test.py", "exec")
        assert "跳过" in src