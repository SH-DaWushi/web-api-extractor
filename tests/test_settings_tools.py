# -*- coding: utf-8 -*-
"""工具层的设置契约：get_settings / update_settings。

这两件事最容易「看起来成功了」：

- 页面保存了，但运行中的进程仍在用旧快照 → 用户以为改了没反应；
- 切到「完整保留」没有确认门槛 → 一次误操作就让真实凭据明文落盘。

因此断言的是「改完当次调用就生效」，以及「危险级别必须有显式确认」。
"""
from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


@pytest.fixture()
def web(tmp_path: Path):
    data_root = tmp_path / "data"
    previous = os.environ.get("WEB_API_EXTRACTOR_DATA")
    os.environ["WEB_API_EXTRACTOR_DATA"] = str(data_root)
    os.environ.pop("WEB_API_EXTRACTOR_RESPONSE_LIMIT", None)
    os.environ.pop("WEB_API_EXTRACTOR_REDACTION_LEVEL", None)
    try:
        module = importlib.import_module("webapi_extractor.server")
        # 让模块级单例全部指向本测试的数据目录（同进程内模块只导入一次，
        # 后续用例不会重跑启动逻辑）。
        from webapi_extractor.storage import SessionStore

        module.settings_store.data_root = data_root
        module.settings_store.invalidate()
        module.settings_store.current()
        module.store = SessionStore(module.current_settings().sessions_dir)
        module.settings_api.store = module.settings_store
        yield module
    finally:
        if previous is None:
            os.environ.pop("WEB_API_EXTRACTOR_DATA", None)
        else:
            os.environ["WEB_API_EXTRACTOR_DATA"] = previous


# --------------------------------------------------------------------------- #
class TestGetSettings:
    async def test_reports_level_and_path(self, web):
        result = await web.get_settings()
        assert result["success"] is True
        assert result["level"] == "standard"
        assert result["full"] is False
        assert result["settings_path"].endswith("settings.json")
        assert "settings_page" in result

    async def test_reports_sources(self, web):
        result = await web.get_settings()
        assert set(result["sources"].values()) <= {"default", "env", "file"}
        assert result["values"]["capture.response_body_limit"] == 256 * 1024


class TestUpdateSettings:
    async def test_value_change_takes_effect_immediately(self, web):
        """改完立刻反映到 current_settings()——不用重启服务。"""
        result = await web.update_settings(values={"capture.response_body_limit": 0})
        assert result["success"] is True
        assert web.current_settings().response_body_limit == 0
        assert result["level"] == "standard"

    async def test_level_change(self, web):
        result = await web.update_settings(level="strict")
        assert result["success"] is True
        settings = web.current_settings()
        assert settings.redaction_level == "strict"
        assert settings.policy.url_query is True
        assert settings.policy.response_body is True

    async def test_full_requires_acknowledgement(self, web):
        result = await web.update_settings(level="full")
        assert result["success"] is False
        assert "确认" in result["error"] or "完整保留" in result["error"]
        assert web.current_settings().redaction_level == "standard"

    async def test_full_with_acknowledgement(self, web):
        result = await web.update_settings(level="full", acknowledge_full=True)
        assert result["success"] is True
        assert result["full"] is True
        assert web.current_settings().policy.active is False

    async def test_invalid_value_returns_error_not_exception(self, web):
        result = await web.update_settings(values={"capture.max_sessions": -3})
        assert result["success"] is False
        assert result["error"]
        assert web.current_settings().max_sessions == 3

    async def test_unknown_key_rejected(self, web):
        result = await web.update_settings(values={"nope.key": 1})
        assert result["success"] is False

    async def test_no_changes(self, web):
        result = await web.update_settings()
        assert result["success"] is False
        assert result["error"] == "no_changes"

    async def test_update_is_persisted(self, web):
        await web.update_settings(values={"generate.include_noise": True})
        raw = web.settings_store.path.read_text(encoding="utf-8")
        assert "generate.include_noise" in raw

    async def test_include_noise_flows_to_generate(self, web, tmp_path: Path):
        """设置项 include_noise 必须真的影响生成端点集合。"""
        import json

        session = web.current_settings().sessions_dir / "20260101_000000_api_example_com_ab12"
        session.mkdir(parents=True)
        analysis = {
            "endpoints": [
                {"endpoint_id": "ep_001", "method": "GET", "host": "api.example.com",
                 "path": "/api/items", "noise": False, "sample_count": 1,
                 "query_params": {}, "auth_required": False},
                {"endpoint_id": "ep_002", "method": "GET", "host": "r.clarity.ms",
                 "path": "/collect", "noise": True, "sample_count": 1,
                 "query_params": {}, "auth_required": False},
            ],
            "auth_metadata": {"auth_schemes": {}}, "auth_login": None,
        }
        (session / "analysis.json").write_text(json.dumps(analysis), encoding="utf-8")

        await web.update_settings(values={"generate.include_noise": False})
        result = await web.generate_mcp_server(str(session.name), str(tmp_path / "a"))
        assert result["endpoint_count"] == 1

        await web.update_settings(values={"generate.include_noise": True})
        result = await web.generate_mcp_server(str(session.name), str(tmp_path / "b"))
        assert result["endpoint_count"] == 2

    async def test_per_call_include_noise_overrides_setting(self, web, tmp_path: Path):
        import json

        session = web.current_settings().sessions_dir / "20260101_000000_api_example_com_ab12"
        session.mkdir(parents=True)
        analysis = {
            "endpoints": [
                {"endpoint_id": "ep_001", "method": "GET", "host": "api.example.com",
                 "path": "/api/items", "noise": False, "sample_count": 1,
                 "query_params": {}, "auth_required": False},
                {"endpoint_id": "ep_002", "method": "GET", "host": "r.clarity.ms",
                 "path": "/collect", "noise": True, "sample_count": 1,
                 "query_params": {}, "auth_required": False},
            ],
            "auth_metadata": {"auth_schemes": {}}, "auth_login": None,
        }
        (session / "analysis.json").write_text(json.dumps(analysis), encoding="utf-8")
        await web.update_settings(values={"generate.include_noise": False})
        result = await web.generate_mcp_server(
            str(session.name), str(tmp_path / "c"), include_noise=True)
        assert result["endpoint_count"] == 2, "单次参数应覆盖设置"


class TestSettingsPageMounted:
    def test_routes_registered_on_mcp(self, web):
        paths = {getattr(route, "path", None) for route in web.mcp._additional_http_routes}
        assert "/settings" in paths
        assert "/api/settings" in paths

    def test_audit_records_settings_change(self, web):
        import asyncio

        from webapi_extractor.audit import AuditLog

        web.audit = AuditLog(web.current_settings().audit_path)
        web.settings_api.audit = lambda tool, params: web.audit.record(tool, params)
        asyncio.run(web.update_settings(values={"capture.max_sessions": 4}))
        log = web.current_settings().audit_path.read_text(encoding="utf-8")
        assert "settings_update" in log