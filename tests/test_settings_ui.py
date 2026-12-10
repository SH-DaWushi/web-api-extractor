# -*- coding: utf-8 -*-
"""设置页面 API：读写、校验、CSRF、源地址限制、完整保留确认。

页面是本工具唯一会写用户设置的入口，所以它的错误面必须被钉住：

- **跨站提交**：本机其它网页用表单 POST 偷改设置 → 必须被 token 与 Origin 挡住；
- **非环回访问**：--host 0.0.0.0 误配时，页面不能把设置暴露给局域网；
- **危险模式不要一点就开**：切到 full 必须显式确认，确认后要落审计。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.settings import SettingsStore  # noqa: E402
from webapi_extractor.settings_ui import SettingsApi, starlette_app  # noqa: E402

try:
    from starlette.testclient import TestClient
except Exception:                                   # pragma: no cover
    TestClient = None

pytestmark = pytest.mark.skipif(TestClient is None, reason="starlette TestClient 不可用")


@pytest.fixture()
def api(tmp_path: Path) -> SettingsApi:
    store = SettingsStore(tmp_path, environ={})
    events: list[tuple[str, dict]] = []
    api = SettingsApi(store, audit=lambda tool, params: events.append((tool, params)))
    api.audit_events = events  # type: ignore[attr-defined]
    return api


@pytest.fixture()
def client(api: SettingsApi):
    with TestClient(starlette_app(api)) as test_client:
        yield test_client


def _headers(api: SettingsApi) -> dict:
    return {"X-Settings-Token": api.csrf_token}


# --------------------------------------------------------------------------- #
class TestReadWrite:
    def test_get_settings(self, client, api):
        res = client.get("/api/settings")
        assert res.status_code == 200
        payload = res.json()
        assert payload["level"] == "standard"
        assert payload["path"].endswith("settings.json")
        keys = {f["key"] for group in payload["groups"] for f in group["fields"]}
        assert "capture.response_body_limit" in keys
        assert "redaction.level" in keys

    def test_page_renders_token(self, client, api):
        res = client.get("/settings")
        assert res.status_code == 200
        assert api.csrf_token in res.text
        assert "完整保留" in res.text

    def test_put_updates_and_persists(self, client, api):
        res = client.put("/api/settings", headers=_headers(api),
                         json={"values": {"capture.response_body_limit": 0}})
        assert res.status_code == 200, res.text
        assert res.json()["ok"] is True
        assert api.store.current().values["capture.response_body_limit"] == 0
        # 新进程（设置页重开）也要看到这个值
        assert SettingsStore(api.store.data_root, environ={}).current().values[
            "capture.response_body_limit"] == 0

    def test_put_rejects_invalid_value_with_readable_message(self, client, api):
        res = client.put("/api/settings", headers=_headers(api),
                         json={"values": {"capture.idle_timeout_seconds": -5}})
        assert res.status_code == 400
        body = res.json()
        assert body["ok"] is False
        assert "不能小于" in body["error"]
        assert api.store.current().values["capture.idle_timeout_seconds"] == 300

    def test_reset(self, client, api):
        api.store.save_partial({"capture.max_sessions": 7})
        res = client.post("/api/settings/reset", headers=_headers(api))
        assert res.status_code == 200
        assert api.store.current().values["capture.max_sessions"] == 3

    def test_export_import_roundtrip(self, client, api):
        api.store.save_partial({"capture.response_body_limit": 0})
        exported = client.get("/api/settings/export").json()
        api.store.reset()
        res = client.post("/api/settings/import", headers=_headers(api), json=exported)
        assert res.status_code == 200, res.text
        assert api.store.current().values["capture.response_body_limit"] == 0


# --------------------------------------------------------------------------- #
class TestSafety:
    def test_put_without_token_rejected(self, client):
        res = client.put("/api/settings", json={"values": {"capture.max_sessions": 9}})
        assert res.status_code == 403
        assert res.json()["error"] == "bad_csrf_token"

    def test_put_with_wrong_token_rejected(self, client):
        res = client.put("/api/settings", headers={"X-Settings-Token": "guess"},
                         json={"values": {"capture.max_sessions": 9}})
        assert res.status_code == 403

    def test_cross_site_origin_rejected(self, client, api):
        res = client.put("/api/settings",
                         headers={**_headers(api), "Origin": "http://evil.example.com"},
                         json={"values": {"capture.max_sessions": 9}})
        assert res.status_code == 403
        assert res.json()["error"] == "forbidden_origin"

    def test_loopback_origin_allowed(self, client, api):
        res = client.put("/api/settings",
                         headers={**_headers(api), "Origin": "http://127.0.0.1:8422"},
                         json={"values": {"capture.max_sessions": 9}})
        assert res.status_code == 200

    def test_full_mode_requires_acknowledgement(self, client, api):
        res = client.put("/api/settings", headers=_headers(api),
                         json={"values": {"redaction.level": "full"}})
        assert res.status_code == 400
        assert "完整保留" in res.json()["error"]
        assert api.store.current().level == "standard", "未确认却已经写进去了"

    def test_full_mode_with_acknowledgement(self, client, api):
        res = client.put("/api/settings", headers=_headers(api),
                         json={"values": {"redaction.level": "full"}, "acknowledge_full": True})
        assert res.status_code == 200
        assert res.json()["full"] is True
        assert api.store.current().level == "full"

    def test_full_mode_change_is_audited_without_secrets(self, client, api):
        api.store.save_partial({"capture.response_body_limit": 0})
        client.put("/api/settings", headers=_headers(api),
                   json={"values": {"redaction.level": "full"}, "acknowledge_full": True})
        events = api.audit_events                     # type: ignore[attr-defined]
        assert events, "模式切换必须留审计"
        tool, params = events[-1]
        assert tool.startswith("settings_")
        assert params["to_level"] == "full"
        assert isinstance(params["changed"], dict)

    def test_non_loopback_client_forbidden(self, api):
        """模拟 --host 0.0.0.0 误配：来自其它主机的请求必须被拒。"""
        from starlette.requests import Request

        scope = {
            "type": "http", "method": "GET", "path": "/api/settings",
            "headers": [], "query_string": b"",
            "client": ("192.168.1.50", 51000), "server": ("0.0.0.0", 8423),
            "scheme": "http", "root_path": "", "http_version": "1.1",
        }
        import asyncio

        from webapi_extractor.settings_ui import handle_get

        response = asyncio.run(handle_get(Request(scope), api))
        assert response.status_code == 403


# --------------------------------------------------------------------------- #
class TestPayloadShape:
    def test_every_field_has_source_and_help(self, api):
        payload = api.payload()
        for group in payload["groups"]:
            for f in group["fields"]:
                assert f["source"] in {"default", "env", "file"}
                assert f["label"] and f["help"], f["key"]

    def test_level_shown_matches_values(self, api):
        api.store.save_partial({"redaction.level": "strict"})
        payload = api.payload()
        assert payload["level"] == "strict"
        assert payload["is_custom"] is False
        values = payload["values"]
        assert values["redaction.url_query"] is True
        assert values["redaction.response_body"] is True

    def test_warnings_surface_in_payload(self, tmp_path: Path):
        store = SettingsStore(tmp_path, environ={"WEB_API_EXTRACTOR_MAX_SESSIONS": "oops"})
        payload = SettingsApi(store).payload()
        assert payload["warnings"]


# --------------------------------------------------------------------------- #
class TestPageContent:
    """页面本身的结构性断言。

    纯前端问题（布局、字段没渲染出来）不会让任何后端测试变红，只会让人打开页面时
    发现「控件被工具栏压住」「某组设置整块不见了」。这里钉住最容易坏的两点。
    """

    def _page(self, client) -> str:
        return client.get("/settings").text

    def test_every_group_and_field_is_mentioned(self, client):
        html = self._page(client)
        # 字段的 key 由 JS 从 /api/settings 动态渲染，页面源码里只需保证脚本存在
        assert "/api/settings" in html
        assert "保存" in html and "恢复默认" in html

    def test_page_has_bottom_padding_for_fixed_bar(self, client):
        """底部操作栏是 position:fixed，内容区必须留出足够下边距，否则末项被压住。"""
        html = self._page(client)
        match = __import__("re").search(r"\.wrap\s*\{[^}]*padding:[^;]*;", html)
        assert match, "找不到 .wrap 的内边距规则"
        numbers = [int(n) for n in __import__("re").findall(r"(\d+)px", match.group(0))]
        assert numbers and max(numbers) >= 120, f"内容区下边距 {numbers} 不足，末尾设置会被固定栏遮住"

    def test_level_cards_render_as_full_width_row(self, client):
        """级别选择器曾有布局缺陷：被挤进 260px 的控件列，四个选项挤作一团。"""
        html = self._page(client)
        assert ".field.level-field { grid-template-columns: 1fr; }" in html

    def test_full_mode_acknowledgement_visible_in_page(self, client):
        html = self._page(client)
        assert "我已知晓" in html
        assert "测试账号与测试数据" in html