# -*- coding: utf-8 -*-
"""生成层设置：默认值门槛、FetchXML 过滤、噪音开关、写操作护栏。

这几项都直接决定「生成的工具好不好用」，而它们的默认值必须等于改造前行为：

- ``strict`` 门槛 = 旧的 6 道门槛；
- ``fetchxml_keep_filters=False`` = 旧的「重建为无过滤条件」；
- ``include_noise=False`` = 旧的跳过噪音；
- ``write_confirm=True`` = 旧的写操作护栏。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.generator import (  # noqa: E402
    REDACTION_MASK,
    _param_decl,
    _render_tool,
    _safe_default_query,
    generate,
    render_server,
)

RAW_FETCH = (
    '<fetch version="1.0" mapping="logical" count="10" page="1">'
    '<entity name="account"><attribute name="name"/>'
    '<filter><condition attribute="statecode" operator="eq" value="0"/></filter>'
    "</entity></fetch>"
)


def _registry(endpoints: list[dict], hosts: dict | None = None) -> dict:
    return {
        "site_name": "portal",
        "registry_version": 1,
        "hosts": hosts or {"api.example.com": {"scheme": None, "cookie_names": []}},
        "endpoints": endpoints,
        "auth_login": None,
    }


def _ep(name: str = "pets", **extra) -> dict:
    entry = {
        "tool_name": f"get_api_{name}",
        "method": "GET",
        "host": "api.example.com",
        "path": f"/api/{name}",
        "auth_required": False,
        "status": "active",
        "sample_count": 2,
        "query_params": {},
    }
    entry.update(extra)
    return entry


# --------------------------------------------------------------------------- #
class TestDefaultValueGates:
    def test_strict_is_the_legacy_behaviour(self):
        """长值/非 ASCII/单样本/身份类 在 strict 下都不成默认值。"""
        assert "= None" in _param_decl("page", "str", ["a" * 30], 2)
        assert "= None" in _param_decl("name", "str", ["张三"], 2)
        assert "= None" in _param_decl("page", "str", ["1"], 1)
        assert "= None" in _param_decl("user_id", "str", ["42"], 2)
        assert "page: str = '1'" in _param_decl("page", "str", ["1"], 2)

    def test_relaxed_keeps_real_values_but_not_identity(self):
        assert "label: str = " in _param_decl("label", "str", ["Sales Order"], 1, "relaxed")
        assert "= None" in _param_decl("user_id", "str", ["42"], 2, "relaxed")

    def test_off_bakes_identity_too(self):
        assert "user_id: str = '42'" in _param_decl("user_id", "str", ["42"], 2, "off")

    @pytest.mark.parametrize("gates", ["strict", "relaxed", "off"])
    def test_mask_never_becomes_a_default(self, gates):
        """``***`` 是占位符，任何门槛下都不许烘进代码——否则工具会把字面量发出去。"""
        assert "= None" in _param_decl("code", "str", [REDACTION_MASK], 5, gates)

    def test_multiple_values_never_default(self):
        for gates in ("strict", "relaxed", "off"):
            assert "= None" in _param_decl("page", "str", ["1", "2"], 5, gates)

    def test_gate_flows_into_rendered_tool(self):
        """长度超过 24 的值：strict 下不做默认值，relaxed 下可以（这是两级的差别）。"""
        long_value = "Order of the Golden Dragon"
        entry = _ep(query_params={"label": [long_value]})
        assert "label: str | None" in _render_tool(entry, "P", gates="strict")
        assert "label: str =" in _render_tool(entry, "P", gates="relaxed")


class TestFetchXmlFilters:
    def test_default_rebuilds_without_filters(self):
        """默认与改造前一致：过滤条件被丢掉，只保留分页上限。"""
        out = _safe_default_query("fetchXml", [RAW_FETCH])
        assert "filter" not in out
        assert 'count="50"' in out
        assert 'entity name="account"' in out

    def test_keep_filters_preserves_capture(self):
        assert _safe_default_query("fetchXml", [RAW_FETCH], keep_filters=True) == RAW_FETCH

    def test_keep_filters_flows_into_tool(self):
        entry = _ep(query_params={"fetchXml": [RAW_FETCH]},
                    required_query_param={"param": "fetchXml"})
        default_off = _render_tool(entry, "P")
        kept = _render_tool(entry, "P", keep_filters=True)
        assert "statecode" not in default_off
        assert "statecode" in kept


class TestNoiseSwitch:
    def test_render_includes_noise_entries_when_included(self):
        """include_noise 的效果在「分析→registry」环节；这里确认标记会被保留下来。"""
        from webapi_extractor.project import session_to_registry_entries

        analysis = {"endpoints": [
            {"method": "GET", "host": "api.example.com", "path": "/api/items",
             "noise": False, "sample_count": 1},
            {"method": "GET", "host": "r.clarity.ms", "path": "/collect",
             "noise": True, "sample_count": 1},
        ], "auth_metadata": {"auth_schemes": {}}}
        default_entries, _ = session_to_registry_entries(analysis, "s1")
        all_entries, _ = session_to_registry_entries(analysis, "s1", include_noise=True)
        assert len(default_entries) == 1
        assert len(all_entries) == 2


class TestWriteConfirm:
    def test_guard_present_by_default(self):
        entry = _ep(method="POST", path="/api/orders")
        source = _render_tool(entry, "P")
        assert "confirm: bool = False" in source
        assert "need_confirm" in source
        assert "_audit(" in source

    def test_guard_removed_but_audit_kept_when_disabled(self):
        entry = _ep(method="POST", path="/api/orders")
        source = _render_tool(entry, "P", write_confirm=False)
        assert "confirm: bool" not in source
        assert "need_confirm" not in source
        assert "_audit(" in source, "关掉护栏不该连审计一起关掉"


class TestRenderServerDefaults:
    def test_defaults_render_without_new_arguments(self):
        files = render_server(_registry([_ep()]))
        assert "server.py" in files
        assert "README.md" in files

    def test_tool_code_is_valid_python(self):
        """门槛/护栏参数化之后，渲染出来的 server.py 仍必须是合法 Python。"""
        entry = _ep(method="POST", path="/api/orders",
                    query_params={"label": ["Sales Order"]})
        source = render_server(_registry([entry]), gates="relaxed",
                               keep_filters=True, write_confirm=False)["server.py"]
        compile(source, "server.py", "exec")


class TestGenerateEndToEnd:
    def test_generate_respects_gates_and_noise(self, tmp_path: Path):
        session = tmp_path / "20260101_000000_api_example_com_ab12"
        session.mkdir()
        analysis = {
            "endpoints": [
                {"endpoint_id": "ep_001", "method": "GET", "host": "api.example.com",
                 "path": "/api/items", "noise": False, "sample_count": 2,
                 "query_params": {"label": ["Sales Order"]}, "auth_required": False},
                {"endpoint_id": "ep_002", "method": "GET", "host": "r.clarity.ms",
                 "path": "/collect", "noise": True, "sample_count": 1,
                 "query_params": {}, "auth_required": False},
            ],
            "auth_metadata": {"auth_schemes": {}},
            "auth_login": None,
        }
        (session / "analysis.json").write_text(json.dumps(analysis), encoding="utf-8")

        out = tmp_path / "proj"
        result = generate(session, out, gates="relaxed")
        assert result["endpoint_count"] == 1, "噪音端点应被跳过"
        server = (out / "server.py").read_text(encoding="utf-8")
        assert "label" in server

        noisy = tmp_path / "proj_noise"
        result = generate(session, noisy, include_noise=True)
        assert result["endpoint_count"] == 2
        assert result.get("include_noise") is True
        assert "noise_note" in result

    def test_full_mode_capture_marks_generated_readme(self, tmp_path: Path):
        session = tmp_path / "20260101_000000_api_example_com_ab12"
        session.mkdir()
        (session / "session.json").write_text(
            json.dumps({"redaction_full": True}), encoding="utf-8")
        analysis = {
            "endpoints": [{"endpoint_id": "ep_001", "method": "GET", "host": "api.example.com",
                           "path": "/api/items", "noise": False, "sample_count": 1,
                           "query_params": {}, "auth_required": False}],
            "auth_metadata": {"auth_schemes": {}}, "auth_login": None,
        }
        (session / "analysis.json").write_text(json.dumps(analysis), encoding="utf-8")
        out = tmp_path / "proj"
        generate(session, out)
        readme = (out / "README.md").read_text(encoding="utf-8")
        assert "完整保留" in readme, "未脱敏抓包生成的项目必须在 README 里提醒"