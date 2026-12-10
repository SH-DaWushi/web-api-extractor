# -*- coding: utf-8 -*-
"""回归测试：差异报告必须看得见接口结构变化（#5）。

改造前 `diff_registry()` 只比较 query 参数的**键集合**，以下变化全部漏检：

  * 表单体新增/消失字段（传统系统的主要传参方式）；
  * 请求 / 响应 Schema 的字段与**类型**变化；
  * 必填性变化；
  * 鉴权要求翻转。

后果：报告显示「无变化」，调用方照常合并且以为亲眼确认过；而实际接口已经变了，
生成出来的工具会缺参数或按旧类型解析响应。

同时把「本轮未观测到」与「确认下线」分开：前者端点仍在（`unseen_since` 永不自动删除），
后者是人工标记的。混在一起会让调用方误以为端点被删了。
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.project import diff_registry  # noqa: E402

HOST = "api.example.com"


def _schema(props: dict[str, str], required: list[str] | None = None) -> dict:
    return {
        "type": "object",
        "properties": {name: {"type": t} for name, t in props.items()},
        "required": required or [],
    }


def _entry(path: str = "/api/orders", **extra) -> dict:
    base = {
        "tool_name": "post_api_orders",
        "method": "POST",
        "host": HOST,
        "path": path,
        "status": "active",
        "query_params": {},
        "request_body_params": {},
        "request_schema": None,
        "response_schema": None,
        "auth_required": False,
    }
    base.update(extra)
    return base


def _registry(*entries: dict) -> dict:
    return {"registry_version": 1, "hosts": {}, "endpoints": list(entries)}


# --------------------------------------------------------------------------- #
class TestBodyFieldChanges:
    def test_new_form_field_detected(self):
        old = _entry(request_body_params={"item": ["a"], "qty": ["1"]})
        new = _entry(request_body_params={"item": ["a"], "qty": ["1"], "coupon": ["X"]})
        report = diff_registry(_registry(old), [new])
        assert report["counts"]["changed"] == 1, "新增表单字段未被检出"
        change = report["changed_endpoints"][0]["changes"][0]
        assert change["change"] == "request_body_params"
        assert change["capture"] == ["coupon", "item", "qty"]

    def test_removed_form_field_is_breaking(self):
        old = _entry(request_body_params={"item": [], "coupon": []})
        new = _entry(request_body_params={"item": []})
        report = diff_registry(_registry(old), [new])
        item = report["changed_endpoints"][0]
        assert item["breaking"] is True, "字段消失应标为不兼容"
        assert any("表单字段消失" in r for r in item["breaking_reasons"])

    def test_added_form_field_not_breaking(self):
        old = _entry(request_body_params={"item": []})
        new = _entry(request_body_params={"item": [], "coupon": []})
        report = diff_registry(_registry(old), [new])
        assert report["changed_endpoints"][0]["breaking"] is False


class TestSchemaChanges:
    def test_request_schema_new_field(self):
        old = _entry(request_schema=_schema({"item": "string"}))
        new = _entry(request_schema=_schema({"item": "string", "note": "string"}))
        report = diff_registry(_registry(old), [new])
        assert report["counts"]["changed"] == 1
        changes = [c["change"] for c in report["changed_endpoints"][0]["changes"]]
        assert "request_fields_added" in changes

    def test_response_type_change_is_breaking(self):
        old = _entry(response_schema=_schema({"id": "string", "name": "string"}))
        new = _entry(response_schema=_schema({"id": "integer", "name": "string"}))
        report = diff_registry(_registry(old), [new])
        item = report["changed_endpoints"][0]
        assert item["breaking"] is True
        type_change = next(c for c in item["changes"] if c["change"] == "response_field_types_changed")
        assert type_change["fields"]["id"] == {"registry": "string", "capture": "integer"}

    def test_response_field_removed_is_breaking(self):
        old = _entry(response_schema=_schema({"id": "string", "total": "number"}))
        new = _entry(response_schema=_schema({"id": "string"}))
        report = diff_registry(_registry(old), [new])
        item = report["changed_endpoints"][0]
        assert item["breaking"] is True
        assert report["counts"]["breaking"] == 1

    def test_newly_required_field_is_breaking(self):
        old = _entry(request_schema=_schema({"item": "string"}, required=[]))
        new = _entry(request_schema=_schema({"item": "string"}, required=["item"]))
        report = diff_registry(_registry(old), [new])
        item = report["changed_endpoints"][0]
        assert item["breaking"] is True
        assert any("新增必填" in r for r in item["breaking_reasons"])

    def test_identical_schema_reports_nothing(self):
        schema = _schema({"id": "string"})
        report = diff_registry(_registry(_entry(response_schema=schema)),
                               [_entry(response_schema=schema)])
        assert report["counts"]["changed"] == 0


class TestAuthAndQuery:
    def test_query_param_change(self):
        old = _entry(query_params={"page": ["1"]})
        new = _entry(query_params={"page": ["1"], "size": ["10"]})
        report = diff_registry(_registry(old), [new])
        assert report["counts"]["changed"] == 1

    def test_query_param_removed_is_breaking(self):
        old = _entry(query_params={"page": [], "size": []})
        new = _entry(query_params={"page": []})
        report = diff_registry(_registry(old), [new])
        assert report["changed_endpoints"][0]["breaking"] is True

    def test_auth_required_flip(self):
        report = diff_registry(_registry(_entry(auth_required=False)),
                               [_entry(auth_required=True)])
        item = report["changed_endpoints"][0]
        assert item["breaking"] is True
        assert any("需要鉴权" in r for r in item["breaking_reasons"])

    def test_auth_relaxed_not_breaking(self):
        report = diff_registry(_registry(_entry(auth_required=True)),
                               [_entry(auth_required=False)])
        assert report["changed_endpoints"][0]["breaking"] is False


class TestUnseenVsDeprecated:
    def test_unseen_listed_separately(self):
        old = _entry("/api/old")
        report = diff_registry(_registry(old), [])
        assert report["counts"]["unseen"] == 1
        assert report["counts"]["deprecated"] == 0
        assert report["unseen_endpoints"][0]["path"] == "/api/old"

    def test_deprecated_not_counted_as_unseen(self):
        old = _entry("/api/gone", status="deprecated")
        report = diff_registry(_registry(old), [])
        assert report["counts"]["unseen"] == 0
        assert report["counts"]["deprecated"] == 1
        assert report["deprecated_endpoints"][0]["path"] == "/api/gone"

    def test_deprecated_not_compared(self):
        """已下线的端点不参与结构比对（否则会反复报变化）。"""
        old = _entry("/api/gone", status="deprecated", response_schema=_schema({"a": "string"}))
        new = _entry("/api/gone", response_schema=_schema({"b": "integer"}))
        report = diff_registry(_registry(old), [new])
        assert report["counts"]["changed"] == 0
        assert report["counts"]["new"] == 1, "已下线端点若被重新抓到，应算作新增"


class TestCountsConsistent:
    def test_counts_match_lists(self):
        old_a = _entry("/api/a")
        old_b = _entry("/api/b")
        new_b = _entry("/api/b", response_schema=_schema({"x": "string"}))
        report = diff_registry(_registry(old_a, old_b), [new_b])
        counts = report["counts"]
        assert counts["new"] == len(report["new_endpoints"])
        assert counts["changed"] == len(report["changed_endpoints"])
        assert counts["breaking"] == len(report["breaking_endpoints"])
        assert counts["unseen"] == len(report["unseen_endpoints"])
        assert counts["deprecated"] == len(report["deprecated_endpoints"])

    def test_empty_registry(self):
        report = diff_registry({"registry_version": 0, "endpoints": []}, [_entry()])
        assert report["counts"]["new"] == 1
        assert report["counts"]["changed"] == 0