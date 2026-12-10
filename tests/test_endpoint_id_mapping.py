# -*- coding: utf-8 -*-
"""回归测试：端点编号在「过滤」前后必须指向同一个接口（#1）。

``endpoint_id`` 是 ``analyze_traffic`` 交给 Agent 的衔接键，Agent 选 ``ep_002`` 时指的是
**分析结果里的第 2 条**。改造前 ``generate()`` 是「先过滤噪音、再按过滤后的顺序重新
编号」，于是：

  * 选 ``ep_002`` 会生成**另一个接口**（噪音端点排在第 2 位时，原 ep_002 是它，过滤后
    ep_002 变成了第 3 条）；
  * 选 ``ep_003`` 会报「不存在」——而端点明明存在，只是被过滤掉了。

这类错位不会报错，只会让生成的工具集与用户的选择对不上。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.generator import generate  # noqa: E402
from webapi_extractor.project import (  # noqa: E402
    filter_reason,
    load_registry,
    select_endpoints_by_id,
    session_to_registry_entries,
)

HOST = "api.example.com"


def _ep(path: str, **extra) -> dict:
    base = {"method": "GET", "host": HOST, "path": path, "sample_count": 1,
            "query_params": {}, "auth_required": False}
    base.update(extra)
    return base


def _analysis(endpoints: list[dict]) -> dict:
    for i, e in enumerate(endpoints, start=1):
        e.setdefault("endpoint_id", f"ep_{i:03d}")
    return {"endpoints": endpoints, "auth_metadata": {"auth_schemes": {}}, "auth_login": None}


def _write_session(tmp_path: Path, analysis: dict) -> Path:
    d = tmp_path / "sessions" / "20260101_000000_api_example_com_aa11"
    d.mkdir(parents=True)
    (d / "analysis.json").write_text(json.dumps(analysis), encoding="utf-8")
    return d


# 关键场景：噪音端点排在**中间**，后面还有正常端点
MIXED = _analysis([
    _ep("/api/a"),
    _ep("/collect", noise=True),          # ep_002 —— 默认被过滤
    _ep("/api/b"),
])


class TestOriginalIdsPreserved:
    def test_entries_carry_analysis_id(self):
        entries, _ = session_to_registry_entries(MIXED, "s1")
        assert [e["analysis_endpoint_id"] for e in entries] == ["ep_001", "ep_003"]

    def test_entries_carry_id_when_noise_included(self):
        entries, _ = session_to_registry_entries(MIXED, "s1", include_noise=True)
        assert [e["analysis_endpoint_id"] for e in entries] == ["ep_001", "ep_002", "ep_003"]


class TestSelectByOriginalId:
    def test_selects_the_same_endpoint_the_agent_saw(self):
        selected, problems = select_endpoints_by_id(MIXED, ["ep_003"])
        assert [e["path"] for e in selected] == ["/api/b"], "ep_003 应指向 /api/b"
        assert problems == []

    def test_first_endpoint_still_first(self):
        selected, _ = select_endpoints_by_id(MIXED, ["ep_001"])
        assert [e["path"] for e in selected] == ["/api/a"]

    def test_filtered_endpoint_reports_why(self):
        """存在但被过滤 → 说清是「被过滤」，不是「不存在」。"""
        selected, problems = select_endpoints_by_id(MIXED, ["ep_002"])
        assert selected == []
        assert problems == [{
            "endpoint_id": "ep_002", "reason": "noise",
            "method": "GET", "host": HOST, "path": "/collect",
        }]

    def test_unknown_id_reports_not_found(self):
        _, problems = select_endpoints_by_id(MIXED, ["ep_999"])
        assert problems[0]["reason"] == "not_found"

    def test_mixed_results(self):
        selected, problems = select_endpoints_by_id(MIXED, ["ep_001", "ep_002", "ep_999"])
        assert [e["path"] for e in selected] == ["/api/a"]
        reasons = {p["endpoint_id"]: p["reason"] for p in problems}
        assert reasons == {"ep_002": "noise", "ep_999": "not_found"}

    @pytest.mark.parametrize("flag,reason", [
        ({"not_independently_callable": True}, "not_independently_callable"),
        ({"non_json_response": True}, "non_json_response"),
        ({"noise": True}, "noise"),
    ])
    def test_each_filter_reason(self, flag, reason):
        endpoint = _ep("/api/x", **flag)
        assert filter_reason(endpoint) == reason

    def test_normal_endpoint_has_no_reason(self):
        assert filter_reason(_ep("/api/x")) is None


class TestGenerateWithIds:
    def test_generate_respects_original_id(self, tmp_path: Path):
        session = _write_session(tmp_path, MIXED)
        out = tmp_path / "proj"
        result = generate(session, out, endpoint_ids=["ep_003"])
        assert result.get("success") is not False
        paths = [e["path"] for e in load_registry(out)["endpoints"]]
        assert paths == ["/api/b"], f"ep_003 生成了 {paths}，应为 /api/b"

    def test_generate_ep001(self, tmp_path: Path):
        session = _write_session(tmp_path, MIXED)
        out = tmp_path / "proj"
        generate(session, out, endpoint_ids=["ep_001"])
        assert [e["path"] for e in load_registry(out)["endpoints"]] == ["/api/a"]

    def test_selecting_filtered_endpoint_reports_filtered(self, tmp_path: Path):
        """全部选中项都被过滤 → 明确返回 endpoints_filtered，而不是「不存在」。"""
        session = _write_session(tmp_path, MIXED)
        result = generate(session, tmp_path / "proj", endpoint_ids=["ep_002"])
        assert result["success"] is False
        assert result["error"] == "endpoints_filtered"
        assert result["filtered"][0]["reason"] == "noise"
        assert "include_noise" in result["message"]

    def test_filtered_endpoint_works_with_include_noise(self, tmp_path: Path):
        session = _write_session(tmp_path, MIXED)
        out = tmp_path / "proj"
        result = generate(session, out, endpoint_ids=["ep_002"], include_noise=True)
        assert result.get("success") is not False
        assert [e["path"] for e in load_registry(out)["endpoints"]] == ["/collect"]

    def test_partial_selection_reports_both(self, tmp_path: Path):
        """选了两个、只生成一个 → 结果里要说清另一个被过滤了。"""
        session = _write_session(tmp_path, MIXED)
        result = generate(session, tmp_path / "proj", endpoint_ids=["ep_001", "ep_002"])
        assert result.get("success") is not False
        assert result["endpoint_count"] == 1
        assert result["filtered"][0]["endpoint_id"] == "ep_002"
        assert "被默认规则跳过" in result["filtered_note"]

    def test_unknown_id_still_raises(self, tmp_path: Path):
        session = _write_session(tmp_path, MIXED)
        with pytest.raises(ValueError, match="ep_999"):
            generate(session, tmp_path / "proj", endpoint_ids=["ep_999"])

    def test_no_ids_generates_all_non_filtered(self, tmp_path: Path):
        session = _write_session(tmp_path, MIXED)
        out = tmp_path / "proj"
        generate(session, out)
        assert [e["path"] for e in load_registry(out)["endpoints"]] == ["/api/a", "/api/b"]


class TestNoiseFirstScenario:
    """噪音排在**最前**时（另一种易错顺序）。"""

    ANALYSIS = _analysis([
        _ep("/collect", noise=True),      # ep_001 噪音
        _ep("/api/real"),                 # ep_002 真实接口
    ])

    def test_ep002_is_the_real_endpoint(self, tmp_path: Path):
        session = _write_session(tmp_path, self.ANALYSIS)
        out = tmp_path / "proj"
        generate(session, out, endpoint_ids=["ep_002"])
        assert [e["path"] for e in load_registry(out)["endpoints"]] == ["/api/real"]