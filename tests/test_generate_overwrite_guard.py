# -*- coding: utf-8 -*-
"""回归测试：生成不得重置已有项目（#2）。

v0.3.0 之前 `generate()` 无条件调 `init_project()`，而后者的行为是**覆写**：

  * `project.json` 被重写 → `locked` 抹成 False、`registry_version` 归 0；
  * `registry.json` 被重建 → 端点清空，人工写的 description/notes 全丢。

最糟的是它**不报错**：调用方拿到 `{"success": true}`，以为只是重新生成了一遍。

按域名隔离**不能**规避这个问题：`output_dir` 是调用方随意指定的路径，与域名无关；
实测同域名两轮抓包生成到同一目录，第一轮的端点会被清空、version 回到 1。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.generator import _site_name_from_analysis, generate  # noqa: E402
from webapi_extractor.project import (  # noqa: E402
    init_project,
    load_project,
    load_registry,
    project_exists,
    save_registry,
)

HOST = "api.example.com"


def _make_session(tmp_path: Path, tag: str, paths: list[str], host: str = HOST) -> Path:
    sid = f"20260101_000000_api_example_com_{tag}"
    d = tmp_path / "sessions" / sid
    d.mkdir(parents=True)
    analysis = {
        "endpoints": [
            {"endpoint_id": f"ep_{i + 1:03d}", "method": "GET", "host": host, "path": p,
             "noise": False, "sample_count": 1, "query_params": {}, "auth_required": False}
            for i, p in enumerate(paths)
        ],
        "auth_metadata": {"auth_schemes": {}}, "auth_login": None,
    }
    (d / "analysis.json").write_text(json.dumps(analysis), encoding="utf-8")
    return d


def _snapshot(project_dir: Path) -> dict[str, bytes]:
    """项目目录里所有文件的内容快照，用于断言「一个字节都没动」。"""
    return {p.name: p.read_bytes() for p in project_dir.rglob("*") if p.is_file()}


# --------------------------------------------------------------------------- #
class TestRefuseToOverwrite:
    def test_second_generate_refused(self, tmp_path: Path):
        proj = tmp_path / "proj"
        s1 = _make_session(tmp_path, "aa11", ["/api/orders", "/api/users"])
        assert generate(s1, proj).get("success") is not False

        s2 = _make_session(tmp_path, "bb22", ["/api/stocks"])
        result = generate(s2, proj)

        assert result["success"] is False
        assert result["error"] == "project_exists"
        assert "merge_capture" in result["message"]

    def test_existing_project_untouched_byte_for_byte(self, tmp_path: Path):
        """拒绝时**一个字节都不能动**——这是本修复的核心保证。"""
        proj = tmp_path / "proj"
        s1 = _make_session(tmp_path, "aa11", ["/api/orders"])
        generate(s1, proj)

        # 模拟用户人工编辑
        registry = load_registry(proj)
        registry["endpoints"][0]["description"] = "用户手写的重要说明"
        registry["registry_version"] = 7
        save_registry(proj, registry)

        before = _snapshot(proj)
        result = generate(_make_session(tmp_path, "bb22", ["/api/stocks"]), proj)
        after = _snapshot(proj)

        assert result["success"] is False
        assert before == after, "拒绝生成时项目文件被改动了"

    def test_locked_project_reports_lock(self, tmp_path: Path):
        proj = tmp_path / "proj"
        generate(_make_session(tmp_path, "aa11", ["/api/orders"]), proj)
        pj = load_project(proj)
        pj["locked"] = True
        (proj / "project.json").write_text(json.dumps(pj, ensure_ascii=False, indent=2),
                                           encoding="utf-8")

        result = generate(_make_session(tmp_path, "bb22", ["/api/stocks"]), proj)
        assert result["success"] is False
        assert result["existing_locked"] is True
        assert load_project(proj)["locked"] is True, "locked 状态被改动了"

    def test_locked_refused_even_with_overwrite(self, tmp_path: Path):
        proj = tmp_path / "proj"
        generate(_make_session(tmp_path, "aa11", ["/api/orders"]), proj)
        pj = load_project(proj)
        pj["locked"] = True
        (proj / "project.json").write_text(json.dumps(pj, ensure_ascii=False, indent=2),
                                           encoding="utf-8")
        before = _snapshot(proj)

        result = generate(_make_session(tmp_path, "bb22", ["/api/stocks"]), proj,
                          overwrite=True)
        assert result["success"] is False
        assert result["error"] == "project_locked"
        assert _snapshot(proj) == before

    def test_reports_what_would_have_been_lost(self, tmp_path: Path):
        """拒绝时告诉用户现有项目长什么样，便于判断该换目录还是该 merge。"""
        proj = tmp_path / "proj"
        generate(_make_session(tmp_path, "aa11", ["/api/orders"]), proj)
        result = generate(_make_session(tmp_path, "bb22", ["/api/stocks"]), proj)
        assert result["existing_site_name"] == "api-example-com"
        assert result["existing_registry_version"] == 1
        assert result["existing_locked"] is False


class TestOverwriteOptIn:
    def test_overwrite_true_rebuilds(self, tmp_path: Path):
        proj = tmp_path / "proj"
        generate(_make_session(tmp_path, "aa11", ["/api/orders"]), proj)
        result = generate(_make_session(tmp_path, "bb22", ["/api/stocks"]), proj,
                          overwrite=True)
        assert result.get("success") is not False
        paths = [e["path"] for e in load_registry(proj)["endpoints"]]
        assert paths == ["/api/stocks"], "overwrite=true 应当重建"

    def test_empty_dir_works_normally(self, tmp_path: Path):
        proj = tmp_path / "fresh"
        result = generate(_make_session(tmp_path, "aa11", ["/api/orders"]), proj)
        assert result.get("success") is not False
        assert project_exists(proj)

    def test_non_project_dir_with_files_allowed(self, tmp_path: Path):
        """目录里有无关文件但没 project.json / registry.json → 不算项目，允许生成。"""
        proj = tmp_path / "withfiles"
        proj.mkdir()
        (proj / "notes.txt").write_text("hello", encoding="utf-8")
        result = generate(_make_session(tmp_path, "aa11", ["/api/orders"]), proj)
        assert result.get("success") is not False


# --------------------------------------------------------------------------- #
class TestSiteNameStability:
    """同站点多轮抓包必须得到一致的 site_name / `.env` 前缀。

    改造前 site_name 从 session_id 切出来（含时间戳与随机后缀），同站点每次生成都变，
    用户 `.env` 里配好的 `__PREFIX___TOKEN` 就失效了。
    """

    def test_same_host_same_site_name_across_sessions(self, tmp_path: Path):
        s1 = _make_session(tmp_path, "aa11", ["/api/orders"])
        s2 = _make_session(tmp_path, "bb22", ["/api/users"])
        a1 = json.loads((s1 / "analysis.json").read_text(encoding="utf-8"))
        a2 = json.loads((s2 / "analysis.json").read_text(encoding="utf-8"))
        assert _site_name_from_analysis(s1.name, a1) == _site_name_from_analysis(s2.name, a2)

    def test_site_name_derived_from_host(self, tmp_path: Path):
        s = _make_session(tmp_path, "aa11", ["/api/orders"])
        a = json.loads((s / "analysis.json").read_text(encoding="utf-8"))
        assert _site_name_from_analysis(s.name, a) == "api-example-com"

    def test_uses_majority_host(self):
        analysis = {"endpoints": [
            {"host": "a.example.com"}, {"host": "a.example.com"}, {"host": "b.example.com"},
        ]}
        assert _site_name_from_analysis("20260101_000000_x_aa11", analysis) == "a-example-com"

    def test_falls_back_when_no_endpoints(self):
        assert _site_name_from_analysis("20260101_000000_mysite_aa11", {"endpoints": []}) == "mysite"


# --------------------------------------------------------------------------- #
class TestInitProjectGuard:
    def test_init_project_refuses_existing(self, tmp_path: Path):
        proj = tmp_path / "p"
        init_project(proj, "site")
        with pytest.raises(FileExistsError):
            init_project(proj, "site")

    def test_init_project_exist_ok(self, tmp_path: Path):
        proj = tmp_path / "p"
        init_project(proj, "site")
        init_project(proj, "site", exist_ok=True)   # 不抛
        assert load_project(proj)["site_name"] == "site"