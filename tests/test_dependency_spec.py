# -*- coding: utf-8 -*-
"""回归测试：依赖规格一致、可复现，且发布包**解包后能跑**（#9）。

三个问题：

1. **依赖未锁定**：`pyproject.toml` 写 `fastmcp>=2.0`，`requirements.txt` 写 `>=2.3,<5`，
   两处不一致；且没有上界/精确版本，不同时间安装会解析出不同依赖。
2. **运行依赖与测试依赖混在一起**：使用者按 README 装运行环境时被装上 pytest；
   而 `pip install -e .` 又拿不到测试工具，导致 `asyncio_mode=auto` 被静默忽略。
3. **发布包从未被真正验证**：没人对 zip 本身跑过测试，于是「包内
   test_package_agent.py 因为找不到 package-agent.py 必然失败」这种问题只能等使用者撞上。

修复后：requirements.txt 精确锁定运行依赖、requirements-dev.txt 单独放测试依赖、
pyproject 与 requirements 区间一致（本文件断言）、`package-agent.py --verify` 解包实跑。
"""
from __future__ import annotations

import importlib.util
import re
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PY = ROOT / "package-agent.py"

# 本文件验证的是**仓库源码树**的依赖规格与打包脚本。技能导入包里按设计不含
# package-agent.py（那是发布者工具），所以依赖它的用例在包内必然失败——
# 显式 skip 并说明原因，比在解包验收里留下一片红要诚实。
_REPO_ONLY = pytest.mark.skipif(
    not PY.exists(),
    reason="仅适用于仓库源码树：技能导入包按设计不含 package-agent.py",
)


def _pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _requirements(name: str) -> list[str]:
    path = ROOT / name
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-r "):      # -r requirements.txt 是引用，不是包名
            continue
        out.append(line)
    return out


def _split(req: str) -> tuple[str, str]:
    """'fastmcp==4.0.10' → ('fastmcp', '4.0.10')"""
    match = re.match(r"^([A-Za-z0-9_.\-]+)\s*(.*)$", req)
    assert match, req
    return match.group(1).lower(), match.group(2).strip()


# --------------------------------------------------------------------------- #
class TestRuntimeRequirementsPinned:
    def test_runtime_deps_are_exact(self):
        """运行依赖精确锁定：同一 commit 装出同一套依赖。"""
        for req in _requirements("requirements.txt"):
            name, spec = _split(req)
            assert spec.startswith("=="), f"{name} 未精确锁定：{spec}"

    def test_test_deps_not_in_runtime(self):
        """pytest 不该出现在运行依赖里。"""
        names = {_split(r)[0] for r in _requirements("requirements.txt")}
        assert "pytest" not in names
        assert "pytest-asyncio" not in names

    def test_dev_requirements_pull_runtime(self):
        text = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
        assert "-r requirements.txt" in text

    def test_dev_requirements_have_test_tools(self):
        names = {_split(r)[0] for r in _requirements("requirements-dev.txt")}
        assert {"pytest", "pytest-asyncio"} <= names


class TestPiProjectMatchesRequirements:
    """pyproject 与 requirements.txt 不能各说各话（改造前就是这样）。"""

    def test_same_package_set(self):
        runtime = {_split(r)[0] for r in _requirements("requirements.txt")}
        declared = {_split(d)[0] for d in _pyproject()["project"]["dependencies"]}
        assert declared == runtime, (
            f"pyproject 声明 {sorted(declared)}，requirements.txt 是 {sorted(runtime)}"
        )

    def test_pinned_version_satisfies_declared_range(self):
        """requirements 的精确版本必须落在 pyproject 的区间内。"""
        pinned = {_split(r)[0]: _split(r)[1].lstrip("=") for r in _requirements("requirements.txt")}
        for dep in _pyproject()["project"]["dependencies"]:
            name, spec = _split(dep)
            version = pinned[name]
            lower = re.search(r">=\s*([0-9.]+)", spec)
            upper = re.search(r"<\s*([0-9.]+)", spec)
            if lower:
                assert _v(version) >= _v(lower.group(1)), f"{name} {version} < 下界 {lower.group(1)}"
            if upper:
                assert _v(version) < _v(upper.group(1)), f"{name} {version} >= 上界 {upper.group(1)}"


def _v(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", text))


# --------------------------------------------------------------------------- #
@_REPO_ONLY
class TestPackageVerification:
    """解包验收：对**实际发出去的那份 zip**跑测试。

    注意这些用例本身会打包 + 解包 + 起一次 pytest 子进程，比较慢；它们验证的是
    `package-agent.py --verify` 这个能力，而不是包内容的具体断言。
    """

    def _module(self):
        spec = importlib.util.spec_from_file_location("package_agent", PY)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_verify_flag_exists(self):
        source = (ROOT / "package-agent.py").read_text(encoding="utf-8")
        assert "--verify" in source
        assert "def verify_zip" in source

    def test_verify_checks_skill_md_at_root(self):
        source = (ROOT / "package-agent.py").read_text(encoding="utf-8")
        assert "SKILL.md 不在包根" in source

    def test_verify_runs_pytest_in_unpacked_dir(self, tmp_path: Path):
        """端到端：真打一个包，解包后跑测试，断言退出码 0（无 FAIL）。"""
        mod = self._module()
        dest = tmp_path / "pkg.zip"
        mod.build_zip(dest)
        code = mod.verify_zip(dest, python=sys.executable)
        assert code == 0, "解包后的技能包测试未通过（见 stdout）"

    def test_package_tests_skip_cleanly(self, tmp_path: Path):
        """包内不该出现「因为缺仓库脚本而报错」的失败——应当是 skip。"""
        mod = self._module()
        dest = tmp_path / "pkg.zip"
        mod.build_zip(dest)
        with zipfile.ZipFile(dest) as zf:
            test_src = zf.read("tests/test_package_agent.py").decode("utf-8")
        assert "skipif" in test_src, "包内测试没有对「缺少仓库脚本」做 skip"
        assert "package-agent.py/.ps1" in test_src


class TestDocsMentionDevRequirements:
    def test_reference_points_to_dev_requirements(self):
        for name in ("docs/reference.md", "docs/reference.en.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            assert "requirements-dev.txt" in text, f"{name} 未提到 requirements-dev.txt"