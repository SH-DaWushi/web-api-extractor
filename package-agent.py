# -*- coding: utf-8 -*-
"""纯 Python 版技能打包（E-1：不依赖 PowerShell，受限环境可用）。

用法：
    python package-agent.py [-o web-api-extractor-agent.zip]

产出的是**技能导入包**：解压后必须自足。runbook/00 让 Agent 跑 bootstrap 与
start_server.py / mcp_call.py，SKILL.md 的硬规则也要求用 start_server.py。
这些文件此前漏在清单外，打出来的 zip 导入后按手册走会直接找不到脚本，
所以清单里少一项是**错误**，不能静默跳过。

INCLUDE 必须与 package-agent.ps1 的 $include 一致（两者都对使用者分发，
tests/test_package_agent.py 会逐项比对，防止只改一边）。
"""
from __future__ import annotations

import argparse
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# 与 package-agent.ps1 的 $include 一一对应（同一顺序）
INCLUDE = (
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "README.md",
    "README.en.md",
    "SKILL.md",
    "docs",
    "runbook",
    "LICENSE",
    "bootstrap.py",
    "bootstrap.ps1",
    "bootstrap.sh",
    "install-agent.ps1",
    "start_server.py",
    "run_http.py",
    "mcp_call.py",
    ".vscode",
    "webapi_extractor",
    "tests",
)

# 与 .ps1 里那段 `Where-Object { $_.FullName -match "(__pycache__|...)" }` 等价
EXCLUDE_DIRS = frozenset({"__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache",
                          ".venv", ".git"})
EXCLUDE_DIR_SUFFIXES = (".egg-info",)
EXCLUDE_FILE_SUFFIXES = (".pyc", ".pyo")


def iter_packaged(root: Path = ROOT):
    """按 INCLUDE 展开出待打包文件（相对 root 的 Path），已剔除运行产物。"""
    missing = [item for item in INCLUDE if not (root / item).exists()]
    if missing:
        # 绝不静默跳过：缺文件要在打包时炸掉，而不是等导入后按手册走才发现。
        raise FileNotFoundError(f"打包清单里不存在：{', '.join(missing)}（根目录 {root}）")

    for item in INCLUDE:
        src = root / item
        if not src.is_dir():
            yield src
            continue
        for path in src.rglob("*"):
            if not path.is_file():
                continue
            parts = path.relative_to(root).parts
            if any(p in EXCLUDE_DIRS for p in parts):
                continue
            if any(p.endswith(EXCLUDE_DIR_SUFFIXES) for p in parts):
                continue
            if path.suffix in EXCLUDE_FILE_SUFFIXES:
                continue
            yield path


def build_zip(dest: Path, root: Path = ROOT) -> list[str]:
    """打包到 dest，返回写入的 arcname 列表（已排序，便于比对与测试）。

    条目不套一层目录（等价于 .ps1 的 Compress-Archive `staging/*`），
    解压后 SKILL.md 就在根上 —— 技能导入要求 SKILL.md 位于包根。
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    # 先收集再排序，保证 zip 条目顺序稳定（rglob 的枚举顺序依赖文件系统）
    entries = sorted((p.relative_to(root).as_posix(), p) for p in iter_packaged(root))

    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, path in entries:
            zf.write(path, arcname)
    return [arcname for arcname, _ in entries]


def verify_zip(dest: Path, *, python: str | None = None) -> int:
    """解包到临时目录并**实跑测试**——发布前对「实际发出去的东西」做验收。

    为什么不能在仓库里跑一遍就当验收：包内是**解包后的子集**，路径、相对引用、
    `tests/` 对仓库根脚本的依赖都可能与仓库不同。改造前没人对 zip 本身做过验证，
    于是「包内 test_package_agent.py 因为找不到 package-agent.py 而必然失败」这种
    问题只能等使用者撞上。
    """
    import subprocess
    import sys
    import tempfile

    if not dest.exists():
        print(f"[verify] 找不到 {dest}，先打包再验收")
        return 1

    with tempfile.TemporaryDirectory(prefix="wae-verify-") as tmp:
        target = Path(tmp) / "skill"
        with zipfile.ZipFile(dest) as zf:
            zf.extractall(target)
        print(f"[verify] 解包到 {target}")

        if "SKILL.md" not in {p.name for p in target.iterdir()}:
            print("[verify] FAIL：SKILL.md 不在包根，技能导入会失败")
            return 1

        # 包内的测试里，依赖仓库专属脚本的那些应当**明确 skip**，而不是红。
        result = subprocess.run(
            [python or sys.executable, "-m", "pytest", "tests", "-q",
             "--override-ini=asyncio_mode=auto"],
            cwd=str(target), capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=600,
        )
        tail = "\n".join((result.stdout or "").strip().splitlines()[-12:])
        print(tail)
        if result.returncode == 0:
            print("[verify] PASS：解包后的技能包测试全部通过")
            return 0
        print("[verify] FAIL：解包后的技能包测试未通过")
        if result.stderr:
            print(result.stderr[-2000:])
        return result.returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="打包 web-api-extractor 技能导入包")
    parser.add_argument("-o", "--output", default="web-api-extractor-agent.zip",
                        help="输出 zip 路径；相对路径按仓库根解析（默认在仓库根建 %(default)s）")
    parser.add_argument("--verify", action="store_true",
                        help="打包后解包到临时目录并实跑测试（发布前验收用）")
    args = parser.parse_args(argv)

    dest = Path(args.output)
    if not dest.is_absolute():
        dest = ROOT / dest
    if dest.exists():
        # Compress-Archive 也覆盖旧包；留旧 zip 会让人以为打成功了
        dest.unlink()

    names = build_zip(dest)
    print(f"Created {dest}")
    print(f"  {len(names)} 个文件，{dest.stat().st_size} 字节")
    print(f"  zip 内有 SKILL.md: {'SKILL.md' in names}")
    if args.verify:
        return verify_zip(dest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
