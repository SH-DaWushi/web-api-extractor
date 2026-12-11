"""Runtime configuration for the extractor.

``Settings`` 是**运行时使用的不可变快照**；它由 ``settings.SettingsStore`` 解析
``settings.json`` / 环境变量 / 默认值得来（优先级：文件 > 环境变量 > 默认）。

为什么还要有这一层
------------------
运行时代码需要一个「本次会话就此固定」的值集合：抓包进行到一半时用户改了上限，
不应该让同一次抓包前后写法不一致。因此 ``CaptureSession`` 拿的是快照，而
``analyze_traffic`` / ``generate_mcp_server`` 每次现读（它们是无状态的一次性动作）。

``from_environment()`` 保留原语义并向后兼容：它等价于「按默认数据目录解析」——
即文件优先、环境变量次之。改造前只认环境变量的脚本照旧工作。
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .redaction import RedactionPolicy
from .settings import Resolved, SettingsStore


@dataclass(frozen=True)
class Settings:
    data_root: Path
    # ---- 改造前就有的 6 项（顺序与含义保持不变） --------------------------
    response_body_limit: int = 256 * 1024      # 0 = 不限制
    idle_timeout_seconds: int = 5 * 60
    max_sessions: int = 3
    # Issue #2: 分析期的体积/频次启发式阈值（标记待复核，不删除）。
    noise_response_bytes: int = 1024 * 1024
    noise_sample_count: int = 50
    # ---- 新增（全部有默认值，旧调用方不受影响） ---------------------------
    over_limit_behavior: str = "drop"          # drop | truncate | store
    script_save_limit: int = 2 * 1024 * 1024   # 0 = 不限制
    capture_max_queue_bytes: int = 64 * 1024 * 1024
    proxy_mode: str = "auto"                   # auto | direct | system
    builtin_noise_rules: bool = True
    include_noise: bool = False
    default_value_gates: str = "strict"        # strict | relaxed | off
    fetchxml_keep_filters: bool = False
    write_confirm: bool = True
    probe_timeout_ms: int = 15000
    policy: RedactionPolicy = field(default_factory=lambda: RedactionPolicy())
    settings_warnings: tuple[str, ...] = ()
    settings_sources: dict[str, str] = field(default_factory=dict)

    # ------------------------------------------------------------------ #
    @classmethod
    def from_store(cls, resolved: Resolved) -> "Settings":
        """由一份已解析的设置构造运行时快照。"""
        values = resolved.values
        return cls(
            data_root=resolved.path.parent,
            response_body_limit=int(values["capture.response_body_limit"]),
            idle_timeout_seconds=int(values["capture.idle_timeout_seconds"]),
            max_sessions=int(values["capture.max_sessions"]),
            noise_response_bytes=int(values["analysis.noise_response_bytes"]),
            noise_sample_count=int(values["analysis.noise_sample_count"]),
            over_limit_behavior=str(values["capture.over_limit_behavior"]),
            script_save_limit=int(values["capture.script_save_limit"]),
            capture_max_queue_bytes=int(values["capture.capture_max_queue_bytes"]),
            proxy_mode=str(values["capture.proxy_mode"]),
            builtin_noise_rules=bool(values["analysis.builtin_noise_rules"]),
            include_noise=bool(values["generate.include_noise"]),
            default_value_gates=str(values["generate.default_value_gates"]),
            fetchxml_keep_filters=bool(values["generate.fetchxml_keep_filters"]),
            write_confirm=bool(values["generate.write_confirm"]),
            probe_timeout_ms=int(values["probe.timeout_ms"]),
            policy=RedactionPolicy.from_values(values),
            settings_warnings=tuple(resolved.warnings),
            settings_sources=dict(resolved.sources),
        )

    @classmethod
    def from_environment(cls) -> "Settings":
        """按默认数据目录解析设置（文件 > 环境变量 > 默认）。

        名字沿用改造前的 ``from_environment``：既有脚本与测试直接调用它，语义
        向后兼容（没有 settings.json 时行为与只读环境变量完全一致）。
        """
        root = Path(os.environ.get("WEB_API_EXTRACTOR_DATA", "~/.webapiextractor")).expanduser()
        store = SettingsStore(root)
        settings = cls.from_store(store.resolve())
        if settings.response_body_limit < 0:
            raise ValueError("Extractor limits must be positive")
        if settings.idle_timeout_seconds <= 0 or settings.max_sessions <= 0:
            raise ValueError("Extractor limits must be positive")
        if settings.noise_response_bytes <= 0 or settings.noise_sample_count <= 0:
            raise ValueError("Extractor noise thresholds must be positive")
        return settings

    # ------------------------------------------------------------------ #
    @property
    def sessions_dir(self) -> Path:
        return self.data_root / "sessions"

    @property
    def auth_states_dir(self) -> Path:
        return self.data_root / "auth_states"

    @property
    def audit_path(self) -> Path:
        return self.data_root / "audit.log"

    @property
    def settings_path(self) -> Path:
        return self.data_root / "settings.json"

    @property
    def redaction_level(self) -> str:
        return self.policy.level_name

    def ensure_directories(self) -> None:
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        self.auth_states_dir.mkdir(parents=True, exist_ok=True)
        readme = self.auth_states_dir / "README.txt"
        if not readme.exists():
            readme.write_text(
                "This directory contains credentials. Do not commit, sync, or screenshot it.\n",
                encoding="utf-8",
            )
        gitignore = self.auth_states_dir / ".gitignore"
        if not gitignore.exists():
            gitignore.write_text("*\n!.gitignore\n!README.txt\n", encoding="utf-8")