# -*- coding: utf-8 -*-
"""设置存储：优先级、校验、热重载、导入导出。

这个模块是「安全取舍可配置」的地基，出错的方式都很安静：

- 优先级写反 → 用户在页面上改了没反应，或环境变量被静默忽略；
- 校验过松 → 一个负数上限会让「超限丢弃」判定永远成立，抓包结果全是空 body；
- 校验过严或静默回退 → 用户改错一个字段，整份设置被悄悄重置。

因此这里逐条断言：优先级、越界拒绝、坏值报错（不静默）、未知键报错、
保存后立即可读、以及「默认值必须等于改造前的行为」。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.settings import (  # noqa: E402
    ENV_KEYS,
    LEVEL_PRESETS,
    SPEC,
    SettingsError,
    SettingsStore,
    coerce,
    default_values,
    materialize,
    validate,
)


@pytest.fixture()
def store(tmp_path: Path) -> SettingsStore:
    return SettingsStore(tmp_path, environ={})


# --------------------------------------------------------------------------- #
# 默认值 = 改造前的行为
# --------------------------------------------------------------------------- #
class TestDefaultsMatchLegacy:
    """没有 settings.json、没有环境变量时，行为必须与改造前完全一致。"""

    def test_legacy_values(self, store: SettingsStore):
        values = store.current().values
        assert values["capture.response_body_limit"] == 256 * 1024
        assert values["capture.idle_timeout_seconds"] == 300
        assert values["capture.max_sessions"] == 3
        assert values["analysis.noise_response_bytes"] == 1024 * 1024
        assert values["analysis.noise_sample_count"] == 50
        assert values["redaction.level"] == "standard"

    def test_default_level_is_not_dangerous(self):
        values = default_values()
        assert values["redaction.level"] == "standard"
        assert values["capture.over_limit_behavior"] == "drop"
        assert values["generate.default_value_gates"] == "strict"
        assert values["generate.include_noise"] is False

    def test_settings_snapshot_matches_legacy_fields(self, store: SettingsStore):
        settings = store.to_settings()
        assert settings.response_body_limit == 256 * 1024
        assert settings.idle_timeout_seconds == 300
        assert settings.max_sessions == 3
        assert settings.noise_response_bytes == 1048576
        assert settings.noise_sample_count == 50
        assert settings.redaction_level == "standard"
        assert settings.policy.active is True


# --------------------------------------------------------------------------- #
# 优先级：settings.json > 环境变量 > 默认
# --------------------------------------------------------------------------- #
class TestPrecedence:
    def test_env_beats_default(self, tmp_path: Path):
        store = SettingsStore(tmp_path, environ={"WEB_API_EXTRACTOR_RESPONSE_LIMIT": "1024"})
        resolved = store.current()
        assert resolved.values["capture.response_body_limit"] == 1024
        assert resolved.sources["capture.response_body_limit"] == "env"

    def test_file_beats_env(self, tmp_path: Path):
        """设置页保存过的值优先于环境变量（页面是唯一事实源）。"""
        store = SettingsStore(tmp_path, environ={"WEB_API_EXTRACTOR_RESPONSE_LIMIT": "1024"})
        store.save_partial({"capture.response_body_limit": 4096})
        resolved = store.current()
        assert resolved.values["capture.response_body_limit"] == 4096
        assert resolved.sources["capture.response_body_limit"] == "file"

    def test_env_still_applies_to_unsaved_keys(self, tmp_path: Path):
        """只保存了一个键，其余键仍然认环境变量——升级不打破既有脚本。"""
        store = SettingsStore(tmp_path, environ={"WEB_API_EXTRACTOR_MAX_SESSIONS": "9"})
        store.save_partial({"capture.response_body_limit": 4096})
        resolved = store.current()
        assert resolved.values["capture.max_sessions"] == 9
        assert resolved.sources["capture.max_sessions"] == "env"
        assert resolved.env_overridden() == ["capture.max_sessions"]

    def test_invalid_env_value_warns_instead_of_crashing(self, tmp_path: Path):
        store = SettingsStore(tmp_path, environ={"WEB_API_EXTRACTOR_RESPONSE_LIMIT": "abc"})
        resolved = store.current()
        assert resolved.values["capture.response_body_limit"] == 256 * 1024
        assert any("WEB_API_EXTRACTOR_RESPONSE_LIMIT" in w for w in resolved.warnings)

    def test_every_env_key_points_at_a_real_field(self):
        for env_name, key in ENV_KEYS.items():
            assert key in SPEC, f"{env_name} 指向了不存在的设置项 {key}"
            coerce(key, SPEC[key].default)      # 环境变量字符串化后必须能过校验


# --------------------------------------------------------------------------- #
# 校验
# --------------------------------------------------------------------------- #
class TestValidation:
    @pytest.mark.parametrize("value", [-1, "abc", None, "", 2 ** 40])
    def test_bad_ints_rejected(self, store: SettingsStore, value):
        with pytest.raises(ValueError):
            store.save_partial({"capture.idle_timeout_seconds": value})

    def test_zero_limit_allowed(self):
        """0 = 不限制，是合法值（改造前会被当成非法）。"""
        assert coerce("capture.response_body_limit", 0) == 0

    def test_unknown_level_rejected(self):
        with pytest.raises(ValueError, match="redaction.level"):
            coerce("redaction.level", "yolo")

    def test_unknown_key_rejected(self):
        with pytest.raises(ValueError, match="未知设置项"):
            validate({"capture.nope": 1})

    def test_unknown_key_in_file_warns_not_fails(self, tmp_path: Path):
        """文件里多出键（降级安装）只警告——不能因此让整个工具起不来。"""
        (tmp_path / "settings.json").write_text(
            json.dumps({"schema_version": 1, "values": {"capture.ghost": 1}}), encoding="utf-8")
        resolved = SettingsStore(tmp_path, environ={}).current()
        assert any("capture.ghost" in w for w in resolved.warnings)

    def test_broken_file_is_an_error_not_a_silent_reset(self, tmp_path: Path):
        (tmp_path / "settings.json").write_text("{not json", encoding="utf-8")
        with pytest.raises(SettingsError):
            SettingsStore(tmp_path, environ={}).current()

    def test_future_schema_version_rejected(self, tmp_path: Path):
        (tmp_path / "settings.json").write_text(
            json.dumps({"schema_version": 99, "values": {}}), encoding="utf-8")
        with pytest.raises(SettingsError, match="schema_version"):
            SettingsStore(tmp_path, environ={}).current()

    def test_bad_regex_rejected(self):
        with pytest.raises(ValueError, match="正则"):
            coerce("redaction.token_pattern", "(unclosed")

    def test_secret_markers_accept_lines_and_commas(self):
        assert coerce("redaction.secret_markers", "password, pwd\nsecret") == [
            "password", "pwd", "secret"]
        with pytest.raises(ValueError):
            coerce("redaction.secret_markers", "  \n ,, ")


# --------------------------------------------------------------------------- #
# 脱敏级别与细项
# --------------------------------------------------------------------------- #
class TestLevels:
    @pytest.mark.parametrize("level", ["full", "standard", "strict"])
    def test_presets_cover_redaction_switches(self, level):
        """级别预设必须覆盖 redaction 组的全部开关（否则切换级别会留下混合状态）。"""
        preset = LEVEL_PRESETS[level]
        switches = {k for k, f in SPEC.items()
                    if f.group == "redaction" and f.kind == "bool"}
        assert set(preset) == switches, f"{level} 预设缺项或多项：{set(preset) ^ switches}"

    def test_standard_preset_is_the_legacy_behaviour(self):
        preset = LEVEL_PRESETS["standard"]
        assert preset["redaction.request_secrets"] is True
        assert preset["redaction.auth_header"] is True
        assert preset["redaction.cookie_header"] is True
        assert preset["redaction.url_query"] is False
        assert preset["redaction.response_body"] is False

    def test_full_preset_redacts_nothing(self):
        assert not any(LEVEL_PRESETS["full"].values())

    def test_selecting_level_overrides_custom_switches(self):
        """级别不是 custom 时，细项显示值必须与级别一致。"""
        values = materialize({**default_values(), "redaction.level": "full",
                              "redaction.request_secrets": True})
        assert values["redaction.request_secrets"] is False

    def test_custom_keeps_switches(self):
        values = materialize({**default_values(), "redaction.level": "custom",
                              "redaction.response_body": True})
        assert values["redaction.response_body"] is True

    def test_store_reports_full_mode(self, store: SettingsStore):
        store.save_partial({"redaction.level": "full"})
        assert store.current().is_full is True
        assert store.to_settings().policy.active is False


# --------------------------------------------------------------------------- #
# 持久化
# --------------------------------------------------------------------------- #
class TestPersistence:
    def test_save_then_reload(self, tmp_path: Path):
        store = SettingsStore(tmp_path, environ={})
        store.save_partial({"capture.response_body_limit": 0,
                            "capture.over_limit_behavior": "store"})
        reloaded = SettingsStore(tmp_path, environ={})
        assert reloaded.current().values["capture.response_body_limit"] == 0
        assert reloaded.current().values["capture.over_limit_behavior"] == "store"

    def test_save_writes_schema_version(self, store: SettingsStore):
        store.save_partial({"capture.max_sessions": 5})
        raw = json.loads(store.path.read_text(encoding="utf-8"))
        assert raw["schema_version"] == 1
        assert raw["values"]["capture.max_sessions"] == 5

    def test_invalidate_picks_up_external_edit(self, store: SettingsStore):
        """外部手工改文件后，invalidate + current 必须读到新值（不做缓存欺骗）。"""
        store.save_partial({"capture.max_sessions": 5})
        raw = json.loads(store.path.read_text(encoding="utf-8"))
        raw["values"]["capture.max_sessions"] = 7
        store.path.write_text(json.dumps(raw), encoding="utf-8")
        store.invalidate()
        assert store.current().values["capture.max_sessions"] == 7

    def test_reset_removes_file_and_restores_env(self, tmp_path: Path):
        store = SettingsStore(tmp_path, environ={"WEB_API_EXTRACTOR_MAX_SESSIONS": "9"})
        store.save_partial({"capture.max_sessions": 2})
        assert store.current().values["capture.max_sessions"] == 2
        resolved = store.reset()
        assert not store.path.exists()
        assert resolved.values["capture.max_sessions"] == 9
        assert resolved.sources["capture.max_sessions"] == "env"

    def test_export_import_roundtrip(self, store: SettingsStore):
        store.save_partial({"capture.response_body_limit": 0,
                            "generate.default_value_gates": "relaxed"})
        payload = store.export_payload()
        fresh = SettingsStore(store.data_root / "other", environ={})
        fresh.import_payload(payload)
        assert fresh.current().values["capture.response_body_limit"] == 0
        assert fresh.current().values["generate.default_value_gates"] == "relaxed"

    def test_export_only_contains_saved_keys(self, store: SettingsStore):
        """导出的是「存过的项」，不是展开后的生效值。

        否则导入到另一台机器时，级别预设展开出的细项会被当成用户显式选择写进文件。
        """
        store.save_partial({"redaction.level": "strict"})
        exported = store.export_payload()["values"]
        assert exported == {"redaction.level": "strict"}, exported

    def test_import_does_not_freeze_level_preset(self, store: SettingsStore):
        store.save_partial({"redaction.level": "full"})
        payload = store.export_payload()
        fresh = SettingsStore(store.data_root / "other2", environ={})
        fresh.import_payload(payload)
        fresh.save_partial({"redaction.level": "standard"})
        # 切回 standard 后细项应回到 standard 预设，而不是残留 full 的「全 false」
        assert fresh.current().values["redaction.request_secrets"] is True
        assert fresh.current().values["redaction.auth_header"] is True