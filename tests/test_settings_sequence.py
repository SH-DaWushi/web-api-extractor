# -*- coding: utf-8 -*-
"""回归测试：连续保存不得丢失先前保存的设置。

v0.3.0 上线后发现的缺陷（#4）：把「预设不该写进文件」的修复做在了 ``save()`` 里，
而 ``save_partial()`` 又经由 ``save()`` 落盘，于是「调用方显式给了哪些键」这个判断
被套用了两次——**连续保存两次时，第一次写的键全部丢失**。

表现：用户在设置页把脱敏调成「严格」，之后又调了个采集上限，脱敏级别悄悄回到「标准」。

上一轮的测试只覆盖了「保存一次」，所以没抓到。这里补的是**序列**场景：任何两项设置
先后保存，都必须同时生效。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.settings import SettingsStore  # noqa: E402
from webapi_extractor.settings_ui import SettingsApi  # noqa: E402


@pytest.fixture()
def store(tmp_path: Path) -> SettingsStore:
    return SettingsStore(tmp_path, environ={})


@pytest.fixture()
def api(store: SettingsStore) -> SettingsApi:
    return SettingsApi(store)


def _file_keys(store: SettingsStore) -> set[str]:
    if not store.path.exists():
        return set()
    return set(json.loads(store.path.read_text(encoding="utf-8"))["values"])


# --------------------------------------------------------------------------- #
class TestSequentialSaves:
    """核心回归：先存 A 再存 B，A 必须还在。"""

    def test_level_survives_unrelated_change(self, api, store):
        api.update({"redaction.level": "strict"})
        assert store.current().level == "strict"

        api.update({"capture.response_body_limit": 0})

        assert store.current().level == "strict", "改无关项后脱敏级别被打回默认"
        values = store.current().values
        assert values["redaction.url_query"] is True
        assert values["redaction.response_body"] is True
        assert values["capture.response_body_limit"] == 0

    def test_unrelated_survives_level_change(self, api, store):
        api.update({"capture.response_body_limit": 0})
        api.update({"redaction.level": "strict"})

        assert store.current().values["capture.response_body_limit"] == 0, "切级别丢了上限"

    @pytest.mark.parametrize("first,second", [
        ({"capture.max_sessions": 7}, {"capture.idle_timeout_seconds": 60}),
        ({"generate.default_value_gates": "relaxed"}, {"capture.response_body_limit": 0}),
        ({"analysis.noise_sample_count": 10}, {"generate.include_noise": True}),
        ({"redaction.level": "strict"}, {"generate.fetchxml_keep_filters": True}),
    ])
    def test_any_two_items_both_survive(self, api, store, first, second):
        """任意两项先后保存，都必须同时生效——不只测「级别 + 上限」这一种组合。"""
        api.update(first)
        api.update(second)
        values = store.current().values
        for key, want in {**first, **second}.items():
            if key == "redaction.level":
                assert store.current().level == want, f"{key} 丢失"
            else:
                assert values[key] == want, f"{key} 丢失"

    def test_full_level_both_survive(self, api, store):
        """full 级别需要显式确认，单独一条用例。"""
        api.update({"redaction.level": "full"}, acknowledge_full=True)
        api.update({"capture.response_body_limit": 0})

        assert store.current().level == "full", "改无关项后 full 被打回"
        assert store.current().values["capture.response_body_limit"] == 0

    def test_three_sequential_saves(self, api, store):
        api.update({"capture.max_sessions": 9})
        api.update({"redaction.level": "strict"})
        api.update({"capture.response_body_limit": 0})

        values = store.current().values
        assert values["capture.max_sessions"] == 9
        assert store.current().level == "strict"
        assert values["capture.response_body_limit"] == 0

    def test_file_keeps_all_saved_keys(self, api, store):
        api.update({"capture.max_sessions": 5})
        api.update({"capture.idle_timeout_seconds": 90})
        keys = _file_keys(store)
        assert "capture.max_sessions" in keys and "capture.idle_timeout_seconds" in keys

    def test_reload_from_disk_preserves_all(self, api, store):
        """新建一个 store（等价于重启服务）后，全部设置必须仍在。"""
        api.update({"redaction.level": "strict"})
        api.update({"capture.response_body_limit": 0})

        fresh = SettingsStore(store.data_root, environ={})
        assert fresh.current().level == "strict"
        assert fresh.current().values["capture.response_body_limit"] == 0


# --------------------------------------------------------------------------- #
class TestPresetsStillNotPersisted:
    """修 #4 不能把「预设细节不落盘」的修复退回去。"""

    def test_selecting_level_does_not_write_switches(self, api, store):
        api.update({"redaction.level": "strict"})
        keys = _file_keys(store)
        assert "redaction.level" in keys
        assert "redaction.url_query" not in keys, "预设展开的细项不该落盘"

    def test_page_submitting_full_form_keeps_form_consistent(self, api, store):
        """页面「保存」提交的是整份表单（含所有细项的显示值）。"""
        api.update({"redaction.level": "strict"})
        before = store.current().values
        # 模拟页面把当前生效值整份回传，只改了上限
        form = {k: v for k, v in before.items()}
        form["capture.response_body_limit"] = 0
        api.update(form)

        assert store.current().level == "strict"
        assert store.current().values["capture.response_body_limit"] == 0
        assert "redaction.url_query" not in _file_keys(store)

    def test_custom_switches_are_persisted_and_survive(self, api, store):
        api.update({"redaction.level": "custom", "redaction.url_query": True})
        api.update({"capture.max_sessions": 6})

        values = store.current().values
        assert store.current().level == "custom"
        assert values["redaction.url_query"] is True
        assert values["capture.max_sessions"] == 6

    def test_custom_then_unrelated_keeps_switch(self, api, store):
        api.update({"redaction.level": "custom"})
        api.update({"redaction.request_tokens": False})
        api.update({"capture.max_sessions": 4})

        assert store.current().level == "custom"
        assert store.current().values["redaction.request_tokens"] is False


# --------------------------------------------------------------------------- #
class TestStoreContract:
    """存储层两个方法的契约必须清晰，这是 #4 的根因所在。"""

    def test_save_replaces_whole_keyset(self, store):
        store.save({"capture.max_sessions": 5, "capture.idle_timeout_seconds": 90})
        store.save({"capture.max_sessions": 6})       # 整份替换
        keys = _file_keys(store)
        assert keys == {"capture.max_sessions"}
        assert store.current().values["capture.idle_timeout_seconds"] == 300   # 回默认

    def test_save_partial_merges(self, store):
        store.save_partial({"capture.max_sessions": 5})
        store.save_partial({"capture.idle_timeout_seconds": 90})
        assert _file_keys(store) == {"capture.max_sessions", "capture.idle_timeout_seconds"}

    def test_save_partial_removes_key_reset_to_default(self, store):
        store.save_partial({"capture.max_sessions": 5})
        store.save_partial({"capture.max_sessions": 3})   # 3 是默认值
        assert "capture.max_sessions" not in _file_keys(store)
        assert store.current().values["capture.max_sessions"] == 3

    def test_save_partial_rejects_invalid(self, store):
        with pytest.raises(ValueError):
            store.save_partial({"capture.max_sessions": -1})


# --------------------------------------------------------------------------- #
class TestImportExport:
    def test_import_replaces_not_merges(self, api, store):
        api.update({"capture.max_sessions": 8})
        api.import_payload({"values": {"capture.idle_timeout_seconds": 60}})
        keys = _file_keys(store)
        assert "capture.idle_timeout_seconds" in keys
        assert "capture.max_sessions" not in keys, "导入应整份替换，而非合并"

    def test_export_after_multiple_saves(self, api, store):
        api.update({"redaction.level": "strict"})
        api.update({"capture.response_body_limit": 0})
        exported = store.export_payload()["values"]
        assert exported["redaction.level"] == "strict"
        assert exported["capture.response_body_limit"] == 0

    def test_roundtrip_then_change_level(self, api, store, tmp_path):
        api.update({"redaction.level": "full"}, acknowledge_full=True)
        payload = store.export_payload()

        other = SettingsStore(tmp_path / "other", environ={})
        SettingsApi(other).import_payload({**payload, "acknowledge_full": True})
        SettingsApi(other).update({"redaction.level": "standard"})
        # 切回 standard 后细项必须是 standard 预设，而不是残留的 full
        assert other.current().values["redaction.request_secrets"] is True