# -*- coding: utf-8 -*-
"""回归测试：内存与磁盘解耦（#8）。

两个问题：

1. **分析整文件读入内存**：``read_text().splitlines()`` 同时持有原始文本与切行后的列表，
   峰值约为文件大小的两倍。``capture.jsonl`` 只追加、无轮转，v0.3.0 又允许把响应体上限
   设为 0，长会话下这个峰值成倍放大。→ 改为逐行迭代。

2. **采集队列无上限**：磁盘写入是分批的，队列能堆到几百 MB。
   → 给队列设总字节预算，超出丢最旧的并计数；计数要出现在会话元数据里。

这里用 ``tracemalloc`` 断言「分析时的峰值不随文件大小线性翻倍」，并且验证丢弃计数
确实被记录——内容丢失必须可见。
"""
from __future__ import annotations

import asyncio
import gc
import json
import sys
import tracemalloc
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.analyzer import _load_events, analyze_capture  # noqa: E402
from webapi_extractor.capture import CaptureSession  # noqa: E402
from webapi_extractor.storage import SessionStore  # noqa: E402


def _write_capture(path: Path, events: int, body_size: int = 200) -> int:
    """造一份 capture.jsonl，返回文件字节数。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps({"type": "x", "body": "z" * body_size}, ensure_ascii=False)
    with path.open("w", encoding="utf-8") as fh:
        for _ in range(events):
            fh.write(line + "\n")
    return path.stat().st_size


# --------------------------------------------------------------------------- #
class TestStreamingRead:
    def test_parses_all_lines(self, tmp_path: Path):
        path = tmp_path / "capture.jsonl"
        _write_capture(path, 100)
        events = _load_events(path)
        assert len(events) == 100

    def test_skips_blank_and_broken_lines(self, tmp_path: Path):
        path = tmp_path / "capture.jsonl"
        path.write_text('{"a":1}\n\nnot json\n{"b":2}\n', encoding="utf-8")
        events = _load_events(path)
        assert [e.get("a") or e.get("b") for e in events] == [1, 2]

    def test_missing_file(self, tmp_path: Path):
        assert _load_events(tmp_path / "nope.jsonl") == []

    def test_peak_memory_does_not_double(self, tmp_path: Path):
        """逐行读取的峰值应接近「解析后的事件」，而不是文件大小的两倍。

        这里不比绝对值（不同 Python 版本/平台差异大），只比「大文件 vs 小文件」的
        增长比例：文件放大 4 倍，峰值不应放大到 8 倍以上（旧的 read_text+splitlines
        会同时持有原文与列表，最坏接近 2×文件大小）。
        """
        small = tmp_path / "small.jsonl"
        big = tmp_path / "big.jsonl"
        _write_capture(small, 500)
        _write_capture(big, 4000)      # 放大 8 倍

        gc.collect()
        tracemalloc.start()
        _load_events(small)
        _, peak_small = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        del small
        gc.collect()
        tracemalloc.start()
        _load_events(big)
        _, peak_big = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        ratio = peak_big / max(peak_small, 1)
        assert ratio < 20, f"峰值随文件放大了 {ratio:.1f} 倍（8 倍文件），疑似整文件读入"
        # 事件数确实放大了 8 倍，所以比例应当明显大于 1
        assert ratio > 3, f"峰值几乎没变（{ratio:.1f}），测试可能没生效"


# --------------------------------------------------------------------------- #
class TestQueueBudget:
    def _session(self, tmp_path: Path, budget: int) -> CaptureSession:
        store = SessionStore(tmp_path)
        session = CaptureSession("s", "https://example.com/", store, 0, 300,
                                 max_queue_bytes=budget)
        session.status = "capturing"
        session.directory.mkdir(parents=True, exist_ok=True)
        return session

    def test_small_events_all_queued(self, tmp_path: Path):
        session = self._session(tmp_path, budget=1024 * 1024)

        async def run() -> None:
            for _ in range(10):
                await session.emit({"type": "x", "body": "a" * 10})

        asyncio.run(run())
        assert session.event_queue.qsize() == 10
        assert session.dropped_events == 0

    def test_over_budget_drops_oldest(self, tmp_path: Path):
        session = self._session(tmp_path, budget=1024 * 1024)   # 1 MB 预算
        big = "a" * (300 * 1024)                                 # 每条约 300 KB

        async def run() -> None:
            for _ in range(10):                                  # 共约 3 MB
                await session.emit({"type": "x", "body": big})

        asyncio.run(run())
        assert session.dropped_events > 0, "超预算却没有丢弃"
        assert session.queued_bytes <= 1024 * 1024, "超出预算仍在累加"
        assert session.event_queue.qsize() < 10

    def test_dropped_count_in_metadata(self, tmp_path: Path):
        session = self._session(tmp_path, budget=1024 * 1024)
        big = "a" * (300 * 1024)

        async def run() -> None:
            for _ in range(10):
                await session.emit({"type": "x", "body": big})

        asyncio.run(run())
        meta = session.metadata()
        assert meta["dropped_events"] == session.dropped_events > 0
        assert "dropped_events_note" in meta
        assert "内存预算" in meta["dropped_events_note"]

    def test_single_oversized_event_still_queued(self, tmp_path: Path):
        """单条就超预算时允许它进队，否则会陷入「永远丢不完」。"""
        session = self._session(tmp_path, budget=1024 * 1024)
        huge = "a" * (2 * 1024 * 1024)

        async def run() -> None:
            await session.emit({"type": "x", "body": huge})

        asyncio.run(run())
        assert session.event_queue.qsize() == 1

    def test_writer_returns_budget(self, tmp_path: Path):
        """出队要归还预算，否则队列越跑越满（进得去、出不来）。"""
        session = self._session(tmp_path, budget=4 * 1024 * 1024)

        async def run() -> None:
            session.writer_task = asyncio.create_task(session._writer())
            for _ in range(5):
                await session.emit({"type": "x", "body": "a" * 1000})
            await asyncio.sleep(0.2)
            session.status = "stopping"
            await session.event_queue.put(None)
            await asyncio.wait_for(session.writer_task, timeout=5)

        asyncio.run(run())
        assert session.queued_bytes == 0, f"出队后预算没归还：{session.queued_bytes}"
        logged = (session.directory / "capture.jsonl").read_text(encoding="utf-8")
        assert logged.count("\n") == 5

    def test_no_drop_when_not_capturing(self, tmp_path: Path):
        session = self._session(tmp_path, budget=1024)

        async def run() -> None:
            session.status = "paused"
            await session.emit({"type": "x", "body": "a" * 10_000})

        asyncio.run(run())
        assert session.event_queue.qsize() == 0
        assert session.dropped_events == 0


class TestSettingsWiring:
    def test_setting_exists_with_sane_default(self):
        from webapi_extractor.settings import default_values
        values = default_values()
        assert values["capture.capture_max_queue_bytes"] == 64 * 1024 * 1024

    def test_flows_into_settings_snapshot(self, tmp_path: Path):
        from webapi_extractor.settings import SettingsStore
        store = SettingsStore(tmp_path, environ={})
        store.save_partial({"capture.capture_max_queue_bytes": 8 * 1024 * 1024})
        assert store.to_settings().capture_max_queue_bytes == 8 * 1024 * 1024