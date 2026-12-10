# -*- coding: utf-8 -*-
"""响应体上限与超限行为：drop / truncate / store，以及 0 = 不限制。

改造前只有一个上限常量，超限就**整条丢弃**（该端点因此永远拿不到 response_schema）。
这是「内容大量丢失」最主要的来源，所以三种行为都要逐一钉住。
"""
from __future__ import annotations

import asyncio
import base64
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.capture import CaptureSession  # noqa: E402
from webapi_extractor.redaction import FULL, STANDARD  # noqa: E402
from webapi_extractor.storage import SessionStore  # noqa: E402


class FakeCDP:
    def __init__(self, payload: str, base64_encoded: bool = False) -> None:
        self.payload = payload
        self.base64_encoded = base64_encoded

    async def send(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        return {"body": self.payload, "base64Encoded": self.base64_encoded}


def _run(payload: str, limit: int, tmp_path: Path, *, behavior: str = "drop",
         policy=None, base64_encoded: bool = False, resource_type: str = "XHR") -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        store = SessionStore(tmp_path)
        session = CaptureSession("s", "https://example.com/", store, limit, 300,
                                 policy=policy, over_limit_behavior=behavior)
        session.status = "capturing"
        session.directory.mkdir(parents=True, exist_ok=True)
        session.request_meta["r1"] = {"url": "https://example.com/api", "resourceType": resource_type}
        await session.on_finished({"requestId": "r1"}, FakeCDP(payload, base64_encoded))
        return session.event_queue.get_nowait()

    return asyncio.run(run())


# --------------------------------------------------------------------------- #
class TestDropIsTheDefault:
    def test_over_limit_dropped(self, tmp_path: Path):
        event = _run("x" * 5000, 1000, tmp_path)
        assert event["body"] is None
        assert event["body_dropped"] is True
        assert event["body_truncated"] is True
        assert event["size"] == 5000
        assert event["over_limit_behavior"] == "drop"

    def test_under_limit_kept_verbatim(self, tmp_path: Path):
        event = _run('{"ok":true}', 1000, tmp_path)
        assert event["body"] == '{"ok":true}'
        assert event["body_dropped"] is False


class TestTruncate:
    def test_text_body_kept_up_to_limit(self, tmp_path: Path):
        event = _run("a" * 500, 100, tmp_path, behavior="truncate")
        assert event["body"] == "a" * 100
        assert event["body_dropped"] is False
        assert event["body_truncated"] is True
        assert event["size"] == 500
        assert event["stored_size"] == 100

    def test_base64_body_truncated_on_decoded_bytes(self, tmp_path: Path):
        raw = b"z" * 400
        event = _run(base64.b64encode(raw).decode(), 50, tmp_path,
                     behavior="truncate", base64_encoded=True)
        assert event["body_dropped"] is False
        assert base64.b64decode(event["body"]) == b"z" * 50
        assert event["size"] == 400


class TestStoreEverything:
    def test_zero_limit_never_drops(self, tmp_path: Path):
        """0 = 不限制：再大的体也完整保留（这是 full 模式的推荐配置）。"""
        big = '{"items":"' + "y" * 200_000 + '"}'
        event = _run(big, 0, tmp_path)
        assert event["body"] == big
        assert event["body_dropped"] is False
        assert event["body_truncated"] is False

    def test_store_behavior_keeps_over_limit_body(self, tmp_path: Path):
        big = "w" * 5000
        event = _run(big, 1000, tmp_path, behavior="store")
        assert event["body"] == big
        assert event["body_dropped"] is False


class TestScriptLimit:
    def test_script_saved_in_full_up_to_two_megabytes(self, tmp_path: Path):
        async def run() -> Path:
            store = SessionStore(tmp_path)
            session = CaptureSession("s", "https://example.com/", store, 10 * 1024 * 1024, 300)
            session.status = "capturing"
            session.directory.mkdir(parents=True, exist_ok=True)
            session.request_meta["r1"] = {"resourceType": "Script"}
            await session.on_finished({"requestId": "r1"}, FakeCDP("var a=1;"))
            return session.directory / "scripts" / "r1.js"

        assert asyncio.run(run()).read_text(encoding="utf-8") == "var a=1;"

    def test_zero_script_limit_keeps_whole_script(self, tmp_path: Path):
        async def run() -> int:
            store = SessionStore(tmp_path)
            session = CaptureSession("s", "https://example.com/", store, 10 * 1024 * 1024, 300,
                                     script_save_limit=0)
            session.status = "capturing"
            session.directory.mkdir(parents=True, exist_ok=True)
            session.request_meta["r1"] = {"resourceType": "Script"}
            await session.on_finished({"requestId": "r1"}, FakeCDP("q" * 300_000))
            return (session.directory / "scripts" / "r1.js").stat().st_size

        assert asyncio.run(run()) == 300_000


class TestResponseRedaction:
    def test_standard_keeps_response_body(self, tmp_path: Path):
        body = '{"token":"' + "t" * 40 + '"}'
        event = _run(body, 10_000, tmp_path, policy=STANDARD)
        assert event["body"] == body

    def test_strict_policy_masks_json_response(self, tmp_path: Path):
        from webapi_extractor.redaction import RedactionPolicy

        body = '{"token":"' + "t" * 40 + '","items":[1,2]}'
        event = _run(body, 10_000, tmp_path,
                     policy=RedactionPolicy(url_query=True, response_body=True))
        assert "***" in event["body"]
        assert '"items":[1,2]' in event["body"]

    def test_full_policy_keeps_response_verbatim(self, tmp_path: Path):
        body = '{"password":"hunter2"}'
        event = _run(body, 10_000, tmp_path, policy=FULL)
        assert event["body"] == body


class TestSessionMetadataRecordsMode:
    def test_full_mode_session_flags_itself(self, tmp_path: Path):
        store = SessionStore(tmp_path)
        session = CaptureSession("s", "https://example.com/", store, 0, 300, policy=FULL)
        metadata = session.metadata()
        assert metadata["redaction_level"] == "full"
        assert metadata["redaction_full"] is True
        assert "测试账号" in metadata["warning"]
        assert metadata["capture_settings"]["response_body_limit"] == 0

    def test_standard_mode_has_no_warning(self, tmp_path: Path):
        store = SessionStore(tmp_path)
        session = CaptureSession("s", "https://example.com/", store, 256 * 1024, 300)
        metadata = session.metadata()
        assert metadata["redaction_level"] == "standard"
        assert "warning" not in metadata