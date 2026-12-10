# -*- coding: utf-8 -*-
"""脱敏分级：full / standard / strict / custom 的逐项行为。

改造前脱敏是写死的：请求体凭据一律抹掉、URL 与响应体一律不抹。这组测试守住三件事：

1. **standard 与改造前逐字节一致**——默认路径不许因为「支持了分级」而悄悄变了；
2. **full 真的什么都不抹**，但**仍然**产出 len/shape 元数据（密文识别不依赖脱敏）；
3. **strict 只抹值、不动结构**——URL 的路径与参数名必须原样，否则端点归并会散架。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.crypto_analyzer import value_shape  # noqa: E402
from webapi_extractor.redaction import (  # noqa: E402
    FULL,
    MASK,
    STANDARD,
    RedactionPolicy,
    redact_headers,
    redact_payload,
    redact_response_body,
    redact_url_query,
)


def _strict() -> RedactionPolicy:
    return RedactionPolicy(url_query=True, response_body=True)


# --------------------------------------------------------------------------- #
class TestStandardUnchanged:
    """默认策略 = 改造前行为。这些断言就是旧测试的同义改写，不许变。"""

    def test_password_field_masked(self):
        body = json.dumps({"username": "bob", "password": "hunter2", "page": 1})
        red, _, _ = redact_payload(body)
        parsed = json.loads(red)
        assert parsed["password"] == MASK
        assert parsed["username"] == "bob"

    def test_token_field_masked_only_when_long_enough(self):
        long_token = "a" * 40
        red, paths, _ = redact_payload(json.dumps({"access_token": long_token, "x": 1}))
        assert json.loads(red)["access_token"] == MASK
        assert paths == ["$.access_token"]
        red, _, _ = redact_payload(json.dumps({"access_token": "short"}))
        assert json.loads(red)["access_token"] == "short"

    def test_authorization_keeps_scheme(self):
        out = redact_headers({"Authorization": "Bearer abc.def.ghi"})
        assert out["Authorization"] == "Bearer " + MASK

    def test_cookie_keeps_names(self):
        out = redact_headers({"Cookie": "JSESSIONID=abc; theme=dark"})
        assert out["Cookie"] == f"JSESSIONID={MASK}; theme={MASK}"

    def test_form_body_masked(self):
        red, _, meta = redact_payload("username=bob&password=hunter2")
        assert "password=***" in red
        assert "$.password" in meta

    def test_url_untouched_by_default(self):
        url = "https://example.com/api?token=abcdef0123456789&page=2"
        assert redact_url_query(url) == url

    def test_response_body_untouched_by_default(self):
        body = json.dumps({"token": "x" * 40, "data": [1, 2]})
        assert redact_response_body(body) == body


# --------------------------------------------------------------------------- #
class TestFullPreservesEverything:
    def test_password_kept_verbatim_and_shape_recorded(self):
        body = json.dumps({"username": "bob", "password": "hunter2!"})
        red, _, meta = redact_payload(body, FULL)
        assert red == body, "完整保留模式下必须逐字节原样，连格式都不许变"
        assert meta["$.password"] == {"len": 8, "shape": value_shape("hunter2!")}

    def test_ciphertext_shape_still_detected(self):
        """密文识别不依赖脱敏是否发生——这是 full 模式仍可分析加密的原因。"""
        cipher = "Q" * 344
        _, _, meta = redact_payload(json.dumps({"password": cipher}), FULL)
        assert meta["$.password"]["len"] == 344
        assert meta["$.password"]["shape"] == "base64"

    def test_headers_kept(self):
        headers = {"Authorization": "Bearer abc.def", "Cookie": "sid=xyz"}
        assert redact_headers(headers, FULL) == headers

    def test_url_and_response_kept(self):
        url = "https://example.com/api?token=abcdef0123456789"
        assert redact_url_query(url, FULL) == url
        body = json.dumps({"token": "x" * 40})
        assert redact_response_body(body, FULL) == body

    def test_policy_reports_inactive(self):
        assert FULL.active is False
        assert FULL.level_name == "full"


# --------------------------------------------------------------------------- #
class TestStrictMasksMore:
    def test_url_credential_value_masked_path_preserved(self):
        url = "https://example.com/api/v1/items/42?token=abcdef0123456789&page=2&q=hello"
        out = redact_url_query(url, _strict())
        assert out.startswith("https://example.com/api/v1/items/42?")
        assert "token=%2A%2A%2A" in out or "token=***" in out
        assert "page=2" in out
        assert "q=hello" in out, "普通参数不该被抹"

    def test_url_without_secrets_unchanged(self):
        url = "https://example.com/api/items?page=2&size=10"
        assert redact_url_query(url, _strict()) == url

    def test_endpoint_path_unaffected(self):
        """路径必须原样——否则参数化与同构合并会把端点拆散。"""
        out = redact_url_query("https://example.com/api/user/123?session=s" + "x" * 30, _strict())
        assert "/api/user/123" in out

    def test_response_body_credentials_masked(self):
        body = json.dumps({"token": "y" * 40, "items": [1, 2]})
        out = redact_response_body(body, _strict())
        parsed = json.loads(out)
        assert parsed["token"] == MASK
        assert parsed["items"] == [1, 2]

    def test_non_json_response_left_alone(self):
        """HTML / 纯文本不猜结构——猜错会把响应改坏，比不脱敏更糟。"""
        html = "<html><body>token=abcdef0123456789</body></html>"
        assert redact_response_body(html, _strict()) == html

    def test_json_without_secrets_keeps_body(self):
        body = json.dumps({"items": [1, 2, 3]})
        assert redact_response_body(body, _strict()) == body


# --------------------------------------------------------------------------- #
class TestCustomSwitches:
    def test_only_passwords(self):
        policy = RedactionPolicy(request_tokens=False)
        red, paths, _ = redact_payload(
            json.dumps({"password": "p", "access_token": "t" * 40}), policy)
        parsed = json.loads(red)
        assert parsed["password"] == MASK
        assert parsed["access_token"] == "t" * 40
        assert paths == []

    def test_token_min_length_respected(self):
        policy = RedactionPolicy(token_min_length=4)
        red, _, _ = redact_payload(json.dumps({"token": "abcdefgh"}), policy)
        assert json.loads(red)["token"] == MASK

    def test_custom_markers(self):
        """自定义 markers 是**追加**到内置标记之外，不是替换。

        若做成替换，用户填错一个词就会让 ``user_password`` 这类复合字段失去保护，
        而它以前一直被保护——配置项不该有这种「静默降级」的形状。
        """
        policy = RedactionPolicy(secret_markers=("password", "passwd", "apikey"))
        red, _, _ = redact_payload(
            json.dumps({"apikey": "v", "loginName": "bob", "user_password": "p"}), policy)
        parsed = json.loads(red)
        assert parsed["apikey"] == MASK, "用户新加的 marker 没生效"
        assert parsed["loginName"] == "bob", "普通字段被误伤"
        assert parsed["user_password"] == MASK, "内置 password 语义必须保留"

    def test_default_markers_cover_legacy_set(self):
        """策略的默认 markers 必须覆盖改造前硬编码的那组词。"""
        for marker in ("password", "passwd", "pwd", "secret", "passcode"):
            assert marker in RedactionPolicy().secret_markers, marker

    def test_auth_header_kept_when_disabled(self):
        policy = RedactionPolicy(auth_header=False)
        assert redact_headers({"Authorization": "Bearer abc"}, policy)["Authorization"] == "Bearer abc"

    def test_level_name_derivation(self):
        assert STANDARD.level_name == "standard"
        assert _strict().level_name == "strict"
        assert FULL.level_name == "full"
        assert RedactionPolicy(url_query=True).level_name == "custom"


# --------------------------------------------------------------------------- #
class TestPolicyRoundTrip:
    """settings 的规范值 → 策略，必须与级别预设一致。"""

    @pytest.mark.parametrize("level,expected", [
        ("full", False), ("standard", True), ("strict", True),
    ])
    def test_policy_active_by_level(self, level, expected):
        from webapi_extractor.settings import default_values, materialize

        values = materialize({**default_values(), "redaction.level": level})
        assert RedactionPolicy.from_values(values).active is expected

    def test_legacy_default_argument_is_standard(self):
        body = json.dumps({"password": "hunter2"})
        assert redact_payload(body)[0] == redact_payload(body, STANDARD)[0]
        assert redact_payload(body)[0] != redact_payload(body, FULL)[0]