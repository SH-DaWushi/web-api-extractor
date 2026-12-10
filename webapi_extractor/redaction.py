"""Redact credential material before events enter the shareable capture log.

脱敏是**可配置**的：级别与细项来自 ``settings.json``（见 ``settings.py``），
本模块只负责按策略执行。默认策略（``STANDARD``）与改造前逐字节一致，因此既有
调用方与测试不受影响。

四个级别的效果：

    full      什么都不抹——用于测试账号/测试数据下打通功能、分析加密链路；
    standard  抹请求体的密码/token 字段与 Authorization/Cookie 头（旧行为）；
    strict    在 standard 之上再抹 URL query 里的凭据与 JSON 响应体的凭据字段；
    custom    逐项开关，参数见 ``settings.SPEC``。

不变量（任何级别都成立）
------------------------
* 被抹掉的值仍写 ``redaction_meta``（``len`` / ``shape``），下游不必看到明文也能
  判明明密文——这是「完整保留」开关之外，密文识别仍然可靠的原因；
* 被抹位置的占位符恒为 ``***``，生成器会跳过它，绝不会烘成参数默认值。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit

from .bodies import parse_form_urlencoded
from .crypto_analyzer import value_shape


SECRET_FIELD_NAMES = {"password", "passwd", "pwd", "secret", "captcha_code"}
TOKEN_FIELD_PATTERN = re.compile(
    r"(?:token|access[_-]?token|refresh[_-]?token|api[_-]?key|secret)", re.I)
LOGIN_PATH_PATTERN = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|auth|session|token|oauth)(?:/|$)", re.I)

# 复合命名的凭据字段：login_password / oldPwd / secretKey / user_passwd ……
# 只做精确匹配会全部漏掉，而它们与 password 同等敏感。
_DEFAULT_MARKERS = ("password", "passwd", "pwd", "secret", "passcode")

#: 值被抹掉时的占位符。与 ``settings.REDACTION_MASK`` 保持一致。
MASK = "***"


@dataclass(frozen=True)
class RedactionPolicy:
    """一次抓包/一次解析所使用的脱敏策略（不可变快照）。

    会话创建时取一份，整个会话内不变——中途改设置不会让同一次抓包里出现
    「前半段抹、后半段不抹」的混合数据。
    """

    request_secrets: bool = True
    request_tokens: bool = True
    token_min_length: int = 16
    auth_header: bool = True
    cookie_header: bool = True
    url_query: bool = False
    response_body: bool = False
    secret_markers: tuple[str, ...] = _DEFAULT_MARKERS
    token_pattern: str = TOKEN_FIELD_PATTERN.pattern

    @property
    def active(self) -> bool:
        """是否有任何一项在脱敏（全关即「完整保留」）。"""
        return any((self.request_secrets, self.request_tokens, self.auth_header,
                    self.cookie_header, self.url_query, self.response_body))

    @property
    def level_name(self) -> str:
        for name, gate in (
            ("full", not self.active),
            ("strict", self.url_query and self.response_body),
            ("standard", not self.url_query and not self.response_body),
        ):
            if gate:
                return name
        return "custom"

    def secret_field(self, name: Any) -> bool:
        if not self.request_secrets:
            return False
        low = str(name).lower()
        if low in SECRET_FIELD_NAMES:
            return True
        return any(marker in low for marker in self.secret_markers)

    def looks_secret(self, name: Any) -> bool:
        """是否**像**凭据字段——不受开关影响，供「完整保留」模式记录形态元数据。

        判定与 ``secret_field`` 完全同源（内置精确名 + 用户 markers），只是不理会
        开关：形态元数据本身不含值，记下来只有好处。
        """
        low = str(name).lower()
        if low in SECRET_FIELD_NAMES:
            return True
        return any(marker in low for marker in self.secret_markers)

    def token_field(self, name: Any) -> bool:
        if not self.request_tokens:
            return False
        try:
            return bool(re.search(self.token_pattern, str(name), re.I))
        except re.error:                      # 正则坏掉时退回内置模式，不炸抓包
            return bool(TOKEN_FIELD_PATTERN.search(str(name)))

    def token_like(self, name: Any, value: str) -> bool:
        return self.token_field(name) and len(value) >= self.token_min_length

    @classmethod
    def from_values(cls, values: dict[str, Any]) -> "RedactionPolicy":
        """从 ``settings`` 的规范值构造。级别预设已由 settings.materialize 展开。"""
        from .settings import DEFAULT_SECRET_MARKERS

        markers = values.get("redaction.secret_markers")
        if not markers or (isinstance(markers, str) and markers.startswith("__")):
            markers = list(DEFAULT_SECRET_MARKERS)
        return cls(
            request_secrets=bool(values.get("redaction.request_secrets", True)),
            request_tokens=bool(values.get("redaction.request_tokens", True)),
            token_min_length=int(values.get("redaction.token_min_length", 16)),
            auth_header=bool(values.get("redaction.auth_header", True)),
            cookie_header=bool(values.get("redaction.cookie_header", True)),
            url_query=bool(values.get("redaction.url_query", False)),
            response_body=bool(values.get("redaction.response_body", False)),
            secret_markers=tuple(str(m) for m in markers),
            token_pattern=str(values.get("redaction.token_pattern", TOKEN_FIELD_PATTERN.pattern)),
        )


#: 改造前行为 = 默认策略。所有 ``policy=None`` 的调用都走它。
STANDARD = RedactionPolicy()

#: 完整保留（什么都不抹）。
FULL = RedactionPolicy(
    request_secrets=False, request_tokens=False, auth_header=False,
    cookie_header=False, url_query=False, response_body=False,
)


def _policy(policy: RedactionPolicy | None) -> RedactionPolicy:
    return STANDARD if policy is None else policy


def _is_secret_field(name: Any, policy: RedactionPolicy | None = None) -> bool:
    return _policy(policy).secret_field(name)


def is_auth_candidate(url: str, post_data: str | None = None) -> bool:
    if LOGIN_PATH_PATTERN.search(url):
        return True
    if not post_data:
        return False
    try:
        value = json.loads(post_data)
    except (TypeError, json.JSONDecodeError):
        return any(name in post_data.lower() for name in SECRET_FIELD_NAMES)
    return isinstance(value, dict) and any(str(key).lower() in SECRET_FIELD_NAMES for key in value)


def _redact_json(
    value: Any, path: str = "$", policy: RedactionPolicy | None = None
) -> tuple[Any, list[str], dict[str, dict]]:
    """Redact secrets while preserving SHAPE METADATA.

    Returns (redacted_value, token_paths, shape_meta). The value is fully masked
    ("***"), but shape_meta records ``{"len": N, "shape": "base64|hex|plain"}``
    per redacted path — downstream crypto detection can tell a 344-char base64
    RSA ciphertext from a short plaintext password without seeing either.

    ``policy`` 为 None 时用 STANDARD（旧行为）。``FULL`` 策略下值原样保留，
    但**仍然**为「像凭据的字段」产出 shape_meta —— 密文识别不依赖脱敏是否发生。
    """
    active = _policy(policy)
    paths: list[str] = []
    shape_meta: dict[str, dict] = {}
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            child_path = f"{path}.{key}"
            secret = active.secret_field(key)
            token = (not secret) and isinstance(item, str) and active.token_like(key, item)
            if not active.active and isinstance(item, str) and active.looks_secret(key):
                # 完整保留：值不动，但仍记形态，下游判密文的依据不丢。
                shape_meta[child_path] = {"len": len(item), "shape": value_shape(item)}
                redacted[key] = item
            elif secret or token:
                if isinstance(item, str):
                    shape_meta[child_path] = {"len": len(item), "shape": value_shape(item)}
                if token:
                    paths.append(child_path)
                redacted[key] = MASK
            else:
                redacted[key], child_paths, child_meta = _redact_json(item, child_path, active)
                paths.extend(child_paths)
                shape_meta.update(child_meta)
        return redacted, paths, shape_meta
    if isinstance(value, list):
        redacted_items = []
        for index, item in enumerate(value):
            redacted_item, child_paths, child_meta = _redact_json(item, f"{path}[{index}]", active)
            redacted_items.append(redacted_item)
            paths.extend(child_paths)
            shape_meta.update(child_meta)
        return redacted_items, paths, shape_meta
    return value, paths, shape_meta


def redact_headers(
    headers: dict[str, str], policy: RedactionPolicy | None = None
) -> dict[str, str]:
    active = _policy(policy)
    result: dict[str, str] = {}
    for name, value in headers.items():
        lowered = name.lower()
        if lowered == "authorization":
            if not active.auth_header:
                result[name] = value
                continue
            scheme = value.split(" ", 1)[0] if value else "Bearer"
            result[name] = f"{scheme} {MASK}"
        elif lowered in {"cookie", "set-cookie"}:
            if not active.cookie_header:
                result[name] = value
                continue
            names = [part.split("=", 1)[0].strip() for part in value.split(";") if part.strip()]
            result[name] = "; ".join(f"{cookie}={MASK}" for cookie in names)
        else:
            result[name] = value
    return result


def _redact_form(
    payload: str, policy: RedactionPolicy | None = None
) -> tuple[str, list[str], dict[str, dict]]:
    """表单编码体的脱敏，语义与 _redact_json 一致（值遮蔽 + 保留形态元数据）。

    修复前这里直接原样返回，导致**表单提交的明文密码被完整写进 capture.jsonl**
    （见 issue #22）。
    """
    active = _policy(policy)
    pairs = parse_form_urlencoded(payload)
    if pairs is None:
        return payload, [], {}
    out: list[str] = []
    token_paths: list[str] = []
    shape_meta: dict[str, dict] = {}
    for name, raw_value in pairs:
        field = unquote_plus(name)
        value = unquote_plus(raw_value)
        secret = active.secret_field(field)
        token = (not secret) and active.token_like(field, value)
        if value and (secret or token):
            path = f"$.{field}"
            shape_meta[path] = {"len": len(value), "shape": value_shape(value)}
            if token:
                token_paths.append(path)
            out.append(f"{name}={MASK}")
        else:
            out.append(f"{name}={raw_value}")
    return "&".join(out), token_paths, shape_meta


def redact_payload(
    payload: str | None, policy: RedactionPolicy | None = None
) -> tuple[str | None, list[str], dict[str, dict]]:
    """Returns (redacted_payload, token_paths, shape_meta). shape_meta 见 _redact_json.

    支持 JSON 与 ``application/x-www-form-urlencoded`` 两种体；
    两者都遮蔽敏感值并保留形态元数据（len/shape），供密文判定复用。
    """
    if payload is None:
        return None, [], {}
    active = _policy(policy)
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        return _redact_form(payload, active)
    redacted, token_paths, shape_meta = _redact_json(parsed, "$", active)
    if redacted == parsed:
        return payload, token_paths, shape_meta     # 没有改动：连格式都不动
    return json.dumps(redacted, ensure_ascii=False, separators=(",", ":")), token_paths, shape_meta


def redact_url_query(url: str | None, policy: RedactionPolicy | None = None) -> str | None:
    """抹掉 URL 查询串里名字像凭据的参数值（strict / custom 开启时）。

    只动 **值**：路径、参数名与顺序全部保留，因此端点归并与参数化不受影响。
    """
    active = _policy(policy)
    if url is None or not active.url_query:
        return url
    parts = urlsplit(url)
    if not parts.query:
        return url
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs:
        return url
    changed = False
    redacted_pairs: list[tuple[str, str]] = []
    for name, value in pairs:
        if value and (active.secret_field(name) or active.token_like(name, value)):
            redacted_pairs.append((name, MASK))
            changed = True
        else:
            redacted_pairs.append((name, value))
    if not changed:
        return url
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(redacted_pairs, doseq=True), parts.fragment))


def redact_response_body(
    body: str | None, policy: RedactionPolicy | None = None
) -> str | None:
    """按策略抹掉 **JSON** 响应体里的凭据字段。

    只处理能按 JSON 解析的体——HTML / 纯文本 / 二进制不猜结构，原样保留
    （猜错会把响应改坏，比不脱敏更糟）。抹后重新紧凑序列化，原有格式会变。
    """
    active = _policy(policy)
    if body is None or not active.response_body:
        return body
    try:
        parsed = json.loads(body)
    except (TypeError, json.JSONDecodeError):
        return body
    redacted, _, _ = _redact_json(parsed, "$", active)
    if redacted == parsed:
        return body
    return json.dumps(redacted, ensure_ascii=False, separators=(",", ":"))