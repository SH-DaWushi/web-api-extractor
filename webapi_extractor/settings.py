# -*- coding: utf-8 -*-
"""用户设置（settings.json）：字段规范、校验、优先级与热重载。

为什么要有这一层
----------------
改造前，本工具的所有「安全 vs 可用」取舍都写死在代码里，用户只能靠 7 个环境
变量影响其中一小部分，而且改任何一项都得重启服务：

  * 响应体超过 256 KB **整条丢弃** → 该端点永远拿不到 response_schema；
  * 请求体凭据一律抹成 ``***`` → 明密文不可区分，只能人工四层核实；
  * 生成的工具默认值有 6 道门槛 → 大量真实可用的默认值被丢成 ``None``。

这些取舍没有唯一正确答案：同一个用户在「生产站点日常抓包」和「拿测试账号
打通一个内部系统」两种场景下要的东西正好相反。因此本模块把取舍**变成设置**，
默认值与改造前完全一致（行为不漂移），需要时可由设置页面逐项放开。

优先级
------
    settings.json  >  环境变量  >  内置默认

即：**页面保存过的值压过环境变量**（设置页是唯一事实源），而从未保存过的项
仍然认环境变量——这样升级后既不会打破既有脚本，也不会出现「页面改了没生效」。
每项的实际来源都会标注在设置页与 ``get_settings`` 的返回里（``file`` / ``env``
/ ``default``）。

热重载
------
``SettingsStore`` 带缓存；设置页保存后调用 ``invalidate()``，下一次读取即生效。
进行中的抓包会话沿用创建时的快照（见 ``CaptureSession``），语义明确可预期。
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

SCHEMA_VERSION = 1

#: 整数类型的上限，仅用于挡住明显离谱的输入（不是业务约束）。
INT_MAX = 2 ** 31 - 1

#: 脱敏在「值被抹掉」时代替原值的占位符。生成器会跳过它，避免把 ``***``
#: 烘成工具参数的默认值。
REDACTION_MASK = "***"


# --------------------------------------------------------------------------- #
# 字段规范
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Field:
    """一个可配置项。``kind`` 决定校验方式与页面控件类型。"""

    key: str
    kind: str                    # bool | int | enum | str | str_list | regex
    default: Any
    group: str
    label: str
    help: str
    label_en: str = ""
    help_en: str = ""
    minimum: int | None = None
    maximum: int | None = None
    choices: tuple[str, ...] = ()
    choice_labels: dict[str, str] = field(default_factory=dict)
    choice_labels_en: dict[str, str] = field(default_factory=dict)
    advanced: bool = False
    #: 该字段仅在脱敏级别为 custom 时生效（页面据此置灰）。
    custom_only: bool = False


GROUPS: dict[str, dict[str, str]] = {
    "redaction": {
        "title": "脱敏",
        "title_en": "Redaction",
        "desc": "抓包落盘前对凭据、URL、响应体的处理方式。级别决定整体取舍，细项用于自定义。",
        "desc_en": "How credentials, URLs and response bodies are handled before hitting disk. "
                   "The level sets the overall trade-off; fine-grained switches apply to custom.",
    },
    "capture": {
        "title": "体积与抓包",
        "title_en": "Size & Capture",
        "desc": "响应体上限、超限行为、脚本留存与会话数量。这些直接决定「内容是否被丢掉」。",
        "desc_en": "Response body ceiling, over-limit behaviour, script retention and session count. "
                   "These decide whether content gets dropped.",
    },
    "analysis": {
        "title": "分析",
        "title_en": "Analysis",
        "desc": "噪音端点的识别阈值。噪音只做标记、从不删除，生成时默认跳过。",
        "desc_en": "Thresholds for noise detection. Noise is only marked, never deleted; "
                   "it is skipped at generation time by default.",
    },
    "generate": {
        "title": "生成",
        "title_en": "Generation",
        "desc": "生成的 MCP 工具的默认值策略与写操作护栏。",
        "desc_en": "Default-value strategy and write guard for generated MCP tools.",
    },
    "ui": {
        "title": "界面",
        "title_en": "Interface",
        "desc": "设置页与服务启动行为。",
        "desc_en": "Settings page and service start-up behaviour.",
    },
}

#: 脱敏级别的预设。``custom`` 不在此表，它直接使用细项的原值。
LEVEL_PRESETS: dict[str, dict[str, Any]] = {
    # 完整保留：什么都不抹。用于测试账号 / 测试数据下打通功能、分析加密链路。
    "full": {
        "redaction.request_secrets": False,
        "redaction.request_tokens": False,
        "redaction.auth_header": False,
        "redaction.cookie_header": False,
        "redaction.url_query": False,
        "redaction.response_body": False,
    },
    # 标准：改造前的行为，保持不变。
    "standard": {
        "redaction.request_secrets": True,
        "redaction.request_tokens": True,
        "redaction.auth_header": True,
        "redaction.cookie_header": True,
        "redaction.url_query": False,
        "redaction.response_body": False,
    },
    # 严格：连 URL query 与 JSON 响应体也抹掉。适合把抓包数据给别人看。
    "strict": {
        "redaction.request_secrets": True,
        "redaction.request_tokens": True,
        "redaction.auth_header": True,
        "redaction.cookie_header": True,
        "redaction.url_query": True,
        "redaction.response_body": True,
    },
}

REDACTION_LEVELS = ("full", "standard", "strict", "custom")
OVER_LIMIT_BEHAVIORS = ("drop", "truncate", "store")
DEFAULT_VALUE_GATES = ("strict", "relaxed", "off")

DEFAULT_SECRET_MARKERS = (
    "password", "passwd", "pwd", "secret", "passcode", "captcha_code", "credential",
)
#: 内置的精确字段名（不随 markers 配置变化）。SPEC 里 default 字段用这个哨兵，
#: 表示「用户没改过 markers」——否则自定义 markers 会连 password 一起丢掉。
DEFAULT_MARKERS_SENTINEL = "__default__"
DEFAULT_TOKEN_PATTERN = r"(?:token|access[_-]?token|refresh[_-]?token|api[_-]?key|secret|ticket|jwt|signature|nonce)"

_FIELDS: tuple[Field, ...] = (
    # ---------------- 脱敏 ----------------
    Field(
        "redaction.level", "enum", "standard", "redaction",
        "脱敏级别", "整体取舍。standard 与改造前行为完全一致；full 完全不抹（需确认）。",
        "Redaction level",
        "The overall trade-off. standard matches the previous behaviour; full redacts nothing (needs confirmation).",
        choices=REDACTION_LEVELS,
        choice_labels={
            "full": "完整保留（不脱敏）",
            "standard": "标准（默认，同改造前）",
            "strict": "严格（URL 与响应体也脱敏）",
            "custom": "自定义（逐项控制）",
        },
        choice_labels_en={
            "full": "Full — redact nothing",
            "standard": "Standard — default, same as before",
            "strict": "Strict — also redact URLs and bodies",
            "custom": "Custom — per-switch control",
        },
    ),
    Field(
        "redaction.request_secrets", "bool", True, "redaction",
        "抹掉请求体里的密码类字段",
        "password / passwd / pwd / secret 等字段值抹为 ***，保留长度与形态（可直接判明明密文）。",
        "Redact password-like request fields",
        "Fields such as password / passwd / pwd / secret become ***, keeping length and shape metadata.",
        custom_only=True,
    ),
    Field(
        "redaction.request_tokens", "bool", True, "redaction",
        "抹掉请求体里的 token 类字段",
        "token / api_key / ticket 等字段值抹为 ***。长度低于阈值的短值不抹，避免误伤枚举量。",
        "Redact token-like request fields",
        "Fields such as token / api_key / ticket become ***. Values shorter than the threshold are kept.",
        custom_only=True,
    ),
    Field(
        "redaction.token_min_length", "int", 16, "redaction",
        "token 判定最短长度",
        "只有长度不小于该值的 token 类字段才会被抹。调低会增加误伤，调高会漏抹。",
        "Minimum token length",
        "Only token-like fields at least this long are redacted. Lower over-redacts, higher under-redacts.",
        minimum=0, maximum=4096, custom_only=True,
    ),
    Field(
        "redaction.auth_header", "bool", True, "redaction",
        "抹掉 Authorization 头",
        "保留 scheme（Basic / Bearer），值抹为 ***——生成的工具靠 scheme 决定鉴权方式。",
        "Redact the Authorization header",
        "Keeps the scheme (Basic / Bearer) and masks the value; generated tools rely on the scheme.",
        custom_only=True,
    ),
    Field(
        "redaction.cookie_header", "bool", True, "redaction",
        "抹掉 Cookie / Set-Cookie 头",
        "保留 Cookie 名，值抹为 ***——分析器靠 Cookie 名判定站点是否需要鉴权。",
        "Redact the Cookie / Set-Cookie headers",
        "Keeps cookie names and masks values; the analyzer uses names to detect auth requirements.",
        custom_only=True,
    ),
    Field(
        "redaction.url_query", "bool", False, "redaction",
        "抹掉 URL 查询参数中的凭据",
        "对 query 里名字像凭据/token 的参数值抹为 ***。路径不受影响，端点归并仍准确。",
        "Redact credential query parameters in URLs",
        "Masks values of credential-like query parameters. Paths are untouched, so endpoints still merge correctly.",
        custom_only=True,
    ),
    Field(
        "redaction.response_body", "bool", False, "redaction",
        "抹掉 JSON 响应体中的凭据字段",
        "只处理能按 JSON 解析的响应体；抹后重新紧凑序列化，原有格式会变。",
        "Redact credential fields in JSON response bodies",
        "Only JSON-parsable bodies are handled. Redacted bodies are re-serialised compactly, losing original formatting.",
        custom_only=True,
    ),
    Field(
        "redaction.secret_markers", "str_list", DEFAULT_MARKERS_SENTINEL, "redaction",
        "密码类字段名标记",
        "字段名包含任一标记（不区分大小写）即按密码处理。一行一个；留空哨兵表示用内置标记。",
        "Password-like field markers",
        "A field whose name contains any marker (case-insensitive) is treated as a password. "
        "One per line; the sentinel keeps the built-in markers.",
        advanced=True,
    ),
    Field(
        "redaction.token_pattern", "regex", DEFAULT_TOKEN_PATTERN, "redaction",
        "token 类字段名正则",
        "字段名命中该正则即按 token 处理（仍需满足最短长度）。",
        "Token-like field regex",
        "A field whose name matches this regex is treated as a token (subject to the minimum length).",
        advanced=True,
    ),
    # ---------------- 体积与抓包 ----------------
    Field(
        "capture.response_body_limit", "int", 256 * 1024, "capture",
        "响应体上限（字节，0 = 不限制）",
        "改造前超限会整条丢弃、该端点拿不到响应 Schema。填 0 表示永不丢弃——保留全部内容。",
        "Response body ceiling (bytes, 0 = unlimited)",
        "Previously an over-limit body was dropped entirely, so the endpoint got no response schema. "
        "0 means never drop — keep everything.",
        minimum=0, maximum=INT_MAX,
    ),
    Field(
        "capture.over_limit_behavior", "enum", "drop", "capture",
        "超限时的处理方式",
        "drop 整条丢弃（改造前的行为）；truncate 保留前 N 字节并标记；store 完整保留（等价于上限填 0）。",
        "What to do when a body exceeds the ceiling",
        "drop discards the body (previous behaviour); truncate keeps the first N bytes and flags it; "
        "store keeps everything (equivalent to a ceiling of 0).",
        choices=OVER_LIMIT_BEHAVIORS,
        choice_labels={
            "drop": "整条丢弃（默认，同改造前）",
            "truncate": "截断保留前 N 字节",
            "store": "完整保留",
        },
        choice_labels_en={
            "drop": "Drop entirely — default, same as before",
            "truncate": "Truncate to the first N bytes",
            "store": "Store in full",
        },
    ),
    Field(
        "capture.proxy_mode", "enum", "auto", "capture",
        "抓包浏览器的代理模式",
        "Chromium 不加参数时会静默跟随系统代理，请求被代理吃掉只表现为 ERR_EMPTY_RESPONSE。"
        "auto：先直连，代理类失败自动改用系统代理重试一次（两种环境都能通，推荐）；"
        "direct：只直连；system：只跟随系统代理。",
        "Proxy mode for the capture browser",
        "Chromium silently follows the system proxy when launched without flags, and a request "
        "eaten by the proxy only shows up as ERR_EMPTY_RESPONSE. auto (recommended): start direct, "
        "fall back to the system proxy once on a proxy-shaped failure; direct: never use a proxy; "
        "system: always follow the system proxy.",
        choices=("auto", "direct", "system"),
        choice_labels={
            "auto": "自动（先直连，失败自动回退，推荐）",
            "direct": "直连（不走代理）",
            "system": "跟随系统代理",
        },
        choice_labels_en={
            "auto": "Auto — direct first, fall back once (recommended)",
            "direct": "Direct — never use a proxy",
            "system": "Follow the system proxy",
        },
    ),
    Field(
        "capture.capture_max_queue_bytes", "int", 64 * 1024 * 1024, "capture",
        "写入队列内存预算（字节）",
        "待落盘事件在内存里的总量上限；超出时丢弃最旧的并记录条数。把响应体上限设为 0 时，"
        "这一项决定了内存峰值的上限。",
        "Write-queue memory budget (bytes)",
        "Total in-memory size of pending events; oldest are dropped (and counted) when exceeded. "
        "This bounds peak memory when the response ceiling is set to 0.",
        minimum=1024 * 1024, maximum=INT_MAX, advanced=True,
    ),
    Field(
        "capture.script_save_limit", "int", 2 * 1024 * 1024, "capture",
        "单个脚本留存上限（字节）",
        "抓到的 JS/CSS 另存到会话目录，加密检测从其中提取公钥。0 = 不限制。",
        "Per-script retention limit (bytes)",
        "Captured JS/CSS is saved alongside the session; crypto detection extracts public keys from it. 0 = unlimited.",
        minimum=0, maximum=INT_MAX,
    ),
    Field(
        "capture.idle_timeout_seconds", "int", 300, "capture",
        "无操作自动暂停（秒）",
        "浏览器内无网络活动超过该时长后自动暂停记录，可 resume_capture 恢复。",
        "Idle auto-pause (seconds)",
        "Recording pauses after this much network inactivity; resume_capture brings it back.",
        minimum=1, maximum=86400,
    ),
    Field(
        "capture.max_sessions", "int", 3, "capture",
        "并发抓包会话上限",
        "同时存在的活动会话数上限。",
        "Concurrent capture sessions",
        "Maximum number of simultaneously active sessions.",
        minimum=1, maximum=64,
    ),
    Field(
        "probe.timeout_ms", "int", 15000, "capture",
        "登录探测超时（毫秒）",
        "probe_login 打开页面并查找登录入口的时间上限。",
        "Login probe timeout (ms)",
        "How long probe_login waits while looking for login entry points.",
        minimum=1000, maximum=600000,
    ),
    # ---------------- 分析 ----------------
    Field(
        "analysis.noise_response_bytes", "int", 1024 * 1024, "analysis",
        "噪音判定：单端点累计响应体阈值（字节）",
        "单端点累计响应体超过该值 → 标记为待复核（只标记，不删除）。",
        "Noise hint: cumulative response bytes per endpoint",
        "An endpoint whose cumulative response size exceeds this is flagged for review (flagged, never deleted).",
        minimum=1, maximum=INT_MAX,
    ),
    Field(
        "analysis.noise_sample_count", "int", 50, "analysis",
        "噪音判定：单端点采样次数阈值",
        "单端点采样次数超过该值 → 标记为待复核。轮询/心跳类接口通常远高于此。",
        "Noise hint: sample count per endpoint",
        "An endpoint sampled more often than this is flagged for review; polling endpoints usually far exceed it.",
        minimum=1, maximum=INT_MAX,
    ),
    Field(
        "analysis.builtin_noise_rules", "bool", True, "analysis",
        "启用内置噪音规则",
        "埋点/遥测域名与框架元数据路径规则。关掉后仅保留体积/频次启发式与站点档案。",
        "Enable built-in noise rules",
        "Telemetry domains and framework metadata paths. Turn off to rely only on size/frequency heuristics.",
    ),
    # ---------------- 生成 ----------------
    Field(
        "generate.include_noise", "bool", False, "generate",
        "生成时包含被标记为噪音的端点",
        "默认跳过噪音端点。也可以单次在 generate_mcp_server 里传 include_noise 覆盖。",
        "Include noise-marked endpoints when generating",
        "Noise endpoints are skipped by default. generate_mcp_server accepts include_noise to override per call.",
    ),
    Field(
        "generate.default_value_gates", "enum", "strict", "generate",
        "参数默认值门槛",
        "strict 同改造前（6 道门槛全过才烘默认值）；relaxed 放开长度/ASCII/单样本但仍排除身份与时间类；off 直接使用抓包值。",
        "Parameter default-value gates",
        "strict matches the previous six gates; relaxed lifts length/ASCII/single-sample limits but still excludes "
        "identity and time parameters; off bakes captured values as-is.",
        choices=DEFAULT_VALUE_GATES,
        choice_labels={
            "strict": "严格（默认，同改造前）",
            "relaxed": "放宽（仍排除身份/时间类）",
            "off": "关闭门槛（用抓包值）",
        },
        choice_labels_en={
            "strict": "Strict — default, same as before",
            "relaxed": "Relaxed — still excludes identity/time params",
            "off": "Off — use captured values",
        },
    ),
    Field(
        "generate.fetchxml_keep_filters", "bool", False, "generate",
        "保留抓包时的 FetchXML 过滤条件",
        "改造前会把 FetchXML 重建成无过滤条件的查询，导致工具查不到想要的数据。",
        "Keep captured FetchXML filters",
        "Previously FetchXML was rebuilt without filters, so generated tools could not return the wanted rows.",
    ),
    Field(
        "generate.write_confirm", "bool", True, "generate",
        "写操作需要 confirm=true",
        "非 GET 工具必须显式传 confirm=true 才执行，并写审计日志。",
        "Write operations require confirm=true",
        "Non-GET tools only run with an explicit confirm=true and are audited.",
    ),
    # ---------------- 界面 ----------------
    Field(
        "ui.open_on_start", "bool", False, "ui",
        "启动服务后自动打开设置页",
        "由 start_server.py 在服务就绪后打开浏览器。",
        "Open the settings page after starting the service",
        "start_server.py opens the browser once the service is ready.",
    ),
)

SPEC: dict[str, Field] = {f.key: f for f in _FIELDS}

#: 环境变量 → 设置项。仅在 settings.json 未显式保存该项时生效。
ENV_KEYS: dict[str, str] = {
    "WEB_API_EXTRACTOR_REDACTION_LEVEL": "redaction.level",
    "WEB_API_EXTRACTOR_RESPONSE_LIMIT": "capture.response_body_limit",
    "WEB_API_EXTRACTOR_OVER_LIMIT_BEHAVIOR": "capture.over_limit_behavior",
    "WEB_API_EXTRACTOR_IDLE_TIMEOUT": "capture.idle_timeout_seconds",
    "WEB_API_EXTRACTOR_MAX_SESSIONS": "capture.max_sessions",
    "WEB_API_EXTRACTOR_PROBE_TIMEOUT": "probe.timeout_ms",
    "WEB_API_EXTRACTOR_NOISE_RESPONSE_BYTES": "analysis.noise_response_bytes",
    "WEB_API_EXTRACTOR_NOISE_SAMPLE_COUNT": "analysis.noise_sample_count",
    "WEB_API_EXTRACTOR_INCLUDE_NOISE": "generate.include_noise",
    "WEB_API_EXTRACTOR_DEFAULT_VALUE_GATES": "generate.default_value_gates",
}

_TRUE = {"1", "true", "yes", "on", "y"}
_FALSE = {"0", "false", "no", "off", "n"}


def default_values() -> dict[str, Any]:
    """全部设置项的默认值（深拷贝，避免调用方改到规范本身）。"""
    values: dict[str, Any] = {}
    for item in _FIELDS:
        values[item.key] = _default_of(item.key)
    return values


def _default_of(key: str) -> Any:
    """单项默认值（哨兵 markers 展开成真正的内置标记列表）。"""
    if key == "redaction.secret_markers":
        return list(DEFAULT_SECRET_MARKERS)
    default = SPEC[key].default
    return list(default) if isinstance(default, list) else default


# --------------------------------------------------------------------------- #
# 校验与类型转换
# --------------------------------------------------------------------------- #
def coerce(key: str, value: Any) -> Any:
    """把外部输入（JSON / 环境变量字符串）转成该字段的规范值。

    校验失败抛 ``ValueError``，消息里带字段名与可接受范围——设置页直接把这条
    消息显示给用户，所以它必须能独立看懂。
    """
    item = SPEC.get(key)
    if item is None:
        raise ValueError(f"未知设置项：{key}")
    if item.kind == "bool":
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)) and value in (0, 1):
            return bool(value)
        text = str(value).strip().lower()
        if text in _TRUE:
            return True
        if text in _FALSE:
            return False
        raise ValueError(f"{item.label}（{key}）需要 true/false，收到：{value!r}")
    if item.kind == "int":
        if isinstance(value, bool):
            raise ValueError(f"{item.label}（{key}）需要整数，收到布尔值")
        try:
            number = int(str(value).strip())
        except (TypeError, ValueError):
            raise ValueError(f"{item.label}（{key}）需要整数，收到：{value!r}") from None
        if item.minimum is not None and number < item.minimum:
            raise ValueError(f"{item.label}（{key}）不能小于 {item.minimum}，收到：{number}")
        if item.maximum is not None and number > item.maximum:
            raise ValueError(f"{item.label}（{key}）不能大于 {item.maximum}，收到：{number}")
        return number
    if item.kind == "enum":
        text = str(value).strip()
        if text not in item.choices:
            raise ValueError(f"{item.label}（{key}）只能是 {' / '.join(item.choices)}，收到：{text!r}")
        return text
    if item.kind == "str_list":
        if isinstance(value, str) and value.strip() == DEFAULT_MARKERS_SENTINEL:
            return list(DEFAULT_SECRET_MARKERS)
        if isinstance(value, str):
            items: Iterable[Any] = value.replace(",", "\n").splitlines()
        elif isinstance(value, (list, tuple)):
            items = value
        else:
            raise ValueError(f"{item.label}（{key}）需要字符串列表")
        cleaned = [str(v).strip() for v in items if str(v).strip()]
        if not cleaned:
            raise ValueError(f"{item.label}（{key}）至少要有一项（用 {DEFAULT_MARKERS_SENTINEL} 表示内置标记）")
        return cleaned
    if item.kind == "regex":
        text = str(value)
        try:
            re.compile(text)
        except re.error as exc:
            raise ValueError(f"{item.label}（{key}）不是合法正则：{exc}") from None
        return text
    if item.kind == "str":
        return str(value)
    raise ValueError(f"{item.label}（{key}）的类型 {item.kind} 尚未实现")


def validate(values: Mapping[str, Any]) -> dict[str, Any]:
    """校验一份完整设置，返回规范值。未知键直接报错（防止拼写错误被静默忽略）。"""
    unknown = [k for k in values if k not in SPEC]
    if unknown:
        raise ValueError(f"未知设置项：{', '.join(sorted(unknown))}")
    result = default_values()
    for key, value in values.items():
        result[key] = coerce(key, value)
    return materialize(result)


def materialize(values: Mapping[str, Any]) -> dict[str, Any]:
    """把级别预设展开成细项的值。

    级别不是 ``custom`` 时，细项以预设为准（细项里存的旧值会在切到 custom 时
    重新可见）。这样页面上的开关永远与级别自洽，不会出现「显示已开启、实际按
    级别关掉了」的错觉。
    """
    result = dict(values)
    level = result.get("redaction.level", "standard")
    preset = LEVEL_PRESETS.get(level)
    if preset:
        result.update(preset)
    # 兼容旧 JSON：早期版本把 markers 存成整体默认列表；改回哨兵，让「用户没改过」
    # 与「用户恰好写了默认值」不再有区别。
    markers = result.get("redaction.secret_markers")
    if isinstance(markers, list) and tuple(markers) == DEFAULT_SECRET_MARKERS:
        result["redaction.secret_markers"] = list(DEFAULT_SECRET_MARKERS)
    return result


# --------------------------------------------------------------------------- #
# 解析结果
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Resolved:
    """一次解析的结果：规范值 + 每项来源 + 告警。"""

    values: dict[str, Any]
    sources: dict[str, str]          # key -> file | env | default
    warnings: list[str]
    path: Path
    exists: bool
    schema_version: int = SCHEMA_VERSION

    @property
    def level(self) -> str:
        return str(self.values.get("redaction.level", "standard"))

    @property
    def is_full(self) -> bool:
        """是否处于「完全不脱敏」状态（页面与工具返回值都据此给警告）。"""
        values = self.values
        return not any(values.get(k, True) for k in (
            "redaction.request_secrets", "redaction.request_tokens",
            "redaction.auth_header", "redaction.cookie_header",
            "redaction.url_query", "redaction.response_body",
        ))

    def env_overridden(self) -> list[str]:
        return sorted(k for k, s in self.sources.items() if s == "env")


class SettingsError(ValueError):
    """设置文件本身损坏或版本不认识——宁可报错，也不要静默回退默认值。"""


# --------------------------------------------------------------------------- #
# 存储
# --------------------------------------------------------------------------- #
class SettingsStore:
    """settings.json 的读写与缓存。

    故意不做文件监听：保存动作由本进程内的设置页发起，保存后 ``invalidate()``
    即可；外部手工编辑时，重新读取的时机是「下一次 ``current()`` 且缓存已失效」，
    设置页提供「重新载入」按钮触发它。
    """

    def __init__(self, data_root: str | Path, environ: Mapping[str, str] | None = None) -> None:
        self.data_root = Path(data_root).expanduser()
        self.environ = environ if environ is not None else os.environ
        self._cache: Resolved | None = None

    @property
    def path(self) -> Path:
        return self.data_root / "settings.json"

    # -- 读取 ------------------------------------------------------------- #
    def _read_file(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SettingsError(f"settings.json 无法解析（{exc}）：{self.path}") from None
        if not isinstance(raw, dict):
            raise SettingsError(f"settings.json 顶层必须是对象：{self.path}")
        version = raw.get("schema_version", SCHEMA_VERSION)
        if not isinstance(version, int) or version > SCHEMA_VERSION:
            raise SettingsError(
                f"settings.json 的 schema_version={version!r} 高于本版本支持的 {SCHEMA_VERSION}："
                f"{self.path}（请升级工具，或删除该文件以重建）"
            )
        stored = raw.get("values", raw.get("settings", {}))
        if not isinstance(stored, dict):
            raise SettingsError(f"settings.json 的 values 必须是对象：{self.path}")
        return stored

    def _env_values(self) -> tuple[dict[str, Any], list[str]]:
        found: dict[str, Any] = {}
        warnings: list[str] = []
        for env_name, key in ENV_KEYS.items():
            raw = self.environ.get(env_name)
            if raw is None or str(raw).strip() == "":
                continue
            try:
                found[key] = coerce(key, raw)
            except ValueError as exc:
                warnings.append(f"环境变量 {env_name} 的值无效，已忽略：{exc}")
        return found, warnings

    def resolve(self) -> Resolved:
        stored = self._read_file()
        env_values, warnings = self._env_values()
        values = default_values()
        sources = {key: "default" for key in SPEC}
        for key, value in env_values.items():
            values[key] = value
            sources[key] = "env"
        for key, value in stored.items():
            if key not in SPEC:
                warnings.append(f"settings.json 含未知设置项 {key}，已忽略")
                continue
            try:
                values[key] = coerce(key, value)
            except ValueError as exc:
                warnings.append(f"settings.json 的 {key} 无效，已回退：{exc}")
                continue
            sources[key] = "file"
        # 级别不是 custom 时，细项以预设为准（materialize 负责）；是 custom 时就保留文件里的细项。
        values = materialize(values)
        return Resolved(values=values, sources=sources, warnings=warnings,
                        path=self.path, exists=self.path.exists())

    def current(self) -> Resolved:
        if self._cache is None:
            self._cache = self.resolve()
        return self._cache

    def invalidate(self) -> None:
        self._cache = None

    # -- 写入 ------------------------------------------------------------- #
    # 存储层只做两件事：校验给定值、把给定值写盘。**「该存哪些键」的判断不在这一层**——
    # 之前把它放进 save() 里，导致 save_partial() 传入的「文件原内容 + 补丁」又被按
    # 「调用方显式给了哪些键」过滤了一遍，于是连续保存两次时第一次写的键全部丢失
    # （改一个上限就把脱敏级别打回默认）。判断分散在两处，各自都自洽，叠起来才是错的。
    def save(self, values: Mapping[str, Any]) -> Resolved:
        """保存**由调用方决定的完整键集**。未出现在 ``values`` 里的键会被移除。

        需要「只改几项、其余不动」请用 ``save_partial()``。
        ``values`` 应当只含想落盘的键：默认值不必写，级别预设展开出的细项也不必写
        （见 ``_explicit_to_store()``）。
        """
        return self._commit(values)

    def save_partial(self, patch: Mapping[str, Any]) -> Resolved:
        """只改传入的项，其余**保持文件里原有的内容**。

        未提到的键不写进文件——这样「页面改了一项」不会把其它项的环境变量压成文件值
        （否则用户只调了个上限，却把别人的 ``WEB_API_EXTRACTOR_MAX_SESSIONS`` 静默失效）。

        预设展开出的细项（如 ``strict`` 里的 url_query）**不进存储**：它们由级别推导，
        写进去会变成下一次「自定义」里的残留。
        """
        stored = dict(self._read_file())
        for key, value in self._explicit_to_store(patch).items():
            stored[key] = value
        # 补丁把某个键改回**内置默认值** → 从文件里移除，不留一条 == 默认值的记录
        # （否则升级带来的新默认值会被这条旧记录永久盖住）。
        # 判断依据是「补丁里的值」，不是 stored 里的旧值。
        for key in patch:
            if key in SPEC and coerce(key, patch[key]) == _default_of(key):
                stored.pop(key, None)
        return self._commit(stored)

    def _explicit_to_store(self, patch: Mapping[str, Any]) -> dict[str, Any]:
        """把一次补丁收敛成「值得落盘」的键值对。

        规则：只保留调用方显式给了、且值不等于内置默认值的项——默认值不必写。
        级别预设展开出的细项在这里被剔除。

        关键：**逐键用 ``coerce()`` 校验，不经过 ``validate()``**。``validate()`` 会调用
        ``materialize()``，而那一步按补丁里的 ``redaction.level``（缺省时就是默认的
        ``standard``）覆盖所有细项——于是单独保存 `request_tokens=False` 时，它会被
        standard 预设的 `True` 覆盖掉，用户的选择凭空消失。
        """
        out: dict[str, Any] = {}
        for key, raw in patch.items():
            if key not in SPEC:
                raise ValueError(f"未知设置项：{key}")
            value = coerce(key, raw)
            if value != _default_of(key):
                out[key] = value
        return out

    def _commit(self, values: Mapping[str, Any]) -> Resolved:
        """校验并原子写盘。``values`` 即最终要落盘的完整键集。"""
        data = validate(values)
        # 只落盘已知键；未知键已在 validate 里被拒绝
        stored = {k: data[k] for k in values if k in SPEC}
        self._write(stored)
        self.invalidate()
        return self.current()

    def _write(self, values: Mapping[str, Any]) -> None:
        self.data_root.mkdir(parents=True, exist_ok=True)
        payload = {"schema_version": SCHEMA_VERSION, "values": dict(values)}
        fd, temporary = tempfile.mkstemp(prefix="settings-", suffix=".tmp", dir=self.data_root)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(payload, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def reset(self) -> Resolved:
        """删除 settings.json，回到「环境变量 > 默认」。"""
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        self.invalidate()
        return self.current()

    # -- 导出 / 导入 ------------------------------------------------------- #
    def export_payload(self) -> dict[str, Any]:
        """导出**文件里实际存过的项**，而不是展开后的生效值。

        级别不是 custom 时，细项由预设决定；若把展开值导出，导入到另一台机器后
        这些细项会被当成「用户显式设置过」写进文件——切到 custom 时看到的就不再是
        用户自己的选择，而是上一次级别带来的残留。
        """
        stored = self._read_file()
        return {"schema_version": SCHEMA_VERSION, "values": stored}

    def import_payload(self, payload: Mapping[str, Any]) -> Resolved:
        if not isinstance(payload, Mapping):
            raise ValueError("导入内容必须是 JSON 对象")
        stored = payload.get("values", payload.get("settings", payload))
        if not isinstance(stored, Mapping):
            raise ValueError("导入内容缺少 values 对象")
        return self.save(stored)   # type: ignore[arg-type]

    # -- 转成运行时配置 ---------------------------------------------------- #
    def to_settings(self):
        """产出 config.Settings（运行时代码使用的不可变快照）。"""
        from .config import Settings

        return Settings.from_store(self.current())