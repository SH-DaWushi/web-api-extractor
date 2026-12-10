# -*- coding: utf-8 -*-
"""本地设置页面（B/S）：与 MCP HTTP 服务同端口，或由 CLI 单独拉起。

为什么是「本地页面」而不是命令行参数
------------------------------------
设置项里有一半是**需要解释的取舍**（脱敏到什么程度、超限要不要丢内容、默认值
门槛放多松）。命令行参数只给键名，用户得先读文档才知道自己在选什么；页面则能
把「这一项改了什么、有什么代价」直接写在控件旁边，并在选了危险模式时当场拦一下。

安全边界（明确写下，避免被误读成「对外开放的管理界面」）
----------------------------------------------------------
* **只监听 127.0.0.1**，并且每个请求都校验客户端地址是环回地址；
* 变更类请求要求 ``X-Settings-Token``（页面加载时下发的随机值）——挡住本机上
  其它网页用跨站表单偷偷改设置；
* ``Origin`` / ``Referer`` 若存在，其主机必须是环回地址，否则 403；
* 没有账号体系：本机单用户场景，页面能力等价于「能改这个用户的 settings.json」，
  不额外引入一套需要维护的登录。

这些检查都**不是**为了防住「已经能在本机执行任意代码的人」——那种人直接改文件
即可。它们防的是浏览器侧的跨站请求与顺手打开的外部页面。
"""
from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any, Callable, Mapping

from .settings import (
    GROUPS,
    SCHEMA_VERSION,
    SPEC,
    SettingsError,
    SettingsStore,
    default_values,
    materialize,
)

#: 环回地址白名单。``testclient`` 是 Starlette 在进程内测试时报告的主机名，
#: 它不可能来自网络，收进白名单不影响边界。
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient", ""}

SETTINGS_PATH = "/settings"
API_PATH = "/api/settings"


class SettingsApi:
    """页面与 API 的实现。HTTP 层（fastmcp / starlette）只是把它挂上去。"""

    def __init__(self, store: SettingsStore, audit: Callable[[str, dict], None] | None = None) -> None:
        self.store = store
        self.audit = audit
        self.csrf_token = secrets.token_urlsafe(32)

    # ------------------------------------------------------------------ #
    # 数据整形
    # ------------------------------------------------------------------ #
    def field_view(self, key: str, resolved) -> dict[str, Any]:
        item = SPEC[key]
        return {
            "key": key,
            "kind": item.kind,
            "label": item.label,
            "label_en": item.label_en,
            "help": item.help,
            "help_en": item.help_en,
            "value": resolved.values.get(key),
            "default": list(item.default) if isinstance(item.default, list) else item.default,
            "source": resolved.sources.get(key, "default"),
            "minimum": item.minimum,
            "maximum": item.maximum,
            "choices": list(item.choices),
            "choice_labels": item.choice_labels,
            "choice_labels_en": item.choice_labels_en,
            "advanced": item.advanced,
            "custom_only": item.custom_only,
            "group": item.group,
        }

    def payload(self) -> dict[str, Any]:
        resolved = self.store.current()
        groups = []
        for group_id, meta in GROUPS.items():
            fields = [self.field_view(key, resolved)
                      for key in SPEC if SPEC[key].group == group_id]
            if not fields:
                continue
            groups.append({"id": group_id, **meta, "fields": fields})
        return {
            "schema_version": SCHEMA_VERSION,
            "path": str(resolved.path),
            "exists": resolved.exists,
            "level": resolved.level,
            "full": resolved.is_full,
            "is_custom": resolved.level == "custom",
            "warnings": list(resolved.warnings),
            "env_overridden": resolved.env_overridden(),
            "values": dict(resolved.values),
            "groups": groups,
        }

    # ------------------------------------------------------------------ #
    # 变更
    # ------------------------------------------------------------------ #
    def update(self, values: Mapping[str, Any], acknowledge_full: bool = False) -> dict[str, Any]:
        """应用一次设置变更（页面「保存」或 ``update_settings`` 工具）。

        ``values`` 可以只含要改的项（工具调用），也可以是页面提交的整份表单。
        两者都要正确处理「级别 vs 细项」的关系：

          * 级别不是 ``custom`` 时，页面回传的细项只是预设的**显示值**，不是用户的选择，
            不落盘——否则切到「自定义」会看到上一次级别留下的残影；
          * 级别是 ``custom`` 时，细项就是用户的选择，必须落盘；
          * 只改一个无关项时，其它已保存的项必须原样保留（这是 #4 回归的核心）。
        """
        before = self.store.current()
        candidate = materialize({**before.values, **dict(values)})
        target_level = candidate.get("redaction.level")
        # 只在**本次请求确实把级别切到 full** 时要求确认。
        # 若当前已经处于 full、本次只是改别的项，不应该再拦一次——否则用户每改一项都要
        # 重新勾一次承诺项。
        switching_to_full = target_level == "full" and before.level != "full"
        if switching_to_full and not acknowledge_full:
            raise ValueError(
                "切换到「完整保留」需要显式确认：勾选页面上的承诺项后再保存。"
                "该模式会把真实凭据与业务数据原样写入 capture.jsonl。"
            )

        patch = dict(values)
        if target_level != "custom":
            # 非 custom：细项完全由级别预设决定，从补丁里剔除（含页面回传的显示值）
            for key in list(patch):
                if key in SPEC and SPEC[key].custom_only:
                    del patch[key]
        else:
            # custom：用户显式给过的细项**原样保留**（不能覆盖）；用户没给的细项沿用当前生效值，
            # 这样从别的级别切到 custom 时不会把已有选择丢成预设默认。
            for key in SPEC:
                if SPEC[key].custom_only and key not in patch:
                    patch[key] = before.values.get(key)

        resolved = self.store.save_partial(patch)
        self._record(before, resolved)
        return self._change_result(resolved)

    def reset(self) -> dict[str, Any]:
        before = self.store.current()
        resolved = self.store.reset()
        self._record(before, resolved, reason="reset")
        return self._change_result(resolved)

    def export_payload(self) -> dict[str, Any]:
        return self.store.export_payload()

    def import_payload(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """导入一份设置文件：**整份替换**（不是与当前值合并）。

        替换语义与页面上的「导入将覆盖当前全部设置」提示一致。导入内容同样要经过
        「级别 vs 细项」的收敛：非 custom 的细项不落盘。
        """
        before = self.store.current()
        stored = payload.get("values", payload.get("settings", payload))
        if not isinstance(stored, Mapping):
            raise ValueError("导入内容缺少 values 对象")
        candidate = materialize({**default_values(), **dict(stored)})
        if candidate.get("redaction.level") == "full" and not payload.get("acknowledge_full"):
            raise ValueError("导入内容要求「完整保留」模式；请在导入确认框里勾选已知晓。")

        patch = dict(stored)
        if candidate.get("redaction.level") != "custom":
            for key in list(patch):
                if key in SPEC and SPEC[key].custom_only:
                    del patch[key]

        # 整份替换：先清空，再写入导入内容
        self.store.reset()
        resolved = self.store.save_partial(patch)
        self._record(before, resolved, reason="import")
        return self._change_result(resolved)

    # ------------------------------------------------------------------ #
    def _change_result(self, resolved) -> dict[str, Any]:
        return {
            "ok": True,
            "level": resolved.level,
            "full": resolved.is_full,
            "path": str(resolved.path),
            "env_overridden": resolved.env_overridden(),
            "warnings": list(resolved.warnings),
            "values": dict(resolved.values),
            "applies_to": (
                "新建的抓包会话立即使用新设置；进行中的会话沿用创建时的快照。"
                "分析与生成在每次调用时读取当前设置。"
            ),
        }

    def _record(self, before, after, reason: str = "update") -> None:
        if self.audit is None:
            return
        changed = {k: after.values.get(k) for k in SPEC
                   if before.values.get(k) != after.values.get(k)}
        self.audit("settings_" + reason, {
            "from_level": before.level,
            "to_level": after.level,
            "changed": changed,
            "settings_path": str(after.path),
        })


# --------------------------------------------------------------------------- #
# 请求级安全检查
# --------------------------------------------------------------------------- #
def _client_is_loopback(request) -> bool:
    client = getattr(request, "client", None)
    host = getattr(client, "host", None)
    if host is None:
        return True                    # 无 client 信息（进程内调用）
    return host in LOOPBACK_HOSTS


def _origin_is_loopback(request) -> bool:
    """Origin / Referer 若存在必须是环回地址——挡住本机其它网页的跨站提交。"""
    from urllib.parse import urlsplit

    for header in ("origin", "referer"):
        raw = request.headers.get(header)
        if not raw:
            continue
        try:
            host = urlsplit(raw).hostname
        except ValueError:
            return False
        if host and host not in LOOPBACK_HOSTS:
            return False
    return True


def _guarded(request, api: SettingsApi, *, mutation: bool) -> str | None:
    """返回错误信息；None 表示放行。"""
    if not _client_is_loopback(request):
        return "forbidden_non_loopback"
    if not _origin_is_loopback(request):
        return "forbidden_origin"
    if mutation:
        token = request.headers.get("x-settings-token") or request.query_params.get("token")
        if token != api.csrf_token:
            return "bad_csrf_token"
    return None


# --------------------------------------------------------------------------- #
# 处理函数（Starlette Request → Response）
# --------------------------------------------------------------------------- #
def _json(payload: Any, status: int = 200):
    from starlette.responses import JSONResponse

    return JSONResponse(payload, status_code=status)


def _error(message: str, status: int = 400):
    return _json({"ok": False, "error": message}, status=status)


async def handle_page(request, api: SettingsApi):
    from starlette.responses import HTMLResponse

    if not _client_is_loopback(request):
        return _error("forbidden_non_loopback", 403)
    return HTMLResponse(PAGE_HTML
                        .replace("__CSRF__", api.csrf_token)
                        .replace("__SETTINGS_PATH__", str(api.store.path)))


async def handle_get(request, api: SettingsApi):
    if _guarded(request, api, mutation=False):
        return _error(_guarded(request, api, mutation=False), 403)
    try:
        return _json(api.payload())
    except SettingsError as exc:
        return _error(str(exc), 500)


async def handle_put(request, api: SettingsApi):
    blocked = _guarded(request, api, mutation=True)
    if blocked:
        return _error(blocked, 403)
    try:
        body = await request.json()
    except Exception:
        return _error("请求体不是合法 JSON")
    values = body.get("values") if isinstance(body, dict) else None
    if not isinstance(values, dict):
        return _error("请求体需要 {values: {...}}")
    try:
        return _json(api.update(values, bool(body.get("acknowledge_full"))))
    except ValueError as exc:
        return _error(str(exc))
    except SettingsError as exc:
        return _error(str(exc), 500)


async def handle_reset(request, api: SettingsApi):
    blocked = _guarded(request, api, mutation=True)
    if blocked:
        return _error(blocked, 403)
    try:
        return _json(api.reset())
    except SettingsError as exc:
        return _error(str(exc), 500)


async def handle_export(request, api: SettingsApi):
    if _guarded(request, api, mutation=False):
        return _error("forbidden", 403)
    from starlette.responses import Response

    import json

    body = json.dumps(api.export_payload(), ensure_ascii=False, indent=2)
    return Response(body, media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="settings.json"'})


async def handle_import(request, api: SettingsApi):
    blocked = _guarded(request, api, mutation=True)
    if blocked:
        return _error(blocked, 403)
    try:
        body = await request.json()
    except Exception:
        return _error("导入内容不是合法 JSON")
    try:
        return _json(api.import_payload(body))
    except ValueError as exc:
        return _error(str(exc))
    except SettingsError as exc:
        return _error(str(exc), 500)


# --------------------------------------------------------------------------- #
# 挂载：同端口（fastmcp custom_route）与独立进程（Starlette app）
# --------------------------------------------------------------------------- #
def register_on_mcp(mcp, api: SettingsApi) -> None:
    """把页面挂到 MCP 服务的同一端口上（默认 http://127.0.0.1:8422/settings）。"""

    async def page(request):
        return await handle_page(request, api)

    async def get_settings(request):
        return await handle_get(request, api)

    async def put_settings(request):
        return await handle_put(request, api)

    async def reset_settings(request):
        return await handle_reset(request, api)

    async def export_settings(request):
        return await handle_export(request, api)

    async def import_settings(request):
        return await handle_import(request, api)

    mcp.custom_route(SETTINGS_PATH, methods=["GET"])(page)
    mcp.custom_route("/", methods=["GET"])(page)
    mcp.custom_route(API_PATH, methods=["GET"])(get_settings)
    mcp.custom_route(API_PATH, methods=["PUT"])(put_settings)
    mcp.custom_route(API_PATH + "/reset", methods=["POST"])(reset_settings)
    mcp.custom_route(API_PATH + "/export", methods=["GET"])(export_settings)
    mcp.custom_route(API_PATH + "/import", methods=["POST"])(import_settings)


def starlette_app(api: SettingsApi):
    """独立进程模式：``python -m webapi_extractor settings`` 用它。"""
    from starlette.applications import Starlette
    from starlette.routing import Route

    async def page(request):
        return await handle_page(request, api)

    async def get_settings(request):
        return await handle_get(request, api)

    async def put_settings(request):
        return await handle_put(request, api)

    async def reset_settings(request):
        return await handle_reset(request, api)

    async def export_settings(request):
        return await handle_export(request, api)

    async def import_settings(request):
        return await handle_import(request, api)

    return Starlette(routes=[
        Route("/", page, methods=["GET"]),
        Route(SETTINGS_PATH, page, methods=["GET"]),
        Route(API_PATH, get_settings, methods=["GET"]),
        Route(API_PATH, put_settings, methods=["PUT"]),
        Route(API_PATH + "/reset", reset_settings, methods=["POST"]),
        Route(API_PATH + "/export", export_settings, methods=["GET"]),
        Route(API_PATH + "/import", import_settings, methods=["POST"]),
    ])


# --------------------------------------------------------------------------- #
# 页面
# --------------------------------------------------------------------------- #
PAGE_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="settings-token" content="__CSRF__">
<title>Web API Extractor · 设置</title>
<style>
  :root {
    --bg: #f6f7f9; --card: #ffffff; --ink: #1b1f24; --muted: #6b7280;
    --line: #e3e6ea; --accent: #2563eb; --accent-soft: #eff4ff;
    --ok: #0f7b3e; --warn: #8a5a00; --warn-bg: #fff8e6; --warn-line: #f0d089;
    --danger: #b3261e; --danger-bg: #fdecea; --danger-line: #f3b6b1;
    --radius: 12px; --shadow: 0 1px 2px rgba(16,24,40,.06), 0 8px 24px rgba(16,24,40,.06);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #14171c; --card: #1b1f26; --ink: #e6e9ef; --muted: #9aa4b2;
      --line: #2a2f38; --accent: #6ea0ff; --accent-soft: #1e2a3f;
      --warn-bg: #2e2512; --warn-line: #5b4a1d; --warn: #e8c073;
      --danger-bg: #33191a; --danger-line: #6a2b2a; --danger: #ff9c96;
      --shadow: 0 1px 2px rgba(0,0,0,.3), 0 8px 24px rgba(0,0,0,.25);
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--ink);
    font: 15px/1.6 -apple-system, "Segoe UI", "Microsoft YaHei", system-ui, sans-serif;
  }
  .wrap { max-width: 940px; margin: 0 auto; padding: 32px 20px 140px; }
  header.top { display: flex; align-items: flex-start; gap: 16px; margin-bottom: 20px; flex-wrap: wrap; }
  h1 { font-size: 21px; margin: 0 0 4px; letter-spacing: -.01em; }
  .sub { color: var(--muted); font-size: 13px; word-break: break-all; }
  .badge {
    display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px;
    border-radius: 999px; font-size: 12px; font-weight: 600; border: 1px solid transparent;
  }
  .badge.std { background: var(--accent-soft); color: var(--accent); border-color: var(--accent); }
  .badge.full { background: var(--danger-bg); color: var(--danger); border-color: var(--danger); }
  .badge.strict { background: #eef7f0; color: var(--ok); border-color: #a9d5b8; }
  .badge.custom { background: #f3eefb; color: #6b3fa0; border-color: #cbb6e6; }
  .banner {
    border-radius: var(--radius); padding: 14px 16px; margin: 0 0 18px;
    border: 1px solid var(--warn-line); background: var(--warn-bg); color: var(--warn);
    font-size: 13.5px;
  }
  .banner.danger { border-color: var(--danger-line); background: var(--danger-bg); color: var(--danger); }
  .banner ul { margin: 8px 0 0; padding-left: 20px; }
  .card {
    background: var(--card); border: 1px solid var(--line); border-radius: var(--radius);
    box-shadow: var(--shadow); margin-bottom: 18px; overflow: hidden;
  }
  .card > .head { padding: 16px 18px; border-bottom: 1px solid var(--line); }
  .card h2 { font-size: 15.5px; margin: 0 0 3px; }
  .card .desc { color: var(--muted); font-size: 13px; margin: 0; }
  .field { display: grid; grid-template-columns: 1fr 260px; gap: 16px; padding: 15px 18px; border-bottom: 1px solid var(--line); }
  .field:last-child { border-bottom: none; }
  .field.level-field { grid-template-columns: 1fr; }
  .field.advanced { display: none; }
  .field.custom-only[data-dim="1"] .label, .field.custom-only[data-dim="1"] .ctrl { opacity: .45; }
  .label { font-weight: 600; font-size: 14px; }
  .label .en { display: block; font-weight: 400; color: var(--muted); font-size: 12px; margin-top: 1px; }
  .help { color: var(--muted); font-size: 12.5px; margin-top: 6px; }
  .help .en { display: block; margin-top: 3px; opacity: .85; }
  .src { display: inline-block; margin-top: 7px; font-size: 11px; padding: 1px 7px; border-radius: 5px; border: 1px solid var(--line); color: var(--muted); }
  .src.file { color: var(--ok); border-color: #a9d5b8; }
  .src.env { color: var(--warn); border-color: var(--warn-line); }
  .ctrl { display: flex; align-items: center; justify-content: flex-end; gap: 8px; }
  input[type=number], select, input[type=text], textarea {
    width: 100%; padding: 8px 10px; border: 1px solid var(--line); border-radius: 8px;
    background: var(--bg); color: var(--ink); font: inherit; font-size: 13.5px;
  }
  textarea { font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; min-height: 74px; resize: vertical; }
  input[type=text].mono { font-family: ui-monospace, Consolas, monospace; font-size: 12.5px; }
  input:focus, select:focus, textarea:focus { outline: 2px solid var(--accent); outline-offset: 1px; }
  .switch { position: relative; width: 44px; height: 24px; flex: 0 0 auto; }
  .switch input { position: absolute; opacity: 0; width: 100%; height: 100%; margin: 0; cursor: pointer; }
  .switch span {
    position: absolute; inset: 0; border-radius: 999px; background: var(--line);
    transition: background .15s; pointer-events: none;
  }
  .switch span::after {
    content: ""; position: absolute; top: 3px; left: 3px; width: 18px; height: 18px;
    border-radius: 50%; background: #fff; transition: transform .15s; box-shadow: 0 1px 2px rgba(0,0,0,.25);
  }
  .switch input:checked + span { background: var(--accent); }
  .switch input:checked + span::after { transform: translateX(20px); }
  .levels { display: grid; gap: 10px; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); width: 100%; margin-top: 4px; }
  .level {
    border: 1.5px solid var(--line); border-radius: 10px; padding: 11px 12px; cursor: pointer;
    background: var(--bg); transition: border-color .15s, background .15s;
  }
  .level:hover { border-color: var(--accent); }
  .level input { position: absolute; opacity: 0; }
  .level.sel { border-color: var(--accent); background: var(--accent-soft); }
  .level .t { font-weight: 650; font-size: 13.5px; }
  .level .h { color: var(--muted); font-size: 11.5px; margin-top: 3px; }
  .level.danger-sel { border-color: var(--danger); background: var(--danger-bg); }
  .level.danger-sel .t { color: var(--danger); }
  .ack { display: none; align-items: flex-start; gap: 9px; margin-top: 12px; padding: 12px 13px;
         border: 1px solid var(--danger-line); background: var(--danger-bg); border-radius: 10px;
         color: var(--danger); font-size: 13px; width: 100%; }
  .ack.show { display: flex; }
  .ack input { margin-top: 3px; }
  footer.bar {
    position: fixed; left: 0; right: 0; bottom: 0; background: var(--card);
    border-top: 1px solid var(--line); padding: 12px 20px; display: flex; gap: 10px;
    align-items: center; justify-content: flex-end; box-shadow: 0 -6px 20px rgba(0,0,0,.05);
  }
  button {
    font: inherit; font-size: 13.5px; padding: 9px 16px; border-radius: 9px; cursor: pointer;
    border: 1px solid var(--line); background: var(--card); color: var(--ink);
  }
  button:hover { border-color: var(--accent); color: var(--accent); }
  button.primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
  button.primary:hover { filter: brightness(1.06); color: #fff; }
  button:disabled { opacity: .55; cursor: not-allowed; }
  .spacer { flex: 1; }
  .toast {
    position: fixed; left: 50%; bottom: 78px; transform: translate(-50%, 16px);
    background: #111827; color: #fff; padding: 11px 18px; border-radius: 10px; font-size: 13.5px;
    opacity: 0; pointer-events: none; transition: opacity .18s, transform .18s; max-width: 84vw;
  }
  .toast.show { opacity: 1; transform: translate(-50%, 0); }
  .toast.err { background: #8f1d18; }
  .toggle-adv { font-size: 12.5px; color: var(--muted); background: none; border: none; cursor: pointer; padding: 0; text-decoration: underline; }
  @media (max-width: 720px) {
    .field { grid-template-columns: 1fr; }
    .ctrl { justify-content: flex-start; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="spacer">
      <h1>Web API Extractor · 设置</h1>
      <div class="sub">配置文件：<code>__SETTINGS_PATH__</code></div>
    </div>
    <div id="levelBadge" class="badge std">加载中…</div>
  </header>

  <div id="banners"></div>
  <div id="groups"></div>

  <p style="font-size:12.5px;color:var(--muted);margin:22px 2px">
    设置保存在本机，仅本机环回地址可访问本页面。保存后：新建的抓包会话立即使用新设置；
    进行中的会话沿用创建时的快照；分析与生成在每次调用时读取当前设置。
  </p>
</div>

<footer class="bar">
  <button class="toggle-adv" id="toggleAdv">显示高级项</button>
  <span class="spacer"></span>
  <button id="btnExport">导出</button>
  <button id="btnImport">导入</button>
  <input type="file" id="fileImport" accept="application/json" hidden>
  <button id="btnReset">恢复默认</button>
  <button class="primary" id="btnSave">保存</button>
</footer>

<div class="toast" id="toast"></div>

<script>
"use strict";
const TOKEN = document.querySelector('meta[name="settings-token"]').content;
let DATA = null;
let ADVANCED = false;

const LEVEL_META = {
  full:     { cls: "full",   text: "完整保留（不脱敏）" },
  standard: { cls: "std",    text: "标准脱敏" },
  strict:   { cls: "strict", text: "严格脱敏" },
  custom:   { cls: "custom", text: "自定义" },
};

function el(tag, attrs = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "html") node.innerHTML = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    node.appendChild(typeof kid === "string" ? document.createTextNode(kid) : kid);
  }
  return node;
}

function toast(msg, isErr) {
  const node = document.getElementById("toast");
  node.textContent = msg;
  node.className = "toast show" + (isErr ? " err" : "");
  clearTimeout(node._t);
  node._t = setTimeout(() => { node.className = "toast"; }, 4200);
}

async function api(method, path, body, headers = {}) {
  const res = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json", "X-Settings-Token": TOKEN, ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  let payload = null;
  try { payload = await res.json(); } catch (_) { payload = { ok: false, error: "响应不是 JSON" }; }
  if (!res.ok || payload.ok === false) {
    throw new Error(payload.error || ("HTTP " + res.status));
  }
  return payload;
}

// ---------------------------------------------------------------- 渲染
function sourceBadge(source) {
  const map = { file: ["file", "已保存"], env: ["env", "来自环境变量"], default: ["", "默认值"] };
  const [cls, text] = map[source] || map.default;
  return el("span", { class: "src " + cls }, text);
}

function fieldControl(f) {
  const name = f.key;
  if (f.kind === "bool") {
    const input = el("input", { type: "checkbox", name, "data-kind": "bool" });
    input.checked = !!f.value;
    if (name === "generate.default_value_gates" || f.custom_only) { /* noop */ }
    return el("label", { class: "switch" }, input, el("span"));
  }
  if (f.kind === "int") {
    const input = el("input", { type: "number", name, "data-kind": "int" });
    input.value = f.value;
    if (f.minimum !== null && f.minimum !== undefined) input.min = f.minimum;
    if (f.maximum !== null && f.maximum !== undefined) input.max = f.maximum;
    return input;
  }
  if (f.kind === "enum") {
    const sel = el("select", { name, "data-kind": "enum" });
    f.choices.forEach((c) => {
      const label = (f.choice_labels && f.choice_labels[c]) || c;
      sel.appendChild(el("option", { value: c }, label));
    });
    sel.value = f.value;
    return sel;
  }
  if (f.kind === "str_list") {
    const ta = el("textarea", { name, "data-kind": "str_list", rows: "3" });
    ta.value = (f.value || []).join("\n");
    return ta;
  }
  const input = el("input", { type: "text", name, "data-kind": f.kind, class: "mono" });
  input.value = f.value === null || f.value === undefined ? "" : String(f.value);
  return input;
}

function fieldRow(f) {
  const row = el("div", {
    class: "field" + (f.advanced ? " advanced" : "") + (f.custom_only ? " custom-only" : "")
      + (f.key === "redaction.level" ? " level-field" : ""),
    "data-key": f.key,
  });
  const labelDiv = el("div", { class: "label" }, f.label,
    f.label_en ? el("span", { class: "en" }, f.label_en) : null);
  const helpDiv = el("div", { class: "help" }, f.help,
    f.help_en ? el("span", { class: "en" }, f.help_en) : null);
  labelDiv.appendChild(helpDiv);
  labelDiv.appendChild(sourceBadge(f.source));
  const ctrl = el("div", { class: "ctrl" });
  if (f.key === "redaction.level") {
    const levels = el("div", { class: "levels" });
    f.choices.forEach((c) => {
      const meta = LEVEL_META[c] || { text: c };
      const box = el("label", { class: "level", "data-level": c },
        el("div", { class: "t" }, meta.text),
        el("div", { class: "h" }, (f.choice_labels_en && f.choice_labels_en[c]) || ""));
      const input = el("input", { type: "radio", name: "redaction.level", value: c });
      input.checked = f.value === c;
      input.addEventListener("change", () => { markLevel(c); syncLevelDependents(c); });
      box.prepend(input);
      levels.appendChild(box);
    });
    ctrl.appendChild(levels);
    row.appendChild(labelDiv);
    row.appendChild(ctrl);
    return row;
  }
  ctrl.appendChild(fieldControl(f));
  row.appendChild(labelDiv);
  row.appendChild(ctrl);
  return row;
}

function card(group) {
  const box = el("section", { class: "card" });
  box.appendChild(el("div", { class: "head" },
    el("h2", {}, group.title),
    el("p", { class: "desc" }, group.desc)));
  group.fields.forEach((f) => box.appendChild(fieldRow(f)));
  return box;
}

function markLevel(level) {
  document.querySelectorAll(".level").forEach((node) => {
    const on = node.getAttribute("data-level") === level;
    node.classList.toggle("sel", on);
    node.classList.toggle("danger-sel", on && level === "full");
  });
  syncAck(level);
}

function syncLevelDependents(level) {
  const custom = level === "custom";
  document.querySelectorAll(".field.custom-only").forEach((row) => {
    row.setAttribute("data-dim", custom ? "0" : "1");
    row.querySelectorAll("input, select, textarea").forEach((i) => { i.disabled = !custom; });
  });
}

function syncAck(level) {
  const ack = document.getElementById("fullAck");
  if (!ack) return;
  const show = level === "full" || DATA.full;
  ack.classList.toggle("show", show);
  if (!show) document.getElementById("ackFull").checked = false;
}

function renderBanners(data) {
  const host = document.getElementById("banners");
  host.innerHTML = "";
  if (data.full) {
    host.appendChild(el("div", { class: "banner danger", html:
      "<strong>当前处于「完整保留」模式 —— 抓包不做任何脱敏。</strong>" +
      "<ul><li>capture.jsonl 会原样写入真实账号、密码、token 与业务数据。</li>" +
      "<li><strong>请只使用测试账号与测试数据</strong>，避免关键信息泄露。</li>" +
      "<li>分享抓包前请切回「标准」重抓一轮，或先人工清洗。</li></ul>" }));
  }
  if (data.env_overridden && data.env_overridden.length) {
    const list = data.env_overridden.map((k) => {
      const f = allFields().find((x) => x.key === k);
      return (f ? f.label : k) + "（" + k + "）";
    }).join("、");
    host.appendChild(el("div", { class: "banner", html:
      "以下设置项当前由<strong>环境变量</strong>提供：<strong>" + list + "</strong>。" +
      "本页保存后将以页面值为准（覆盖环境变量）。" }));
  }
  if (data.warnings && data.warnings.length) {
    host.appendChild(el("div", { class: "banner" },
      el("div", {}, "配置文件中存在可忽略的问题："),
      el("ul", {}, data.warnings.map((w) => el("li", {}, w)))));
  }
}

function allFields() {
  if (!DATA) return [];
  return DATA.groups.flatMap((g) => g.fields);
}

function render(data) {
  DATA = data;
  const badge = document.getElementById("levelBadge");
  const meta = LEVEL_META[data.level] || { cls: "custom", text: data.level };
  badge.className = "badge " + meta.cls;
  badge.textContent = meta.text;

  renderBanners(data);

  const host = document.getElementById("groups");
  host.innerHTML = "";
  data.groups.forEach((g) => host.appendChild(card(g)));

  // 完整保留的承诺项
  const ack = el("label", { class: "ack", id: "fullAck" },
    el("input", { type: "checkbox", id: "ackFull" }),
    el("span", { html:
      "我已知晓：本模式会把真实凭据与业务数据原样写入本机文件。我会只使用测试账号与测试数据，" +
      "并在分享前自行清洗。" }));
  const redCard = host.querySelector('[data-key="redaction.level"]');
  if (redCard) redCard.appendChild(ack);

  markLevel(data.level);
  syncLevelDependents(data.level);
  syncAck(data.level);
  applyAdvanced();
}

function applyAdvanced() {
  document.querySelectorAll(".field.advanced").forEach((row) => {
    row.style.display = ADVANCED ? "" : "none";
  });
  document.getElementById("toggleAdv").textContent = ADVANCED ? "隐藏高级项" : "显示高级项";
}

// ---------------------------------------------------------------- 取值
function collect() {
  const values = {};
  allFields().forEach((f) => {
    if (f.key === "redaction.level") {
      const checked = document.querySelector('input[name="redaction.level"]:checked');
      if (checked) values[f.key] = checked.value;
      return;
    }
    const node = document.querySelector('[name="' + CSS.escape(f.key) + '"]');
    if (!node) return;
    if (f.kind === "bool") values[f.key] = node.checked;
    else if (f.kind === "int") values[f.key] = node.value === "" ? 0 : Number(node.value);
    else if (f.kind === "str_list") {
      values[f.key] = node.value.split("\n").map((s) => s.trim()).filter(Boolean);
    } else values[f.key] = node.value;
  });
  return values;
}

// ---------------------------------------------------------------- 动作
async function save() {
  const btn = document.getElementById("btnSave");
  const values = collect();
  const ack = document.getElementById("ackFull");
  const needAck = values["redaction.level"] === "full";
  if (needAck && (!ack || !ack.checked)) {
    toast("选择「完整保留」需要先勾选页面下方的承诺项。", true);
    return;
  }
  btn.disabled = true;
  try {
    const res = await api("PUT", "/api/settings", { values, acknowledge_full: needAck && ack.checked });
    toast("已保存（" + res.level + "）。" + res.applies_to);
    await load();
  } catch (err) {
    toast("保存失败：" + err.message, true);
  } finally {
    btn.disabled = false;
  }
}

async function reset() {
  if (!confirm("恢复默认将删除 settings.json（环境变量随之重新生效）。继续？")) return;
  try {
    await api("POST", "/api/settings/reset", {});
    toast("已恢复默认。");
    await load();
  } catch (err) {
    toast("恢复失败：" + err.message, true);
  }
}

function exportSettings() {
  window.location.href = "/api/settings/export?token=" + encodeURIComponent(TOKEN);
}

function pickImport() { document.getElementById("fileImport").click(); }

async function doImport(file) {
  const text = await file.text();
  let payload;
  try { payload = JSON.parse(text); } catch (_) { toast("文件不是合法 JSON", true); return; }
  const level = (payload.values || payload).redaction && (payload.values || payload)["redaction.level"];
  const isFull = level === "full";
  const ok = confirm("导入将覆盖当前全部设置" + (isFull ? "，且目标为「完整保留」模式（不脱敏）" : "") + "。继续？");
  if (!ok) return;
  try {
    await api("POST", "/api/settings/import", { ...payload, acknowledge_full: isFull });
    toast("已导入。");
    await load();
  } catch (err) {
    toast("导入失败：" + err.message, true);
  }
}

async function load() {
  try {
    render(await api("GET", "/api/settings"));
  } catch (err) {
    document.getElementById("groups").innerHTML =
      '<div class="banner danger">无法读取设置：' + err.message + "</div>";
  }
}

document.getElementById("btnSave").addEventListener("click", save);
document.getElementById("btnReset").addEventListener("click", reset);
document.getElementById("btnExport").addEventListener("click", exportSettings);
document.getElementById("btnImport").addEventListener("click", pickImport);
document.getElementById("fileImport").addEventListener("change", (e) => {
  const file = e.target.files && e.target.files[0];
  if (file) doImport(file);
  e.target.value = "";
});
document.getElementById("toggleAdv").addEventListener("click", () => {
  ADVANCED = !ADVANCED;
  applyAdvanced();
});

load();
</script>
</body>
</html>
"""