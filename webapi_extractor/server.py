"""FastMCP entry point and the M1 session lifecycle surface."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Awaitable, Callable

from fastmcp import FastMCP

from .analyzer import analyze_capture
from .audit import AuditLog
from .auth import LoginManager, http_login as perform_http_login
from .capture import CaptureSession
from .config import Settings
from .crypto_analyzer import detect_crypto
from .generator import generate, regenerate
from .probe import probe_login as run_probe_login
from .project import (
    diff_hosts,
    diff_registry,
    export_user_package,
    load_registry,
    merge_registry,
    session_to_registry_entries,
)
from .settings import SettingsStore
from .settings_ui import SettingsApi, register_on_mcp
from .storage import SessionStore, utc_now


# 启动时解析一次以准备数据目录；之后每次使用都通过 settings_store 现读，
# 使得设置页保存后无需重启即可对「新建会话」与「下一次分析/生成」生效。
_bootstrap = Settings.from_environment()
_bootstrap.ensure_directories()

settings_store = SettingsStore(_bootstrap.data_root)
store = SessionStore(_bootstrap.sessions_dir)
audit = AuditLog(_bootstrap.audit_path)
store.recover_orphans()
mcp = FastMCP("Web API Extractor")
login_manager = LoginManager(_bootstrap.auth_states_dir)
capture_sessions: dict[str, CaptureSession] = {}


def current_settings() -> Settings:
    """当前生效设置的不可变快照（设置页保存后自动反映最新值）。"""
    return settings_store.to_settings()


def _audit_settings(tool: str, params: dict[str, Any]) -> None:
    audit.record(tool, params)


settings_api = SettingsApi(settings_store, audit=_audit_settings)
register_on_mcp(mcp, settings_api)


async def _start_capture(capture: CaptureSession) -> None:
    """启动抓包会话；失败时记录**卡在哪一步**并保证资源已释放。

    资源释放由 ``CaptureSession.start()`` 自己负责（它会在任何异常时调 ``_cleanup``）。
    这里只做两件事：把失败落盘为可读的元数据；把会话从注册表移除，避免留下一个
    永远 `failed`、又占着 `max_sessions` 名额的死会话。
    """
    try:
        await capture.start()
    except Exception as exc:
        capture.status = "failed"
        capture.stop_reason = "startup_failed"
        metadata = capture.metadata()
        metadata["error"] = f"{type(exc).__name__}: {exc}"
        metadata["startup_phase"] = capture.startup_phase
        metadata["resources_released"] = not capture.has_live_resources
        metadata["hint"] = {
            "playwright": "Playwright 驱动启动失败，通常是环境未装好（跑 doctor --install）。",
            "launch": "Chromium 启动失败：可能未安装浏览器内核，或被安全软件拦截。",
            "context": "浏览器上下文创建失败：登录态文件可能损坏，可删掉 auth_states 里对应文件重试。",
            "page": "创建标签页失败：浏览器可能已被用户关闭。",
            "navigate": "目标页面打不开：检查 URL 与网络/代理设置（proxy_env）。",
        }.get(capture.startup_phase, "启动失败，详见 error。")
        store.write_metadata(capture.session_id, metadata)
        capture_sessions.pop(capture.session_id, None)


def audited(function: Callable[..., Awaitable[dict[str, Any]]]) -> Callable[..., Awaitable[dict[str, Any]]]:
    @wraps(function)
    async def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
        params = {**dict(zip(function.__code__.co_varnames, args)), **kwargs}
        try:
            result = await function(*args, **kwargs)
        except Exception as exc:
            result = {"success": False, "error": f"{type(exc).__name__}: {exc}"}
        audit.record(function.__name__, params, result)
        return result

    return wrapper


def new_session_id(url: str) -> str:
    host = url.split("//", 1)[-1].split("/", 1)[0].replace(":", "_") or "unknown"
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return f"{timestamp}_{host}_{secrets.token_hex(2)}"


@mcp.tool()
@audited
async def probe_login(url: str) -> dict[str, Any]:
    return await run_probe_login(url)


@mcp.tool()
@audited
async def http_login(
    url: str,
    username: str,
    password: str,
    login_endpoint: str | None = None,
) -> dict[str, Any]:
    return await perform_http_login(url, username, password, current_settings().auth_states_dir, login_endpoint)


@mcp.tool()
@audited
async def open_browser_login(url: str, timeout_seconds: int = 300) -> dict[str, Any]:
    return await login_manager.open(url, timeout_seconds)


@mcp.tool()
@audited
async def get_login_status(login_session_id: str) -> dict[str, Any]:
    return login_manager.status(login_session_id)


@mcp.tool()
@audited
async def start_capture(
    url: str,
    auth_state_path: str | None = None,
    session_id: str | None = None,
) -> dict[str, Any]:
    settings = current_settings()
    active = [item for item in store.list_sessions() if item.get("status") in {"capturing", "paused", "stopping"}]
    if len(active) >= settings.max_sessions:
        return {"success": False, "error": "session_limit_reached", "active_sessions": active}
    session_id = session_id or new_session_id(url)
    if session_id in capture_sessions:
        return {"success": False, "error": "session_already_exists", "session_id": session_id}
    capture = CaptureSession(
        session_id, url, store, settings.response_body_limit, settings.idle_timeout_seconds,
        auth_state_path,
        policy=settings.policy,
        over_limit_behavior=settings.over_limit_behavior,
        script_save_limit=settings.script_save_limit,
        max_queue_bytes=settings.capture_max_queue_bytes,
        proxy_mode=settings.proxy_mode,
    )
    capture_sessions[session_id] = capture
    initial_status = "authenticating" if auth_state_path is None else "capturing"
    metadata = {
        "session_id": session_id,
        "url": url,
        "auth_state_path": auth_state_path,
        "status": initial_status,
        "created_at": utc_now(),
        "status_history": [{"status": initial_status, "ts": utc_now()}],
        "endpoint_count": 0,
        # 会话创建时的设置快照：事后能说清「这份数据是在什么模式下抓的」。
        "redaction_level": settings.redaction_level,
        "capture_settings": {
            "response_body_limit": settings.response_body_limit,
            "over_limit_behavior": settings.over_limit_behavior,
            "script_save_limit": settings.script_save_limit,
        },
    }
    if not settings.policy.active:
        metadata["redaction_full"] = True
        metadata["warning"] = (
            "本会话使用「完整保留」模式（不脱敏）：capture.jsonl 含真实凭据与业务数据，"
            "请仅用于测试账号与测试数据，分享前先人工清洗。"
        )
    store.write_metadata(session_id, metadata)
    import asyncio
    asyncio.create_task(_start_capture(capture))
    if initial_status == "authenticating":
        message = (
            "浏览器已打开。请让用户先完成登录，**等用户确认已登录后**再调用 "
            "confirm_login_ready(session_id)，我才会开始记录；在那之前不记录任何流量。"
            "（get_capture_status 里的 auth_evidence 只是旁证，**不会自动开始记录**。）"
        )
    else:
        message = "请让用户正常操作网站，完成后回来告诉我或调用 stop_capture() 完成收集。"
    result = {"session_id": session_id, "status": initial_status, "message": message,
              "redaction_level": settings.redaction_level}
    if not settings.policy.active:
        result["warning"] = (
            "当前为「完整保留」模式（不脱敏）。请只使用测试账号与测试数据；"
            "分享抓包前先切回「标准」重抓一轮。"
        )
    return result


@mcp.tool()
@audited
async def get_capture_status(session_id: str) -> dict[str, Any]:
    if session_id in capture_sessions:
        return capture_sessions[session_id].metadata()
    metadata = store.read_metadata(session_id)
    if metadata is None:
        return {"success": False, "error": "session_not_found", "session_id": session_id}
    return metadata


@mcp.tool()
@audited
async def stop_capture(session_id: str) -> dict[str, Any]:
    if session_id in capture_sessions:
        return await capture_sessions[session_id].stop("agent_requested")
    metadata = store.read_metadata(session_id)
    if metadata is None:
        return {"success": False, "error": "session_not_found", "session_id": session_id}
    if metadata.get("status") in {"stopped", "failed"}:
        return metadata
    metadata["status"] = "stopped"
    metadata["stop_reason"] = "agent_requested"
    metadata.setdefault("status_history", []).append({"status": "stopped", "ts": utc_now()})
    store.write_metadata(session_id, metadata)
    return metadata


@mcp.tool()
@audited
async def resume_capture(session_id: str) -> dict[str, Any]:
    if session_id in capture_sessions:
        await capture_sessions[session_id].resume()
        return capture_sessions[session_id].metadata()
    metadata = store.read_metadata(session_id)
    if metadata is None:
        return {"success": False, "error": "session_not_found", "session_id": session_id}
    if metadata.get("status") != "paused":
        return {"success": False, "error": "session_not_paused", "status": metadata.get("status")}
    metadata["status"] = "capturing"
    metadata.setdefault("status_history", []).append({"status": "capturing", "ts": utc_now()})
    store.write_metadata(session_id, metadata)
    return metadata


@mcp.tool()
@audited
async def list_sessions() -> dict[str, Any]:
    return {"sessions": store.list_sessions()}


@mcp.tool()
@audited
async def analyze_traffic(session_id: str) -> dict[str, Any]:
    settings = current_settings()
    metadata = store.read_metadata(session_id)
    if metadata is None:
        return {"success": False, "error": "session_not_found", "session_id": session_id}
    result = analyze_capture(
        store.session_path(session_id),
        response_bytes_threshold=settings.noise_response_bytes,
        sample_count_threshold=settings.noise_sample_count,
        builtin_noise_rules=settings.builtin_noise_rules,
    )
    crypto = detect_crypto(store.session_path(session_id), result)
    # Return a compact summary — the full result (schemas etc.) stays in analysis.json.
    host_counts: dict[str, int] = {}
    digest: list[dict[str, Any]] = []
    for endpoint in result.get("endpoints", []):
        host_counts[endpoint["host"]] = host_counts.get(endpoint["host"], 0) + 1
        digest.append({
            "endpoint_id": endpoint["endpoint_id"], "method": endpoint["method"],
            "host": endpoint["host"], "path": endpoint["path"],
            "auth_required": endpoint.get("auth_required"),
            "sample_count": endpoint.get("sample_count"),
            "description": endpoint.get("description"),
        })
    return {
        "session_id": session_id,
        "stats": result.get("stats"),
        "base_url": result.get("base_url"),
        "host_counts": host_counts,
        "auth_schemes": (result.get("auth_metadata", {}) or {}).get("auth_schemes", {}),
        "endpoints": digest,
        "crypto_found": bool(crypto.get("found")),
        "full_result_path": str(store.session_path(session_id) / "analysis.json"),
    }

@mcp.tool()
@audited
async def update_endpoint(
    session_id: str,
    endpoint_id: str,
    description: str | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    analysis_path = store.session_path(session_id) / "analysis.json"
    if not analysis_path.exists():
        return {"success": False, "error": "analysis_not_found", "session_id": session_id}
    import json
    analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
    for endpoint in analysis.get("endpoints", []):
        if endpoint.get("endpoint_id") == endpoint_id:
            if description is not None:
                endpoint["description"] = description
            if notes is not None:
                endpoint["notes"] = notes
            analysis_path.write_text(json.dumps(analysis, ensure_ascii=False, indent=2), encoding="utf-8")
            return endpoint
    return {"success": False, "error": "endpoint_not_found", "endpoint_id": endpoint_id}


@mcp.tool()
@audited
async def generate_mcp_server(
    session_id: str,
    output_dir: str,
    endpoint_ids: list[str] | None = None,
    include_noise: bool | None = None,
    overwrite: bool = False,
    language: str = "python",
    framework: str = "fastmcp",
) -> dict[str, Any]:
    """生成 MCP 项目。默认**拒绝**覆盖已有项目，避免静默清空端点与人工编辑。

    增量更新请用 `diff_capture` / `merge_capture`；确实要整份重建时传 `overwrite=true`
    （仍会拒绝 `locked` 的项目）。
    """
    if language != "python" or framework != "fastmcp":
        return {"success": False, "error": "暂未支持，仅支持 python + fastmcp"}
    settings = current_settings()
    try:
        return generate(
            store.session_path(session_id), Path(output_dir), endpoint_ids,
            include_noise=include_noise,
            gates=settings.default_value_gates,
            keep_filters=settings.fetchxml_keep_filters,
            write_confirm=settings.write_confirm,
            overwrite=overwrite,
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"success": False, "error": f"{type(exc).__name__}: {exc}"}


@mcp.tool()
@audited
async def extract_crypto_logic(session_id: str) -> dict[str, Any]:
    analysis_path = store.session_path(session_id) / "analysis.json"
    if not analysis_path.exists():
        return {"found": False, "strategy": "none", "session_id": session_id, "details": "run analyze_traffic first"}
    import json
    result = detect_crypto(store.session_path(session_id), json.loads(analysis_path.read_text(encoding="utf-8")))
    result["session_id"] = session_id
    return result


@mcp.tool()
@audited
async def confirm_login(login_session_id: str) -> dict[str, Any]:
    """登录确认（主路径）：Agent 已在对话里问过用户、用户答复登录完成后调用。

    完成一律靠显式确认，工具不会自动判定。若返回 warning=no_credential_evidence，
    说明浏览器里没观察到凭据类 Cookie，存下的登录态可能是未认证状态。
    """
    return login_manager.confirm(login_session_id)


@mcp.tool()
@audited
async def request_login_confirm_dialog(login_session_id: str) -> dict[str, Any]:
    """可选兜底：弹出系统对话框让用户点选「是/否」确认登录，并返回用户的选择。

    在不方便用对话询问时使用。点「否」不会丢弃——会话保持等待，可再次调用本工具
    （对话框可重复弹出）。调用会阻塞到用户作答为止。会话已结束时会被拒绝，
    不会弹出必然变成死物的对话框。
    """
    return await login_manager.request_confirm_dialog(login_session_id)


@mcp.tool()
@audited
async def confirm_login_ready(session_id: str) -> dict[str, Any]:
    """放行开始记录：Agent 问过用户、用户确认已登录后再调。

    会话从 authenticating 翻到 capturing。**这是主放行方式**——登录旁证
    （get_capture_status 的 auth_evidence）不会自动放行。
    """
    capture = capture_sessions.get(session_id)
    if capture is None:
        return {"success": False, "error": "capture_session_not_found", "session_id": session_id}
    if capture.status != "authenticating":
        return {"success": False, "error": "not_authenticating", "status": capture.status}
    await capture._enter_capturing()
    store.write_metadata(session_id, capture.metadata())
    return {"success": True, "session_id": session_id, "status": capture.status}


@mcp.tool()
@audited
async def request_capture_confirm_dialog(session_id: str) -> dict[str, Any]:
    """可选兜底：弹出系统对话框让用户点选「是/否」，是则开始记录。

    与 `confirm_login_ready` 等价，只是把「问用户」交给系统对话框，供 Agent
    不便在对话里询问时使用。点「否」不丢弃——会话保持等待，可再次调用
    （对话框可重复弹出）。调用会阻塞到用户作答为止。会话已结束时会被拒绝。
    """
    capture = capture_sessions.get(session_id)
    if capture is None:
        return {"success": False, "error": "capture_session_not_found", "session_id": session_id}
    result = await capture.request_confirm_dialog()
    store.write_metadata(session_id, capture.metadata())
    return result


# --------------------------------------------------------------------------- #
# 设置：读写与设置页入口 —— 让 Agent 也能查/改设置并引导用户打开页面
# --------------------------------------------------------------------------- #
@mcp.tool()
@audited
async def get_settings() -> dict[str, Any]:
    """只读：当前生效的设置（含每项来源：默认/环境变量/设置页保存）。

    与设置页面同一份数据。``full`` 为 true 表示处于「完整保留」（不脱敏）模式。
    """
    resolved = settings_store.current()
    return {
        "success": True,
        "settings_path": str(resolved.path),
        "exists": resolved.exists,
        "level": resolved.level,
        "full": resolved.is_full,
        "values": dict(resolved.values),
        "sources": dict(resolved.sources),
        "env_overridden": resolved.env_overridden(),
        "warnings": list(resolved.warnings),
        "settings_page": "http://127.0.0.1:8422/settings",
    }


@mcp.tool()
@audited
async def update_settings(
    level: str | None = None,
    values: dict[str, Any] | None = None,
    acknowledge_full: bool = False,
) -> dict[str, Any]:
    """修改设置并立即生效（写入 settings.json）。

    * ``level``：只改脱敏级别，取值 full / standard / strict / custom；
    * ``values``：逐项修改，键名见 ``get_settings`` 的 values（如
      ``{"capture.response_body_limit": 0}``）；
    * 切到 ``full``（完全不脱敏）**必须**传 ``acknowledge_full=true``——
      该模式会把真实凭据与业务数据原样写入 capture.jsonl，只能用于测试账号与测试数据。

    生效范围：新建的抓包会话立即使用新设置；进行中的会话沿用创建时的快照。
    """
    patch: dict[str, Any] = dict(values or {})
    if level is not None:
        patch["redaction.level"] = level
    if not patch:
        return {"success": False, "error": "no_changes", "message": "level 与 values 至少给一个。"}
    try:
        result = settings_api.update(patch, acknowledge_full=acknowledge_full)
    except ValueError as exc:
        return {"success": False, "error": str(exc)}
    return {
        "success": True,
        "level": result["level"],
        "full": result["full"],
        "settings_path": result["path"],
        "applies_to": result["applies_to"],
        "warnings": result["warnings"],
    }


# --------------------------------------------------------------------------- #
# 项目（registry）管理工具 —— 仅 IT 管理态；用户态子 MCP 不包含这些能力
# --------------------------------------------------------------------------- #
@mcp.tool()
@audited
async def diff_capture(project_dir: str, session_id: str) -> dict[str, Any]:
    """只读：对比一次新抓包与项目 registry 的差异（新增/参数变化/未见/鉴权漂移）。"""
    try:
        registry = load_registry(project_dir)
    except FileNotFoundError as exc:
        return {"success": False, "error": str(exc)}
    analysis_path = store.session_path(session_id) / "analysis.json"
    if not analysis_path.exists():
        return {"success": False, "error": "analysis_not_found",
                "message": "先对该 session 调用 analyze_traffic。"}
    analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
    entries, hosts = session_to_registry_entries(analysis, session_id)
    report = diff_registry(registry, entries)
    report["auth_changes"] = diff_hosts(registry.get("hosts", {}), hosts)
    report["success"] = True
    report["project_dir"] = project_dir
    report["registry_version"] = registry.get("registry_version")
    return report


@mcp.tool()
@audited
async def merge_capture(
    project_dir: str,
    session_id: str,
    endpoint_keys: list[str] | None = None,
    allow_auth_change: bool = False,
) -> dict[str, Any]:
    """确认后把抓包合并进 registry（version+1）。鉴权 scheme 变化须显式 allow_auth_change=true。

    endpoint_keys 形如 ["GET|api.example.com|/pets"]；不传则合并全部。
    """
    analysis_path = store.session_path(session_id) / "analysis.json"
    if not analysis_path.exists():
        return {"success": False, "error": "analysis_not_found",
                "message": "先对该 session 调用 analyze_traffic。"}
    analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
    entries, hosts = session_to_registry_entries(analysis, session_id)
    keys = None
    if endpoint_keys is not None:
        keys = [tuple(k.split("|", 2)) for k in endpoint_keys]
    return merge_registry(project_dir, entries, hosts, session_id, keys, allow_auth_change)


@mcp.tool()
@audited
async def regenerate_server(project_dir: str) -> dict[str, Any]:
    """从 registry 重出 server.py 等文件（旧文件自动留 .bak）。locked 项目拒绝。"""
    settings = current_settings()
    return regenerate(
        project_dir,
        gates=settings.default_value_gates,
        keep_filters=settings.fetchxml_keep_filters,
        write_confirm=settings.write_confirm,
    )


@mcp.tool()
@audited
async def export_project(project_dir: str, output_dir: str) -> dict[str, Any]:
    """导出用户态分发包：仅运行与诊断能力，不含任何 registry 写入/再生成代码。"""
    try:
        load_registry(project_dir)
    except FileNotFoundError as exc:
        return {"success": False, "error": str(exc)}
    return export_user_package(project_dir, output_dir)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()