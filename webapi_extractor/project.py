# -*- coding: utf-8 -*-
"""Registry-driven project model for iterative sub-MCP maintenance.

A "project" is the unit the extractor generates and keeps evolving:

    <project_dir>/
    ├─ project.json      # site name, registry_version, locked flag
    ├─ registry.json     # single source of truth: hosts + endpoints + provenance
    ├─ server.py         # rendered FROM the registry; regenerate at any time
    ├─ requirements.txt / .env.example / README.md / smoke_test.py
    └─ captures/         # provenance notes (which sessions fed which versions)

Role separation:
  * IT/admin side (this extractor) may diff/merge/regenerate/export.
  * User side (the distributed sub-MCP) physically contains NO write capability:
    its server.py never imports or includes any registry-writing code.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# --------------------------------------------------------------------------- #
# project.json / registry.json I/O
# --------------------------------------------------------------------------- #
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def project_path(project_dir: str | Path) -> Path:
    return Path(project_dir)


def load_project(project_dir: str | Path) -> dict[str, Any]:
    path = project_path(project_dir) / "project.json"
    if not path.exists():
        raise FileNotFoundError(f"not a project directory (missing project.json): {project_dir}")
    return json.loads(path.read_text(encoding="utf-8"))


def load_registry(project_dir: str | Path) -> dict[str, Any]:
    path = project_path(project_dir) / "registry.json"
    if not path.exists():
        raise FileNotFoundError(f"missing registry.json in: {project_dir}")
    return json.loads(path.read_text(encoding="utf-8"))


def save_registry(project_dir: str | Path, registry: dict[str, Any]) -> None:
    path = project_path(project_dir) / "registry.json"
    path.write_text(json.dumps(registry, ensure_ascii=False, indent=2), encoding="utf-8")


def project_exists(project_dir: str | Path) -> bool:
    """目标目录里是否已存在一个项目（以 registry.json 或 project.json 为准）。"""
    directory = project_path(project_dir)
    return (directory / "registry.json").exists() or (directory / "project.json").exists()


def init_project(project_dir: str | Path, site_name: str, exist_ok: bool = False) -> dict[str, Any]:
    """初始化一个**新**项目。

    ``exist_ok=False``（默认）时，若目标目录已是项目则抛 ``FileExistsError``——
    这条保护是为了防止「重新生成」把用户的项目静默清空：``init_project`` 会覆写
    ``project.json``（locked 被抹成 False、registry_version 归 0）并重建空的
    ``registry.json``，既存的端点、人工写的 description/notes 与锁定状态全部丢失，
    而且**不报错**。增量更新请走 ``merge_registry``。
    """
    directory = project_path(project_dir)
    if not exist_ok and project_exists(directory):
        raise FileExistsError(f"目标目录已是项目，拒绝初始化覆盖：{project_dir}")
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "captures").mkdir(exist_ok=True)
    project = {"site_name": site_name, "registry_version": 0, "locked": False,
               "created_at": _now(), "tool": "webapi_extractor"}
    (directory / "project.json").write_text(json.dumps(project, ensure_ascii=False, indent=2), encoding="utf-8")
    registry = {"site_name": site_name, "registry_version": 0, "updated_at": _now(),
                "hosts": {}, "endpoints": [], "auth_login": None}
    save_registry(directory, registry)
    return project


def set_auth_login(project_dir: str | Path, auth_login: dict[str, Any] | None) -> None:
    """记录账号密码登录接口定义（curate 阶段识别，生成 login/auth_status 工具用）。"""
    registry = load_registry(project_dir)
    registry["auth_login"] = auth_login
    save_registry(project_dir, registry)


# --------------------------------------------------------------------------- #
# session analysis → registry entries
# --------------------------------------------------------------------------- #
# MCP 工具名上限 128 字符（SEP-986）。超限时 fastmcp 只告警放行，但严格校验的
# 客户端可能拒绝注册，故在命名出口统一压到限内。
MCP_TOOL_NAME_MAX = 128
# 压缩后缀保留的内容哈希长度：够短以免吃掉可读前缀，够长以免同前缀碰撞。
_NAME_HASH_LEN = 8


def _shorten_tool_name(name: str, limit: int = MCP_TOOL_NAME_MAX) -> str:
    """把超长工具名压到 limit 以内：可读前缀 + 确定性哈希后缀。

    哈希用 sha1 而非内置 ``hash()``——后者按进程随机化，会让同一端点在每轮
    生成时拿到不同名字，registry 会反复 diff 出噪音。
    """
    if len(name) <= limit:
        return name
    suffix = "_" + hashlib.sha1(name.encode("utf-8")).hexdigest()[:_NAME_HASH_LEN]
    head = name[: limit - len(suffix)]
    # 尽量在词边界截断，避免切出半截标识符（削得太狠则退回硬截断结果）。
    if "_" in head:
        trimmed = head.rsplit("_", 1)[0]
        if len(trimmed) >= limit // 2:
            head = trimmed
    return head + suffix


def _tool_name(endpoint: dict[str, Any], used: set[str]) -> str:
    # 上游（curate 阶段）可显式指定 tool_name；语义化命名优先于从路径机械推导。
    explicit = re.sub(r"[^0-9a-zA-Z_]+", "_", str(endpoint.get("tool_name") or "")).strip("_")
    if explicit[:1].isdigit():
        explicit = "_" + explicit
    parts = [p for p in endpoint.get("path", "").split("/") if p and not p.startswith("{")]
    resource = "_".join(re.sub(r"[^a-zA-Z0-9]+", "_", p).strip("_") for p in parts) or "endpoint"
    verb = {"GET": "get", "POST": "create", "PUT": "update", "PATCH": "update", "DELETE": "delete"}.get(
        endpoint.get("method", "GET"), "call")
    name = explicit or f"{verb}_{resource}"
    if not explicit and "{" in endpoint.get("path", ""):
        name += "_by_id"
    # 超长名字先压到 MCP 上限内（#18）。碰撞序号同样要过闸门——加序号后可能
    # 又超限，而哈希随序号变化，压缩后仍保持唯一。
    candidate = _shorten_tool_name(name)
    index = 2
    while candidate in used:
        candidate = _shorten_tool_name(f"{name}_{index}")
        index += 1
    used.add(candidate)
    return candidate


def filter_reason(endpoint: dict[str, Any]) -> str | None:
    """该端点在默认生成时被跳过的原因；不跳过返回 None。

    抽成独立函数是为了让「按编号选择端点」能说清「这个编号存在，但被过滤了」
    与「这个编号压根不存在」——两者对调用方的下一步动作完全不同。
    """
    if endpoint.get("noise"):
        return "noise"
    if endpoint.get("not_independently_callable"):
        return "not_independently_callable"
    if endpoint.get("non_json_response"):
        return "non_json_response"
    return None


def select_endpoints_by_id(
    analysis: dict[str, Any], endpoint_ids: list[str], include_noise: bool = False
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """按**分析阶段的原始编号**挑选端点，返回 (选中, 问题列表)。

    为什么不能用「过滤后再按顺序编号」：``endpoint_id`` 是 ``analyze_traffic`` 交给
    Agent 的衔接键，Agent 选 ``ep_002`` 时指的是分析结果里的第 2 条。若先过滤噪音
    再重新从 1 编号，选中的就会是**另一个接口**；更糟的是选 ``ep_003`` 时会报
    「不存在」——而端点明明存在。实测：噪音端点排在第 2 位时，过滤后 ``ep_002``
    原来指向 ``/collect``、过滤后变成了 ``/api/b``。

    ``include_noise=True`` 时不过滤（与 ``session_to_registry_entries`` 的语义一致）。

    问题列表里每项形如 ``{"endpoint_id", "reason", "path", "method", "host"}``：
    ``reason`` 为 ``filter_reason`` 的值（存在但默认不生成）或 ``"not_found"``。
    """
    by_id: dict[str, dict[str, Any]] = {}
    for index, endpoint in enumerate(analysis.get("endpoints", []) or [], start=1):
        endpoint_id = str(endpoint.get("endpoint_id") or f"ep_{index:03d}")
        # 把回填的编号写回一份副本再登记：调用方（generate）要按同一个编号去匹配
        # 已转换的 entries，而 entries 那边也是用「有就用、没有就按位置生成」的规则。
        # 只在局部变量里生成而不写回，两边的编号就会对不上（选 ep_002 却匹配不到任何条目）。
        if not endpoint.get("endpoint_id"):
            endpoint = {**endpoint, "endpoint_id": endpoint_id}
        by_id[endpoint_id] = endpoint

    selected: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []
    for wanted in endpoint_ids:
        endpoint = by_id.get(wanted)
        if endpoint is None:
            problems.append({"endpoint_id": wanted, "reason": "not_found"})
            continue
        reason = None if include_noise else filter_reason(endpoint)
        if reason is not None:
            problems.append({
                "endpoint_id": wanted, "reason": reason,
                "method": endpoint.get("method"), "host": endpoint.get("host"),
                "path": endpoint.get("path"),
            })
            continue
        selected.append(endpoint)
    return selected, problems


def session_to_registry_entries(analysis: dict[str, Any], session_id: str, include_noise: bool = False) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Convert an analyze_capture() result into registry endpoint entries + host auth info.

    include_noise=False（默认）跳过标记为噪音的端点；显式传 True 保留全部。

    Issue #15：默认同时跳过 `not_independently_callable` 的端点
    （OData 绑定函数依赖父请求上下文参数，独立成工具必失败）。
    Issue #16：默认跳过 `non_json_response` 的端点（页面/控件端点，响应为
    HTML/302，非 JSON 数据接口）。
    传 include_noise=True 可保留（用于人工复核）。

    每条 entry 保留 ``analysis_endpoint_id``——**分析阶段的原始编号**。过滤会让编号
    错位，想让 "ep_00N" 始终指向同一个接口，就必须把原始编号带下来
    （见 ``select_endpoints_by_id``）。
    """
    used: set[str] = set()
    entries: list[dict[str, Any]] = []
    for index, endpoint in enumerate(analysis.get("endpoints", []), start=1):
        if endpoint.get("noise") and not include_noise:
            continue
        if endpoint.get("not_independently_callable") and not include_noise:
            continue
        if endpoint.get("non_json_response") and not include_noise:
            continue
        path = endpoint.get("path", "")
        path_params = [seg.strip("{}") for seg in path.split("/") if seg.startswith("{")]
        entries.append({
            "analysis_endpoint_id": str(endpoint.get("endpoint_id") or f"ep_{index:03d}"),
            "tool_name": _tool_name(endpoint, used),
            "method": endpoint.get("method", "GET"),
            "host": endpoint.get("host", ""),
            "path": path,
            "path_params": path_params,
            "query_params": endpoint.get("query_params", {}) or {},
            # Issue #23: 表单编码体字段（传统服务端渲染系统的实际传参方式）
            "request_body_params": endpoint.get("request_body_params") or {},
            "sample_count": int(endpoint.get("sample_count", 1)),
            "request_schema": endpoint.get("request_schema"),
            "response_schema": endpoint.get("response_schema"),
            "auth_required": bool(endpoint.get("auth_required")),
            "description": endpoint.get("description"),
            "notes": endpoint.get("notes"),
            "noise": bool(endpoint.get("noise")),
            # Issue #15: 透传可独立生成性标记，供生成阶段注入默认分页上限
            "not_independently_callable": bool(endpoint.get("not_independently_callable")),
            "not_callable_reason": endpoint.get("not_callable_reason"),
            # Issue #16: 透传非 JSON 响应标记，供人工复核
            "non_json_response": bool(endpoint.get("non_json_response")),
            "pagination_suggested": endpoint.get("pagination_suggested"),
            "required_query_param": endpoint.get("required_query_param"),
            "status": "active",
            "unseen_since": None,
            "source_sessions": [session_id],
            "sample_url": endpoint.get("url"),
        })
    hosts = (analysis.get("auth_metadata", {}) or {}).get("auth_schemes", {}) or {}
    return entries, hosts


# --------------------------------------------------------------------------- #
# diff / merge
# --------------------------------------------------------------------------- #
def _match_key(entry: dict[str, Any]) -> tuple[str, str, str]:
    return (entry.get("method", ""), entry.get("host", ""), entry.get("path", ""))


def _param_names(values: Any) -> set[str]:
    return set((values or {}).keys()) if isinstance(values, dict) else set()


def _schema_props(schema: Any) -> dict[str, str]:
    """把 JSON Schema 收敛成 ``{属性名: 类型}``。

    只取顶层 properties 的 type——深层嵌套的比较会因样本数差异产生大量噪音，
    而「顶层字段名或类型变了」已经足够提示调用方去看一眼。
    """
    if not isinstance(schema, dict):
        return {}
    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}
    out: dict[str, str] = {}
    for name, spec in props.items():
        if isinstance(spec, dict):
            type_name = spec.get("type")
            if isinstance(type_name, list):
                type_name = "|".join(str(t) for t in type_name)
            out[str(name)] = str(type_name or "any")
        else:
            out[str(name)] = "any"
    return out


def _schema_required(schema: Any) -> set[str]:
    if not isinstance(schema, dict):
        return set()
    required = schema.get("required")
    return {str(name) for name in required} if isinstance(required, list) else set()


def _compare_schema(
    name: str, old_schema: Any, new_schema: Any
) -> tuple[list[dict[str, Any]], list[str]]:
    """比较请求/响应 Schema，返回 (变化列表, 不兼容原因)。

    不兼容（breaking）的判定保守但明确：
      * 字段**消失**——调用方原来能读到的数据没了；
      * 字段**类型变了**——原本当字符串用的地方变成数字，反序列化/后续处理会出错。
    字段新增、必填变可选都算兼容。
    """
    changes: list[dict[str, Any]] = []
    breaking: list[str] = []
    old_props = _schema_props(old_schema)
    new_props = _schema_props(new_schema)
    if not old_props and not new_props:
        return changes, breaking

    removed = sorted(set(old_props) - set(new_props))
    added = sorted(set(new_props) - set(old_props))
    retyped = sorted(k for k in set(old_props) & set(new_props)
                     if old_props[k] != new_props[k])
    if removed:
        changes.append({"change": f"{name}_fields_removed", "fields": removed})
        breaking.append(f"{name}:字段消失 {removed}")
    if added:
        changes.append({"change": f"{name}_fields_added", "fields": added})
    if retyped:
        changes.append({
            "change": f"{name}_field_types_changed",
            "fields": {k: {"registry": old_props[k], "capture": new_props[k]} for k in retyped},
        })
        breaking.append(f"{name}:字段类型变化 {retyped}")

    old_req, new_req = _schema_required(old_schema), _schema_required(new_schema)
    newly_required = sorted(new_req - old_req)
    if newly_required:
        changes.append({"change": f"{name}_fields_now_required", "fields": newly_required})
        breaking.append(f"{name}:新增必填 {newly_required}")
    return changes, breaking


def diff_registry(registry: dict[str, Any], entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Compare fresh capture entries against the registry. Read-only.

    比对的维度（改造前只看 query 参数的**键集合**，其余全部漏检）：

      * query 参数名集合；
      * 表单体字段名集合（``request_body_params``，传统系统的主要传参方式）；
      * 请求 / 响应 Schema 的**顶层字段名与类型**、必填性变化；
      * ``auth_required`` 翻转。

    变化按 ``breaking`` 标记不兼容项：字段消失、类型变化、新增必填。合并**不会**因此
    拒绝（有 `allow_auth_change` 的先例只用于鉴权 scheme），但报告必须让调用方看见。

    「本轮未观测到」与「确认下线」分开列：``unseen_endpoints`` 只是这一轮没抓到，
    端点**仍然在**（``unseen_since`` 永不自动删除）；``deprecated_endpoints`` 是人工
    确认下线的。混为一谈会让调用方误以为端点被删了。
    """
    existing = {_match_key(e): e for e in registry.get("endpoints", []) if e.get("status") != "deprecated"}
    deprecated = [{"tool_name": e.get("tool_name"), "method": e.get("method"),
                   "host": e.get("host"), "path": e.get("path")}
                  for e in registry.get("endpoints", []) if e.get("status") == "deprecated"]
    fresh = {_match_key(e): e for e in entries}
    new = [e for key, e in fresh.items() if key not in existing]

    changed: list[dict[str, Any]] = []
    breaking_endpoints: list[dict[str, Any]] = []
    for key, e in fresh.items():
        old = existing.get(key)
        if not old:
            continue
        item: dict[str, Any] = {"tool_name": old.get("tool_name"),
                                "method": old.get("method"),
                                "host": old.get("host"), "path": old.get("path")}
        changes: list[dict[str, Any]] = []
        breaking: list[str] = []

        old_qp, new_qp = _param_names(old.get("query_params")), _param_names(e.get("query_params"))
        if old_qp != new_qp:
            changes.append({"change": "query_params",
                            "registry": sorted(old_qp), "capture": sorted(new_qp)})
            if old_qp - new_qp:
                breaking.append(f"query 参数消失 {sorted(old_qp - new_qp)}")

        old_body = _param_names(old.get("request_body_params"))
        new_body = _param_names(e.get("request_body_params"))
        if old_body != new_body:
            changes.append({"change": "request_body_params",
                            "registry": sorted(old_body), "capture": sorted(new_body)})
            if old_body - new_body:
                breaking.append(f"表单字段消失 {sorted(old_body - new_body)}")

        for name, old_key, new_key in (("request", "request_schema", "request_schema"),
                                       ("response", "response_schema", "response_schema")):
            sub_changes, sub_breaking = _compare_schema(name, old.get(old_key), e.get(new_key))
            changes.extend(sub_changes)
            breaking.extend(sub_breaking)

        if bool(old.get("auth_required")) != bool(e.get("auth_required")):
            changes.append({"change": "auth_required",
                            "registry": bool(old.get("auth_required")),
                            "capture": bool(e.get("auth_required"))})
            if e.get("auth_required"):
                breaking.append("现在需要鉴权（此前判定为公开接口）")

        if changes:
            item["changes"] = changes
            item["breaking"] = bool(breaking)
            item["breaking_reasons"] = breaking
            changed.append(item)
            if breaking:
                breaking_endpoints.append(item)

    unseen = [{"tool_name": e.get("tool_name"), "method": e.get("method"),
               "host": e.get("host"), "path": e.get("path"),
               "unseen_since": e.get("unseen_since")}
              for key, e in existing.items() if key not in fresh]

    return {
        "new_endpoints": new,
        "changed_endpoints": changed,
        "breaking_endpoints": breaking_endpoints,
        "unseen_endpoints": unseen,
        "deprecated_endpoints": deprecated,
        "counts": {
            "new": len(new),
            "changed": len(changed),
            "breaking": len(breaking_endpoints),
            "unseen": len(unseen),
            "deprecated": len(deprecated),
        },
    }


def diff_hosts(registry_hosts: dict[str, Any], capture_hosts: dict[str, Any]) -> list[dict[str, Any]]:
    changes = []
    for host, info in capture_hosts.items():
        old_scheme = (registry_hosts.get(host) or {}).get("scheme")
        if old_scheme and info.get("scheme") and old_scheme != info["scheme"]:
            changes.append({"host": host, "registry_scheme": old_scheme, "capture_scheme": info["scheme"]})
    return changes


def merge_registry(
    project_dir: str | Path,
    entries: list[dict[str, Any]],
    hosts: dict[str, Any],
    session_id: str,
    endpoint_keys: list[tuple[str, str, str]] | None = None,
    allow_auth_change: bool = False,
) -> dict[str, Any]:
    """Merge confirmed capture entries into the registry. Bumps registry_version.

    Safety rules:
      * locked project → refuse;
      * Authorization scheme drift → refuse unless allow_auth_change=True;
      * merge is additive: existing entries are never deleted, only marked
        unseen_since if absent from this capture; parameter changes update the
        entry but never remove old defaults (backward compatible).
    """
    directory = project_path(project_dir)
    project = load_project(directory)
    if project.get("locked"):
        return {"success": False, "error": "project_locked",
                "message": "project.json 标记为 locked，拒绝合并。解锁需人工修改 project.json。"}
    registry = load_registry(directory)

    # Hard stop on auth scheme drift.
    scheme_drift = diff_hosts(registry.get("hosts", {}), hosts)
    if scheme_drift and not allow_auth_change:
        return {"success": False, "error": "auth_scheme_changed", "auth_changes": scheme_drift,
                "message": "检测到鉴权 scheme 变化，需显式传 allow_auth_change=true 才能合并。"}

    existing = {_match_key(e): e for e in registry.get("endpoints", [])}
    version = int(registry.get("registry_version", 0)) + 1
    selected = set(endpoint_keys) if endpoint_keys else None

    added, updated, unseen_now = 0, 0, 0
    fresh_keys = {_match_key(e) for e in entries}
    for key, entry in existing.items():
        if key not in fresh_keys and entry.get("unseen_since") is None and entry.get("status") == "active":
            entry["unseen_since"] = version
            unseen_now += 1
    for key, entry in ((k, e) for k, e in {_match_key(e): e for e in entries}.items()):
        if selected is not None and key not in selected:
            continue
        old = existing.get(key)
        if old is None:
            old = dict(entry)
            old["source_sessions"] = [session_id]
            registry["endpoints"].append(old)
            added += 1
        else:
            # Additive update: new query params are added; old defaults preserved.
            merged_qp = dict(old.get("query_params") or {})
            for k, v in (entry.get("query_params") or {}).items():
                if k not in merged_qp:
                    merged_qp[k] = v
            old["query_params"] = merged_qp
            # Issue #23: 表单体字段同样只增不改（向后兼容）
            merged_body = dict(old.get("request_body_params") or {})
            for k, v in (entry.get("request_body_params") or {}).items():
                if k not in merged_body:
                    merged_body[k] = v
            old["request_body_params"] = merged_body
            if entry.get("description"):
                old["description"] = entry["description"]
            if entry.get("request_schema"):
                old["request_schema"] = entry["request_schema"]
            if entry.get("response_schema"):
                old["response_schema"] = entry["response_schema"]
            old["unseen_since"] = None
            if session_id not in old.get("source_sessions", []):
                old.setdefault("source_sessions", []).append(session_id)
            updated += 1

    # Merge host auth info (additive).
    registry_hosts = registry.setdefault("hosts", {})
    for host, info in hosts.items():
        registry_hosts.setdefault(host, {}).update(info)

    registry["registry_version"] = version
    registry["updated_at"] = _now()
    project["registry_version"] = version
    (directory / "project.json").write_text(json.dumps(project, ensure_ascii=False, indent=2), encoding="utf-8")
    save_registry(directory, registry)
    # Provenance note.
    note = {"session_id": session_id, "merged_at": _now(), "version": version,
            "added": added, "updated": updated, "marked_unseen": unseen_now}
    (directory / "captures" / f"{session_id}.json").write_text(
        json.dumps(note, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"success": True, "registry_version": version, "added": added, "updated": updated,
            "marked_unseen": unseen_now, "total_endpoints": len(registry["endpoints"])}


# --------------------------------------------------------------------------- #
# export (user-mode package: physically no write capability)
# --------------------------------------------------------------------------- #
USER_PACKAGE_FILES = ["server.py", "requirements.txt", ".env.example", "README.md",
                      "smoke_test.py", "registry.json", "project.json"]


def export_user_package(project_dir: str | Path, output_dir: str | Path) -> dict[str, Any]:
    """Copy the user-facing subset of a project. The user package keeps
    registry.json/project.json only as read-only metadata (for tool_catalog);
    it contains no code able to modify them."""
    src = project_path(project_dir)
    dst = Path(output_dir)
    dst.mkdir(parents=True, exist_ok=True)
    copied = []
    for name in USER_PACKAGE_FILES:
        source = src / name
        if source.exists():
            shutil.copy2(source, dst / name)
            copied.append(name)
    return {"success": True, "output_dir": str(dst), "files": copied,
            "note": "用户态分发包：仅含运行与诊断能力，不含任何 registry 写入/再生成代码。"}
