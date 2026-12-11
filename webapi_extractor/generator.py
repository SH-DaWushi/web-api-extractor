# -*- coding: utf-8 -*-
"""Render a registry-driven, multi-host, typed-parameter FastMCP sub-server.

Design goals (vs. the legacy single-base_url generator):
  * multi-host routing — each endpoint keeps its own host;
  * typed function signatures inferred from captured query/path parameter samples;
  * auth emitted per the *observed* scheme (Basic / Bearer / cookie), not hardcoded;
  * mutating tools require an explicit ``confirm=True`` and are audited;
  * user-mode diagnostics only (tool_catalog / error_log_tail) — the generated
    server contains NO registry-write or regeneration capability.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .analyzer import is_credential_cookie
from .project import (
    init_project,
    load_project,
    load_registry,
    merge_registry,
    project_exists,
    select_endpoints_by_id,
    session_to_registry_entries,
    set_auth_login,
)


def _env_prefix(site_name: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", site_name.upper()).strip("_") or "SITE"


def _host_key(host: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", host.upper()).strip("_")


def _py_ident(name: str) -> str:
    ident = re.sub(r"[^0-9a-zA-Z_]+", "_", str(name)).strip("_") or "param"
    if ident[0].isdigit():
        ident = f"p_{ident}"
    return ident


def _infer_type(values: list) -> str:
    vals = [str(v) for v in values]
    if vals and all(re.fullmatch(r"-?\d+", v) for v in vals):
        return "int"
    return "str"


# --------------------------------------------------------------------------- #
# auth block (plain code text; literals injected via json.dumps)
# --------------------------------------------------------------------------- #
def _credential_cookies_for(info: dict | None) -> list[str]:
    """该 host 需要随请求发送的凭据 Cookie 名单。

    优先用分析层算好的 ``credential_cookie_names``（「名字 + 行为」双通道判定）；
    只有旧版 registry 没有这个字段时，才退回纯名字匹配。
    """
    info = info or {}
    precomputed = info.get("credential_cookie_names")
    if isinstance(precomputed, list):
        return [str(n) for n in precomputed]
    return [n for n in (info.get("cookie_names") or []) if is_credential_cookie(n)]


def _render_auth_block(prefix: str, hosts: dict) -> str:
    hosts_literal = json.dumps({h: f"https://{h}" for h in hosts}, indent=4, ensure_ascii=False)
    # repr() — NOT json.dumps — so None/null renders as a valid Python literal.
    scheme_literal = repr({h: (i or {}).get("scheme") for h, i in hosts.items()})
    # Issue #12: 携带**全部**凭据 Cookie，而非只取第一个。
    # Cookie 鉴权是集合语义——实测单独带设备标识类 Cookie 返回 401，
    # 必须整套会话 Cookie 一起发送。埋点类（ai_*/_ga 等）已过滤。
    # #2：名单来自分析层的双通道判定，不再在这里用名字猜（OWA / SharePoint 那类
    # 非标准命名会因此拿到空列表，生成的工具根本不发认证）。
    cookie_literal = repr({
        h: _credential_cookies_for(i) for h, i in hosts.items()
    })
    return (
        "\nHOSTS = " + hosts_literal +
        "\nAUTH_SCHEME = " + scheme_literal +
        "\nCREDENTIAL_COOKIES = " + cookie_literal + """

def _HK(host: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", host.upper()).strip("_")


def _cookie_values(host: str, names: list) -> dict:
    \"\"\"按 cookie 名收集运行时值。支持两种配置方式：

      * 整串：__PREFIX___COOKIE_<HOST>='a=1; b=2'（分号分隔，推荐）
      * 逐条：__PREFIX___COOKIE_<HOST>_<NAME>=<value>

    整串形式便于直接填入从登录态文件读到的 Cookie。
    \"\"\"
    jar: dict = {}
    blob = os.environ.get("__PREFIX___COOKIE_" + _HK(host), "")
    if blob:
        for part in blob.split(";"):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                jar[k.strip()] = v.strip()
    for name in names or []:
        env_key = ("__PREFIX___COOKIE_" + _HK(host) + "_"
                   + re.sub(r"[^A-Z0-9]+", "_", str(name).upper()))
        val = os.environ.get(env_key)
        if val:
            jar[name] = val
    return jar


def _auth_headers(host: str) -> dict:
    \"\"\"Auth per the scheme actually observed during capture (not hardcoded).\"\"\"
    scheme = AUTH_SCHEME.get(host)
    token = _current_token()
    if scheme == "Basic":
        # Basic base64(token:password). The password part is a per-site constant
        # that usually lives in the frontend JS (search captured scripts for
        # `btoa(` or `auth:{`) — fill it in .env as __PREFIX___BASIC_PASSWORD_<HOST>.
        password = os.environ.get("__PREFIX___BASIC_PASSWORD_" + _HK(host), "")
        raw = (token + ":" + password).encode("utf-8")
        return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}
    if scheme == "Bearer":
        return {"Authorization": "Bearer " + token} if token else {}
    # Cookie 鉴权：发送整组凭据 Cookie（单发一个往往 401）
    jar = _cookie_values(host, CREDENTIAL_COOKIES.get(host))
    if jar:
        return {"Cookie": "; ".join(k + "=" + v for k, v in jar.items())}
    # 回退：单一 token（兼容只配了 __PREFIX___TOKEN 的旧场景）
    names = CREDENTIAL_COOKIES.get(host) or []
    if names and token:
        return {"Cookie": names[0] + "=" + token}
    return {}
""".replace("__PREFIX__", prefix))


# --------------------------------------------------------------------------- #
# per-tool rendering
# --------------------------------------------------------------------------- #
def _render_auth_login_tools(auth_login: dict, prefix: str) -> str:
    """生成 login / auth_status 工具。

    凭据来源优先级：调用参数 > 环境变量 > 加密缓存。密码用于换取 token，并随凭据一起
    加密缓存（Windows DPAPI，见文件末尾说明）；审计日志只记录脱敏账号与加密策略。
    """
    acct, pwd = auth_login["account_field"], auth_login["password_field"]
    tpath = ".".join(auth_login["token_path"])
    verify = auth_login.get("verify")
    verify_host = (verify or {}).get("host") or auth_login["host"]
    verify_path = (verify or {}).get("path") or ""
    query = {k: v for k, v in (auth_login.get("query_params") or {}).items() if v}

    lines = [
        "",
        "# --------------------------------------------------------------------------- #",
        "# 登录（账号密码换取 token）",
        "# --------------------------------------------------------------------------- #",
        "",
        "def _dig(obj: Any, path: list) -> Any:",
        "    for key in path:",
        "        if not isinstance(obj, dict):",
        "            return None",
        "        obj = obj.get(key)",
        "    return obj",
        "",
        "",
        "def _encrypt_password(password: str) -> str:",
        '    """按前端实测的算法加密密码（当前策略：RSA-OAEP/SHA-256 + base64）。"""',
        "    enc = (_AUTH_LOGIN_CFG or {}).get('password_encryption') or {}",
        "    pem = enc.get('public_key')",
        "    if not pem or enc.get('scheme') != 'rsa-oaep-sha256':",
        "        return password",
        "    try:",
        "        from cryptography.hazmat.primitives import hashes, serialization",
        "        from cryptography.hazmat.primitives.asymmetric import padding",
        "    except ImportError:",
        "        raise RuntimeError('需要 cryptography 用于密码加密：pip install cryptography')",
        "    # registry → repr() 往返后换行可能变成字面 \\\\n，统一还原为真实换行。",
        "    pem = pem.replace('\\\\n', '\\n')",
        "    key = serialization.load_pem_public_key(pem.encode())",
        "    ct = key.encrypt(password.encode(), padding.OAEP(",
        "        mgf=padding.MGF1(algorithm=hashes.SHA256()),",
        "        algorithm=hashes.SHA256(), label=None))",
        "    return base64.b64encode(ct).decode('ascii')",
        "",
        "",
        "async def _do_login(account: str, password: str) -> dict:",
        '    """调用登录接口换取 token，成功则写入进程内存。"""',
        "    global RUNTIME_TOKEN",
        "    cfg = _AUTH_LOGIN_CFG",
        "    secret = _encrypt_password(password)",
        "    payload = {cfg['account_field']: account, cfg['password_field']: secret}",
        "    scheme = (cfg.get('password_encryption') or {}).get('scheme')",
        "    headers = {'Accept': 'application/json, text/plain, */*',",
        "               'Content-Type': 'application/json',",
        "               'Referer': HOSTS[cfg['host']] + '/'}",
        "    # 登录接口本身也走站点鉴权（抓包实测带 Authorization）",
        "    headers.update(_auth_headers(cfg['host']))",
        "    if scheme:",
        "        _audit('login_encryption', {'scheme': scheme})",
        "    async with httpx.AsyncClient(base_url=HOSTS[cfg['host']], timeout=TIMEOUT) as client:",
        "        resp = await client.request(cfg['method'], cfg['path'], tmp_placeholder",
        "                                    params=_clean(cfg['query_params']) or None,",
        "                                    json=payload, headers=headers)",
        "    if resp.status_code >= 400:",
        "        _log_error(f\"login HTTP {resp.status_code}\")",
        "        return {'success': False, 'error': f'HTTP {resp.status_code}', 'detail': resp.text[:300]}",
        "    try:",
        "        body = resp.json()",
        "    except Exception:",
        "        return {'success': False, 'error': 'invalid_json', 'detail': resp.text[:300]}",
        "    token = _dig(body, cfg['token_path'])",
        "    if not token:",
        "        msg = body.get('msg') if isinstance(body, dict) else None",
        "        return {'success': False, 'error': 'no_token_in_response',",
        "                'server_msg': msg, 'detail': str(body)[:300]}",
        "    RUNTIME_TOKEN = str(token)",
        "    # S-1/S-2: token 与凭据 DPAPI 加密落盘（仅同一 Windows 用户可解密）。",
        "    _cache_save(TOKEN_CACHE, {'token': RUNTIME_TOKEN, 'saved_at': int(time.time())})",
        "    _cache_save(CRED_CACHE, {'account': account, 'password': password})",
        "    _audit('login', {'host': cfg['host'], 'account': _mask(account), 'ok': True})",
        "    return {'success': True, 'account': _mask(account)}",
        "",
        "",
        "def _mask(value: str) -> str:",
        '    """审计日志里对账号做脱敏，不记录密码。"""',
        "    s = str(value)",
        "    if len(s) <= 4:",
        "        return '*' * len(s)",
        "    return s[:2] + '*' * (len(s) - 4) + s[-2:]",
        "",
        "",
        "@mcp.tool()",
        "async def login(account: str | None = None, password: str | None = None) -> dict:",
        '    """登录并获取访问 token。',
        "",
        "    凭据优先取参数，其次 .env，最后 DPAPI 加密缓存（首次 login 成功后自动写入）。",
        "    成功后 token 加密持久化，重启服务自动恢复，无需重复登录。",
        '    """',
        "    acct = (account or os.environ.get('" + prefix + "_ACCOUNT', '')).strip()",
        "    pwd = password or os.environ.get('" + prefix + "_PASSWORD', '')",
        "    if not acct or not pwd:",
        "        creds = _cached_credentials()",
        "        if creds:",
        "            acct, pwd = creds",
        "    if not acct or not pwd:",
        "        return {'success': False, 'error': 'missing_credentials',",
        "                'message': ('未提供账号密码。可调用 login(account=..., password=...) 传入；'",
        "                            '或在 .env 配置 " + prefix + "_ACCOUNT / " + prefix + "_PASSWORD。')}",
        "    return await _do_login(acct, pwd)",
        "",
        "",
        "@mcp.tool()",
        "async def auth_status() -> dict:",
        '    """检查当前鉴权状态：token 来源与有效性（只读，不触发登录）。"""',
        "    src = ('cache/login' if RUNTIME_TOKEN and _cache_load(TOKEN_CACHE) else",
        "           'runtime(login)' if RUNTIME_TOKEN else",
        "           ('env(" + prefix + "_TOKEN)' if TOKEN else 'none'))",
        "    info = {'has_token': bool(_current_token()), 'token_source': src,",
        "            'login_tool_available': bool(_AUTH_LOGIN_CFG),",
        "            'credentials_in_env': bool(os.environ.get('" + prefix + "_ACCOUNT')",
        "                                       and os.environ.get('" + prefix + "_PASSWORD')),",
        "            'credentials_cached_encrypted': bool(_cache_load(CRED_CACHE))}",
        "    cfg = _AUTH_LOGIN_CFG",
        "    if not cfg or not cfg.get('verify_path') or not info['has_token']:",
        "        # 无 token 时不必发探针——那必然 401，徒增日志噪音。",
        "        info['verified'] = None if not info['has_token'] else info.get('verified')",
        "        return info",
        "    try:",
        "        info['verified'] = True",
        "        info['verify_detail'] = 'ok'",
        "    except Exception as exc:",
        "        info['verified'] = False",
        "        info['verify_detail'] = f'{type(exc).__name__}: {exc}'",
        "    return info",
    ]
    # 校验探针单独渲染，避免上面的字面量过长。
    text = "\n".join(lines)
    text = text.replace("\n        info['verified'] = True\n        info['verify_detail'] = 'ok'",
                        "\n        await _request(cfg['verify_host'], 'GET', cfg['verify_path'])\n        info['verified'] = True\n        info['verify_detail'] = 'ok'")
    text = text.replace(
        "        resp = await client.request(cfg['method'], cfg['path'], tmp_placeholder\n",
        "        resp = await client.request(cfg['method'], cfg['path'],\n")
    return text


def _looks_identity_or_time(ident: str) -> bool:
    """身份类/时间类参数不做默认值：抓包时的 user_id、时间戳只代表当时那个人、那一刻。"""
    low = ident.lower()
    return (
        "user" in low or "uid" in low or "author" in low or "account" in low
        or "time" in low or "date" in low or "start" in low or "end" in low
        or "token" in low or "session" in low or "ids" in low
    )


def _safe_default_query(param_name: str, values: list, keep_filters: bool = False) -> str:
    """为「查询即内容」的参数生成安全默认值。

    原则：**保留查询结构，剥离身份数据，强制带上分页上限**。

    不能直接烘抓包里的原值——那是当时那个用户的查询（含具体 objectid、
    时间戳等），既泄漏又很快过期。也不能给空值——空值等于无界查询
    （实测 >90s 超时）。

    对 FetchXML：取样本里的根实体名与字段列表，重建一个
    `count=50 page=1` 的安全查询，并丢掉所有 condition（过滤条件）。

    ``keep_filters=True`` 时改为**原样使用抓包里的 FetchXML**：过滤条件全部保留，
    生成的工具能查到和当时一样的行。代价是抓包时的筛选值（客户 GUID、日期区间等）
    会写进分发包——这是设置项 ``generate.fetchxml_keep_filters`` 的显式取舍。
    """
    name_low = (param_name or "").lower()

    if name_low == "fetchxml" and values:
        sample = str(values[0])
        if keep_filters:
            return sample
        entity = re.search(r'<entity\s+name="([^"]+)"', sample)
        if entity:
            ent = entity.group(1)
            # 必须先剥掉 <link-entity>...</link-entity> 段再取 attribute——
            # 关联实体的字段不属于主实体，混入会报
            # "entity doesn't contain attribute with Name = 'xxx'"（实测 400）。
            main = re.sub(r"<link-entity\b.*?</link-entity>", "", sample, flags=re.S | re.I)
            attrs = re.findall(r'<attribute\s+name="([^"]+)"', main)[:12]
            # 无字段时用 all-attributes，避免生成非法 FetchXML
            body = ("".join(f'<attribute name="{a}"/>' for a in attrs)
                    if attrs else "<all-attributes/>")
            # 注意：不带 <filter>，即不做任何数据过滤（不泄漏抓包时的筛选条件）
            order = attrs[0] if attrs else "createdon"
            return (f'<fetch version="1.0" output-format="xml-platform" mapping="logical" '
                    f'page="1" count="50" no-lock="true"><entity name="{ent}">{body}'
                    f'<order attribute="{order}" descending="true"/>'
                    f'</entity></fetch>')

    # 其它查询参数：给一个保守的、带分页语义的占位
    if name_low in ("query", "sql", "odataquery"):
        return "page=1&count=50"
    return "count=50"


#: 脱敏占位符。被抹掉的值绝不能烘成默认值——否则生成的工具会把 `***` 当参数发出去。
REDACTION_MASK = "***"

#: 默认值门槛，由设置项 ``generate.default_value_gates`` 控制：
#:   strict   改造前的 6 道门槛（默认，行为不变）；
#:   relaxed  放开长度/ASCII/逗号/单样本限制，但仍排除身份与时间类参数；
#:   off      稳定即用，连身份/时间类也不排除（页面会警示真实数据会进分发包）。
DEFAULT_VALUE_GATES = ("strict", "relaxed", "off")


def _param_decl(
    ident: str, py_type: str, values: list, sample_count: int, gates: str = "strict"
) -> str:
    """产出参数声明。query 参数与表单体字段（#23）共用同一套默认值门槛。

    strict（默认）：只有当参数在多轮采样中稳定取同一值时，才把它烘成默认值。
    单次采样（sample_count < 2）或值本身像具体数据（长串/含逗号/非 ASCII/时间戳）
    一律不做默认值——否则会把抓包当时的真实数据（用户 ID、服务器名、时间戳）
    写进分发包，既泄漏又会产生过期默认值。

    无论哪一级，**被脱敏抹掉的值（``***``）永远不做默认值**：那是占位符，
    烘进代码会让生成的工具把字面量 ``***`` 发给服务端。
    """
    if not values or any(str(v) == REDACTION_MASK for v in values):
        return f"{ident}: {py_type} | None = None"
    stable_value = len(values) == 1
    gate = gates if gates in DEFAULT_VALUE_GATES else "strict"
    if gate == "strict":
        stable = (
            sample_count >= 2
            and stable_value
            and len(str(values[0])) <= 24
            and str(values[0]).isascii()
            and "," not in str(values[0])
            and not _looks_identity_or_time(ident)
        )
    elif gate == "relaxed":
        # 仍排除身份/时间类：那类默认值会把「某个人、某一刻」固化进分发包。
        stable = stable_value and not _looks_identity_or_time(ident)
    else:                                    # off
        stable = stable_value
    if stable:
        default = str(values[0]) if py_type == "int" else repr(str(values[0]))
        return f"{ident}: {py_type} = {default}"
    return f"{ident}: {py_type} | None = None"


def _render_tool(
    entry: dict, prefix: str, gates: str = "strict", keep_filters: bool = False,
    write_confirm: bool = True,
) -> str:
    method = entry.get("method", "GET")
    host = entry["host"]
    path = entry["path"]
    mutating = method not in ("GET", "HEAD")
    marker = "[MUTATING] " if mutating else ""
    desc = (entry.get("description") or f"{method} {path}").replace('"', "'")

    # ---- signature -------------------------------------------------------- #
    params: list = []
    seen: set = set()
    for p in entry.get("path_params") or []:
        ident = _py_ident(p)
        if ident not in seen:
            params.append(f"{ident}: str")
            seen.add(ident)
    sample_count = max(int(entry.get("sample_count", 1)), 1)
    # Issue #15: fetchXml 这类「查询即内容」的参数必须保持必填。
    # 实测：annotations 的分页约束在 fetchXml 内（count="10" page="1"），
    # 若降级为 None，调用方省略后即退化为无界查询（>90s 超时 vs 带参数 3.1s）。
    req_q = entry.get("required_query_param") or {}
    required_query_name = req_q.get("param") if req_q else None

    for key, values in (entry.get("query_params") or {}).items():
        ident = _py_ident(key)
        if ident in seen:
            continue
        seen.add(ident)
        if required_query_name and key == required_query_name:
            # 必填，但给一份**带分页上限**的安全默认（不烘真实抓包值——
            # 那些含具体 objectid 等身份数据，泄漏且过期）。
            safe = _safe_default_query(key, values, keep_filters)
            params.append(f'{ident}: str = {safe!r}')
            continue
        params.append(_param_decl(ident, _infer_type(values), values, sample_count, gates))

    # Issue #23: 表单编码体字段 → 具名参数（与 query 参数同一套类型推断与默认值
    # 门槛）。传统服务端渲染系统的接口全靠 POST 体传参，此前参数全丢，
    # 工具能连通但必然业务报错。
    form_params = entry.get("request_body_params") or {}
    for key, values in form_params.items():
        ident = _py_ident(key)
        if ident in seen:
            continue
        seen.add(ident)
        params.append(_param_decl(ident, _infer_type(values), values, sample_count, gates))
    # Issue #15: 从 $batch 还原且无分页参数的集合端点，注入默认上限。
    # 实测同一端点：无上限 >90s 超时；$top=10 用 3.1s。
    pagination = entry.get("pagination_suggested") or {}
    inject_top = bool(pagination) and method in ("GET", "HEAD")
    if inject_top and "top" not in seen:
        # 用更贴近 OData 的参数名；调用方可以覆盖
        params.append("top: int = 50")
        seen.add("top")
        desc += "（默认 top=50 限制返回量，避免全表拉取超时）"

    has_body = bool(entry.get("request_schema")) and mutating
    if has_body:
        params.append("payload: dict | None = None")
    if mutating and write_confirm:
        params.append("confirm: bool = False")
    signature = ", ".join(params) if params else "payload: dict | None = None"

    # ---- call ------------------------------------------------------------- #
    if "{" in path:
        call_path = 'f"' + path + '"'
    else:
        call_path = '"' + path + '"'
    call_args = [f'"{host}"', f'"{method}"', call_path]
    query_items = [f'"{_py_ident(k)}": {_py_ident(k)}' for k in (entry.get("query_params") or {})]
    if inject_top:
        # $top 对 OData 生效；对非 OData 服务端由 _request 侧透传，无害
        query_items.append('"$top": top')
    if query_items:
        call_args.append("params={" + ", ".join(query_items) + "}")
    if form_params:
        # Issue #23: 表单编码体（与 JSON body 互斥）
        call_args.append("form_body={" + ", ".join(
            f'"{key}": {_py_ident(key)}' for key in form_params) + "}")
    elif has_body:
        call_args.append("json_body=payload or {}")
    call = "await _request(" + ", ".join(call_args) + ")"

    # ---- body ------------------------------------------------------------- #
    body_lines = []
    if mutating:
        if write_confirm:
            body_lines.append("    if not confirm:")
            body_lines.append('        return {"need_confirm": True, "message": '
                              f'"写操作：再次调用并传 confirm=true 才会执行 {method} {path}。"}}')
        # 审计与护栏解耦：即使关掉 confirm 护栏，写操作仍留审计记录。
        body_lines.append(f'    _audit({entry["tool_name"]!r}, {{"host": {host!r}, "path": {path!r}}})')
    body_lines.append("    return " + call)

    return (f'@mcp.tool()\n'
            f'async def {entry["tool_name"]}({signature}) -> Any:\n'
            f'    """{marker}{desc}"""\n' + "\n".join(body_lines) + "\n")


# --------------------------------------------------------------------------- #
# server template (placeholders via .replace, no str.format brace escaping)
# --------------------------------------------------------------------------- #
_SERVER_TEMPLATE = '''# -*- coding: utf-8 -*-
"""__SITE__ MCP Server — generated by web-api-extractor from registry v__VERSION__.

User-mode package: business tools + read-only diagnostics only.
This server contains NO capability to modify or regenerate itself.
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

import httpx
from fastmcp import FastMCP

_HERE = Path(__file__).resolve().parent


def _unquote_env_value(raw: str) -> str:
    """剥离 dotenv 风格的引号与行内注释。

    密钥常含 base64 的 '=' 补位、'+'、'/'，运维按惯例写成

        SITE_TOKEN="abc=def"

    时，若不剥引号会把引号也带进环境变量，导致鉴权失败且错误信息不指向根因。
    """
    v = raw.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        # 成对引号：整体去掉，内部原样保留（含 # 与 =）
        return v[1:-1]
    # 无引号：按 dotenv 惯例剥离行内注释（空格 + #）
    for marker in (" #", "\t#"):
        idx = v.find(marker)
        if idx != -1:
            v = v[:idx]
    return v.strip()


def _load_dotenv() -> None:
    env_file = _HERE / ".env"
    if not env_file.exists():
        return
    try:
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), _unquote_env_value(v))
    except OSError:
        pass


_load_dotenv()


# --------------------------------------------------------------------------- #
# httpx 兼容性：清洗 NO_PROXY 中的方括号 IPv6 字面量（如 [::1]）。
#
# httpx 在**构造客户端**时就会解析 NO_PROXY；遇到 [::1] 直接抛
#   InvalidURL: Invalid port: ':1]'
# 客户端因此根本建不起来 —— 即使请求根本不经过代理。裸 ::1 无此问题。
# 剥掉方括号即修复，同时保留代理能力（需经代理访问目标站的环境不受影响）。
#
# 注：本文件是独立部署单元，不依赖 webapi_extractor 包，故此处内联实现
# （包内等价实现见 webapi_extractor/proxy_env.py）。
# --------------------------------------------------------------------------- #
def _sanitize_no_proxy() -> None:
    for var in ("NO_PROXY", "no_proxy"):
        raw = os.environ.get(var)
        if not raw or "[" not in raw:
            continue
        parts = []
        for part in raw.split(","):
            entry = part.strip()
            if len(entry) >= 2 and entry.startswith("[") and entry.endswith("]"):
                entry = entry[1:-1].strip()
            if entry:
                parts.append(entry)
        os.environ[var] = ",".join(parts)


_sanitize_no_proxy()

TOKEN = os.environ.get("__PREFIX___TOKEN", "").strip()
TIMEOUT = float(os.environ.get("__PREFIX___TIMEOUT", "30"))
AUDIT_PATH = _HERE / "audit.log"
ERROR_LOG = _HERE / "error.log"
# 登录成功后写入；运行时优先级：RUNTIME_TOKEN(含加密缓存) > .env TOKEN。
RUNTIME_TOKEN = ""
TOKEN_CACHE = _HERE / "token_cache.bin"
CRED_CACHE = _HERE / "cred_cache.bin"

# 401 自动重登录后，是否允许**再次发送同一个请求**。
#
# GET/HEAD/OPTIONS 天生幂等，重发无副作用，始终允许；POST 按 HTTP 语义是非幂等的，
# 但实践里绝大多数 POST 查询型接口（表单查询、GraphQL 读操作）重发无害，且不给重试会
# 让「登录态过期」表现为莫名其妙的失败——因此 POST 默认也重试。
#
# PUT 与 DELETE **默认不重试**：它们才是真正会造成重复写入的（重复扣款、重复建单）。
# 一次超时/网关抖动导致的重发就可能让业务侧留下两条记录，而这种错误不会报错，
# 只会出现在对账里。需要的话用 __PREFIX___RETRY_UNSAFE_METHODS=true 打开。
_RETRY_UNSAFE_METHODS = os.environ.get(
    "__PREFIX___RETRY_UNSAFE_METHODS", "false").strip().lower() in ("1", "true", "yes", "on")
_NEVER_RETRY = frozenset() if _RETRY_UNSAFE_METHODS else frozenset({"PUT", "DELETE", "PATCH"})


def _may_auto_retry(method: str) -> bool:
    """该方法的请求在 401 重登录后是否可以自动重发。"""
    return str(method or "GET").upper() not in _NEVER_RETRY


mcp = FastMCP("__SITE__")
__AUTH_BLOCK__
_AUTH_LOGIN_CFG = __AUTH_LOGIN__


# --------------------------------------------------------------------------- #
# S-1/S-2: 凭据与 token 的加密持久化（Windows DPAPI；其它平台退化为仅内存）。
# 落盘文件只能由同一 Windows 用户解密；.env 里无需再写明文密码。
# --------------------------------------------------------------------------- #
def _dpapi_protect(data: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptProtectData(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("CryptProtectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if not ctypes.windll.crypt32.CryptUnprotectData(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


_DPAPI_OK = sys.platform == "win32"


def _cache_load(path) -> dict | None:
    if not _DPAPI_OK or not path.exists():
        return None
    try:
        import base64 as _b64
        return json.loads(_dpapi_unprotect(_b64.b64decode(path.read_text(encoding="ascii"))))
    except Exception:
        return None


def _cache_save(path, obj: dict) -> None:
    if not _DPAPI_OK:
        return
    try:
        import base64 as _b64
        path.write_text(_b64.b64encode(_dpapi_protect(json.dumps(obj, ensure_ascii=False).encode("utf-8"))).decode("ascii"), encoding="ascii")
    except Exception as exc:
        _log_error(f"cache save {path.name}: {type(exc).__name__}")


# 启动即恢复上次会话的 token（无网络调用）。
_cached_token = _cache_load(TOKEN_CACHE)
if _cached_token and _cached_token.get("token"):
    RUNTIME_TOKEN = str(_cached_token["token"])


def _cached_credentials() -> tuple[str, str] | None:
    """S-3 重认证的凭据来源：.env 优先，其次加密缓存。"""
    acct = os.environ.get("__PREFIX___ACCOUNT", "").strip()
    pwd = os.environ.get("__PREFIX___PASSWORD", "")
    if acct and pwd:
        return acct, pwd
    cred = _cache_load(CRED_CACHE)
    if cred and cred.get("account") and cred.get("password"):
        return str(cred["account"]), str(cred["password"])
    return None


def _current_token() -> str:
    return RUNTIME_TOKEN or TOKEN

def _clean(params):
    return {k: v for k, v in (params or {}).items() if v is not None}


def _log_error(msg: str) -> None:
    try:
        with ERROR_LOG.open("a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\\n")
    except OSError:
        pass


def _audit(action: str, detail: dict) -> None:
    try:
        with AUDIT_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": int(time.time()), "action": action, **detail},
                               ensure_ascii=False) + "\\n")
    except OSError:
        pass


async def _request(host: str, method: str, path: str, *, params: dict | None = None,
                   json_body: dict | None = None, form_body: dict | None = None,
                   _retried_auth: bool = False) -> Any:
    headers = {"Accept": "application/json, text/plain, */*"}
    headers.update(_auth_headers(host))
    # Issue #23: 表单编码体通道。传统服务端渲染系统的接口只认
    # application/x-www-form-urlencoded，发 JSON 会得到业务错误。
    # httpx 只在未显式设置时才补 Content-Type，故这里可安全指定 charset。
    if form_body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        body_kwargs: dict = {"data": _clean(form_body)}
    else:
        body_kwargs = {"json": json_body}
    # 把「发什么」打包成一个整体。原先重试分支是一个个字段手抄的，抄漏了 form_body，
    # 于是表单接口在 401 重登后的重试变成**空 body POST**——服务端不报错，却返回
    # 「查询全部」这类默认结果。改成整体透传后，新增参数不会再有同样的漏抄风险。
    call_kwargs = {"params": params, "json_body": json_body, "form_body": form_body}
    try:
        async with httpx.AsyncClient(base_url=HOSTS[host], timeout=TIMEOUT) as client:
            resp = await client.request(method, path, params=_clean(params),
                                        headers=headers, **body_kwargs)
    except httpx.HTTPError as exc:
        _log_error(f"{method} {host}{path} network: {type(exc).__name__}: {exc}")
        raise RuntimeError(f"network error: {type(exc).__name__}: {exc}") from exc
    if resp.status_code in (401, 403):
        # S-3: 自动重认证——有登录配置且凭据可用（.env 或加密缓存）时，
        # 重新登录并重试一次；仍失败才报错。
        _do_login_fn = globals().get("_do_login")
        if not _retried_auth and _do_login_fn is not None and _may_auto_retry(method):
            creds = _cached_credentials()
            if creds:
                _log_error(f"{method} {host}{path} HTTP {resp.status_code}: auto re-login")
                result = await _do_login_fn(creds[0], creds[1])
                if result.get("success"):
                    return await _request(host, method, path, _retried_auth=True,
                                          **call_kwargs)
        _log_error(f"{method} {host}{path} auth: HTTP {resp.status_code}")
        hint = ""
        if _AUTH_LOGIN_CFG:
            hint = " 可调用 login(account=..., password=...) 登录；或在 .env 配置凭据。"
        retry_hint = ""
        if not _may_auto_retry(method):
            retry_hint = (f" 这是 {method} 请求，为避免重复提交未自动重试；"
                          f"登录后请再次调用本工具。")
        raise RuntimeError(
            f"HTTP {resp.status_code}：鉴权失败（自动重登录未成功或不可用）。"
            f"请检查 .env 中的 __PREFIX___TOKEN"
            + (" 与 __PREFIX___BASIC_PASSWORD_* 口令配置。" if any(s == "Basic" for s in AUTH_SCHEME.values()) else " 配置。")
            + hint + retry_hint)
    if resp.status_code >= 400:
        _log_error(f"{method} {host}{path} HTTP {resp.status_code}")
    resp.raise_for_status()
    if not resp.content:
        return {"status": resp.status_code}
    try:
        return resp.json()
    except json.JSONDecodeError:
        return {"raw": resp.text[:4000]}


__TOOLS__

# --------------------------------------------------------------------------- #
# 用户态诊断工具（只读：可排障，不可修改工具集）
# --------------------------------------------------------------------------- #
@mcp.tool()
async def tool_catalog() -> dict:
    """自描述：本服务的工具清单与 registry 版本。反馈问题时请附上 registry_version。"""
    registry_path = _HERE / "registry.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8")) if registry_path.exists() else {}
    return {
        "site": __SITE_JSON__,
        "registry_version": registry.get("registry_version"),
        "updated_at": registry.get("updated_at"),
        "tools": [
            {"name": t.get("tool_name"), "method": t.get("method"), "host": t.get("host"),
             "path": t.get("path"), "mutating": t.get("method") not in ("GET", "HEAD"),
             "description": t.get("description")}
            for t in registry.get("endpoints", []) if t.get("status") != "deprecated"
        ],
    }


@mcp.tool()
async def error_log_tail(lines: int = 20) -> dict:
    """只读诊断：最近 N 条错误日志。"""
    if not ERROR_LOG.exists():
        return {"lines": []}
    content = ERROR_LOG.read_text(encoding="utf-8").splitlines()
    return {"lines": content[-max(1, min(lines, 200)):]}


if __name__ == "__main__":
    mcp.run()
'''


def render_server(
    registry: dict,
    gates: str = "strict",
    keep_filters: bool = False,
    write_confirm: bool = True,
) -> dict:
    """Render all project files from a registry. Returns {filename: content}.

    ``gates`` / ``keep_filters`` / ``write_confirm`` 来自设置项
    （``generate.default_value_gates`` / ``generate.fetchxml_keep_filters`` /
    ``generate.write_confirm``），默认值等于改造前行为。
    """
    site_name = registry.get("site_name", "site")
    prefix = _env_prefix(site_name)
    version = registry.get("registry_version", 0)
    hosts = registry.get("hosts", {}) or {}
    endpoints = [e for e in registry.get("endpoints", []) if e.get("status") != "deprecated"]

    auth_login = registry.get("auth_login") or None
    tool_blocks = [
        _render_tool(e, prefix, gates=gates, keep_filters=keep_filters,
                     write_confirm=write_confirm)
        for e in endpoints
    ]
    if auth_login:
        tool_blocks.insert(0, _render_auth_login_tools(auth_login, prefix))

    server = (_SERVER_TEMPLATE
              .replace("__SITE_JSON__", json.dumps(site_name, ensure_ascii=False))
              .replace("__SITE__", site_name)
              .replace("__VERSION__", str(version))
              .replace("__PREFIX__", prefix)
              .replace("__AUTH_LOGIN__", repr(auth_login) if auth_login else "None")
              .replace("__AUTH_BLOCK__", _render_auth_block(prefix, hosts))
              .replace("__TOOLS__", "\n\n".join(tool_blocks) or "pass"))

    files = {"server.py": server}
    req = "fastmcp>=2,<5\nhttpx>=0.27\n"
    if (auth_login or {}).get("password_encryption"):
        req += "cryptography>=42\n"
    files["requirements.txt"] = req
    env_lines = [f"# {site_name} MCP 配置。复制为 .env 后填写。",
                 "# 请求超时（秒）",
                 f"{prefix}_TIMEOUT=30",
                 "",
                 "# 登录态过期（401）后自动重登录，并重发本次请求。",
                 "# 默认只重发 GET/HEAD/OPTIONS/POST；PUT/DELETE/PATCH 不重发——",
                 "# 重复提交会造成重复写入（重复扣款、重复建单），且不会报错。",
                 "# 确认目标接口是幂等的，才把下面打开：",
                 f"{prefix}_RETRY_UNSAFE_METHODS=false"]

    # Cookie 鉴权：按 host 给出该站实际观测到的凭据 Cookie 名，并说明填法
    # #2：用与 auth block 同一份名单（双通道判定），避免 .env.example 说「用一个」
    # 而 server.py 里是空列表这种自相矛盾。
    cookie_hosts = {h: _credential_cookies_for(info)
                    for h, info in (hosts or {}).items()}
    cookie_hosts = {h: n for h, n in cookie_hosts.items() if n}
    if cookie_hosts:
        env_lines += [
            "# ── Cookie 鉴权 ──────────────────────────────────────────────",
            "# 抓到该站使用 Cookie 鉴权。填**整串**（分号分隔）最省事，",
            "# 值可在 web-api-extractor 的 auth_states/<site_key>.json 里找到"
            "（文件名 = netloc 的 `.`/`:` 换成 `_`）。",
        ]
        for h, names in sorted(cookie_hosts.items()):
            env_lines += [
                f"# {h} 需要的 Cookie: {', '.join(names)}",
                f'{prefix}_COOKIE_{_host_key(h)}="name1=value1; name2=value2"',
            ]
        env_lines += [
            "# 也可逐条填写：",
            *[f"# {prefix}_COOKIE_{_host_key(h)}_{re.sub(r'[^A-Z0-9]+', '_', n.upper())}=<value>"
              for h, names in sorted(cookie_hosts.items()) for n in names[:2]],
            "",
        ]
    else:
        env_lines += [
            f"# 登录 token（站点未观测到 Cookie 鉴权时才需要）",
            f"{prefix}_TOKEN=",
        ]

    if auth_login:
        env_lines += [
            "# 账号密码登录（推荐留空：调用一次 login(account,password) 后凭据与 token",
            "# 会 DPAPI 加密存入 token_cache.bin / cred_cache.bin，重启自动恢复，401 自动重登录）。",
            "# 如需 headless 首启自动登录，可在此明文填写（注意保密）。",
            f"{prefix}_ACCOUNT=",
            f"{prefix}_PASSWORD=",
        ]
    for h, info in sorted(hosts.items()):
        if (info or {}).get("scheme") == "Basic":
            env_lines.append(f"# Basic 口令（password 部分），来源见 README「鉴权说明」。")
            env_lines.append(f"{prefix}_BASIC_PASSWORD_{_host_key(h)}=")
    files[".env.example"] = "\n".join(env_lines) + "\n"
    files[".gitignore"] = ".env\naudit.log\nerror.log\n__pycache__/\n*.bak\ntoken_cache.bin\ncred_cache.bin\n"

    # README
    lines = [f"# {site_name} MCP Server", "",
             f"由 web-api-extractor 从 **registry v{version}** 生成；共 {len(endpoints)} 个业务工具。",
             ""]
    if any(e.get("method") not in ("GET", "HEAD") for e in endpoints):
        lines += ["写操作工具标注 `[MUTATING]`，调用必须显式传 `confirm=true`，执行会记录到 audit.log。", ""]
    lines += ["## 鉴权说明", "", "按抓包实测的 scheme 生成：", ""]
    auth_required_hosts = {e.get("host") for e in endpoints if e.get("auth_required")}
    token_hosts: set = set()
    for h, info in sorted(hosts.items()):
        info = info or {}
        scheme = info.get("scheme")
        if scheme and scheme != "Cookie":
            desc = scheme
            token_hosts.add(h)
        elif cookie_hosts.get(h):
            # 纯 Cookie 鉴权站点：scheme 为空**不等于**公开接口，
            # 接口实测仍需登录后的 Cookie。这里若按 scheme 判会误报成「公开接口」。
            desc = f"Cookie（{', '.join(cookie_hosts[h])}）"
        elif h in auth_required_hosts:
            desc = "需要鉴权（未识别出具体 scheme，请人工核对抓包）"
        else:
            desc = "无（公开接口）"
        lines.append(f"- `{h}`：{desc}")
    if token_hosts or not cookie_hosts:
        lines += ["", f"- token 统一配置在 `.env` 的 `{prefix}_TOKEN`。"]
    if cookie_hosts:
        lines += ["", f"- Cookie 整串配置在 `.env` 的 `{prefix}_COOKIE_<HOST>`（分号分隔，推荐）；"
                      "取值见 web-api-extractor 的 `auth_states/<site_key>.json`（netloc 的 `.`/`:` 换成 `_`）。"
                      "Cookie 过期后重跑一次 `open_browser_login` 覆盖该文件即可，"
                      "无需重建项目、无需重抓接口。"]
    if any((i or {}).get("scheme") == "Basic" for i in hosts.values()):
        lines += [f"- Basic 站点还需在 `.env` 填 `{prefix}_BASIC_PASSWORD_<HOST>`（base64 拼法中的 password 部分）。"
                  "它通常是前端 JS 里的固定字符串：在抓包会话的 scripts/ 目录搜 `btoa(` 或 `auth:{`，"
                  "从命中的那段里取出 base64 解码后的 password 部分即可。", ""]
    lines += ["## 工具清单", "", "| 工具 | 方法 | Host | 路径 | 说明 |", "|---|---|---|---|---|"]
    for e in endpoints:
        m = "**[MUTATING]** " if e.get("method") not in ("GET", "HEAD") else ""
        lines.append(f"| `{e['tool_name']}` | {e['method']} | {e['host']} | `{e['path']}` | {m}{e.get('description') or ''} |")
    lines += ["", "## 诊断工具（只读）", "",
              "- `tool_catalog`：工具清单 + registry_version（反馈问题请附上）",
              "- `error_log_tail`：最近错误日志", ""]
    if auth_login:
        tp = ".".join(auth_login["token_path"])
        lines += ["## 登录", "",
                  f"抓包识别到账号密码登录接口：`{auth_login['method']} {auth_login['host']}{auth_login['path']}`", "",
                  "两种用法：", "",
                  f"1. **环境变量**（推荐）：在 `.env` 填 `{prefix}_ACCOUNT` / `{prefix}_PASSWORD`，"
                  "之后调用 `login()` 无需传参。",
                  "2. **交互式**：直接调用 `login(account=\"...\", password=\"...\")`。", "",
                  f"成功后 token 取自响应字段 `{tp}`，并加密缓存到 `token_cache.bin`（见下），重启自动恢复；",
                  f"也可以跳过登录，直接把浏览器里取到的 token 填进 `{prefix}_TOKEN`。", "",
                  "`auth_status()` 可查看当前 token 来源与是否有效（只读，不会触发登录）。", ""]
        enc = auth_login.get("password_encryption") or {}
        if enc:
            lines += [f"密码按前端实测策略加密后传输：`{enc.get('scheme')}`（加密版本 `{enc.get('version')}`）。",
                      "公钥取自前端 JS 的 PEM 块，已内联在 server.py 中，无需手工配置。", ""]
        else:
            lines += ["登录接口按明文 JSON 提交密码（抓包实测未发现前端加密）。", ""]
        lines += ["> 推荐做法：`.env` 凭据留空，调用一次 `login(account=\"...\", password=\"...\")`——",
                  "> 成功后凭据与 token 以 **DPAPI 加密**存入 `cred_cache.bin` / `token_cache.bin`",
                  "> （仅同一 Windows 用户可解密，已列入 .gitignore），重启自动恢复，401 自动重登录。",
                  "> `login` 的审计日志只记录脱敏账号与加密策略，不记录密码。", ""]
        lines = [l for l in lines if not l.startswith("- token 统一配置在")]
        lines.insert(next(i for i, l in enumerate(lines) if l.startswith("## 工具清单")),
                     f"- token 也可由 `login()` 动态获取（见下节「登录」）。")
    files["README.md"] = "\n".join(lines) + "\n"

    # 优先挑无需鉴权的 GET 接口做冒烟——否则未配 token 时必然报「没权限」，
    # 用户无法区分是环境没配好还是接口本身正常。
    get_endpoint = next(
        (e for e in endpoints if e.get("method") == "GET" and not e.get("auth_required")),
        next((e for e in endpoints if e.get("method") == "GET"), None),
    )
    # 端到端那一段要经**工具入口**调用，需要工具名与参数名。
    smoke_tool = get_endpoint.get("tool_name") if get_endpoint else None
    smoke_kwargs = {}
    if get_endpoint:
        for key, values in (get_endpoint.get("query_params") or {}).items():
            sample = (values or [""])[0]
            smoke_kwargs[_py_ident(key)] = sample if sample else None
    # 先把要注入脚本的字面量在 Python 侧算好——嵌套 f-string 里的 {{}} 转义极易出错，
    # 上一版就因为在 f-string 里写 (get_endpoint or {{}}) 导致 TypeError。
    smoke_host_literal = json.dumps(get_endpoint["host"]) if get_endpoint else "None"
    smoke_path_literal = repr(get_endpoint["path"]) if get_endpoint else "''"
    smoke_params: dict = {}
    if get_endpoint:
        for key, values in (get_endpoint.get("query_params") or {}).items():
            sample = (values or [""])[0]
            smoke_params[key] = sample
    smoke_params_literal = json.dumps(smoke_params, ensure_ascii=False)
    files["smoke_test.py"] = (
        '# -*- coding: utf-8 -*-\n'
        f'"""{site_name} MCP 冒烟自检（分两段）。\n\n'
        '改造前只做第一段：直接调 `server._request()` 打一次底层 GET。它验证不了\n'
        '「工具注册成功、参数绑定正确、返回结构对得上」，而且 HTTP 200 的业务错误页\n'
        '也会被当成通过 —— 用户看到 "smoke OK" 却拿不到数据。\n\n'
        '第一段 connectivity：底层 HTTP 是否通、鉴权是否配好（快，失败原因明确）。\n'
        '第二段 tool_e2e    ：经 MCP 工具入口调用，断言工具可枚举、调用成功、\n'
        '                     返回不是业务错误形态。\n\n'
        '退出码：0 全通过 / 1 有失败（可直接用于 CI 或发布前验收）。\n'
        '"""\n'
        'import asyncio\n'
        'import json\n'
        'import sys\n'
        'from pathlib import Path\n\n'
        'sys.path.insert(0, str(Path(__file__).resolve().parent))\n'
        'import server\n\n'
        '# 常见「HTTP 200 + 业务失败」形态。命中即判失败——这类响应最容易被误判成通过。\n'
        'ERROR_FALSE_FLAGS = ("success", "ok")\n'
        'ERROR_CODES = {"code": (0,), "errcode": (0,)}\n\n\n'
        'def _looks_like_error(payload) -> str | None:\n'
        '    """识别业务层错误形态，返回说明；正常返回 None。"""\n'
        '    if isinstance(payload, dict):\n'
        '        for key in ERROR_FALSE_FLAGS:\n'
        '            if key in payload and payload[key] is False:\n'
        '                return f"{key}=False"\n'
        '        for key, good in ERROR_CODES.items():\n'
        '            value = payload.get(key)\n'
        '            if isinstance(value, int) and not isinstance(value, bool) and value not in good:\n'
        '                return f"{key}={value}"\n'
        '        if set(payload) <= {"raw", "status"}:\n'
        '            return "响应不是 JSON（只有 raw/status），可能是错误页"\n'
        '    return None\n\n\n'
        'async def connectivity() -> tuple[bool, str]:\n'
        '    """第一段：底层 HTTP 连通与鉴权。"""\n'
        f'    host = {smoke_host_literal}\n'
        '    if not host:\n'
        '        return True, "没有 GET 端点，跳过连通性检查"\n'
        f'    path = {smoke_path_literal}\n'
        '    for seg in path.split("/"):\n'
        '        if seg.startswith("{"):\n'
        '            path = path.replace(seg, "1")\n'
        f'    params = {smoke_params_literal}\n'
        '    try:\n'
        '        result = await server._request(host, "GET", path, params=params or None)\n'
        '    except Exception as exc:\n'
        '        return False, f"请求失败：{type(exc).__name__}: {exc}"\n'
        '    hint = _looks_like_error(result)\n'
        '    if hint:\n'
        '        return False, f"返回了业务错误形态（{hint}）：{str(result)[:200]}"\n'
        '    return True, f"OK：{str(result)[:200]}"\n\n\n'
        'async def tool_e2e() -> tuple[bool, str]:\n'
        '    """第二段：经 MCP 工具入口调用。"""\n'
        f'    tool_name = {smoke_tool!r}\n'
        '    if not tool_name:\n'
        '        return True, "没有可用工具，跳过端到端检查"\n'
        '    tool = server.mcp._tool_manager.get_tool(tool_name) if hasattr(server.mcp, "_tool_manager") else None\n'
        '    if tool is None:\n'
        '        # 不同 fastmcp 版本内部结构不同：退化为「工具能枚举到」这一最基本断言\n'
        '        names = [t.name for t in await server.mcp.list_tools()]\n'
        '        if tool_name not in names:\n'
        '            return False, f"工具 {tool_name} 未注册成功（现有 {len(names)} 个工具）"\n'
        '        return True, f"工具 {tool_name} 已注册（未能取到调用句柄，仅验证注册）"\n'
        '    try:\n'
        f'        result = await server.mcp.call_tool(tool_name, {smoke_kwargs!r})\n'
        '    except Exception as exc:\n'
        '        return False, f"工具调用抛异常：{type(exc).__name__}: {exc}"\n'
        '    hint = _looks_like_error(result)\n'
        '    if hint:\n'
        '        return False, f"工具返回业务错误形态（{hint}）：{str(result)[:200]}"\n'
        '    return True, f"OK：{str(result)[:200]}"\n\n\n'
        'async def main() -> int:\n'
        '    failed = False\n'
        '    for name, step in (("connectivity", connectivity), ("tool_e2e", tool_e2e)):\n'
        '        try:\n'
        '            ok, detail = await step()\n'
        '        except Exception as exc:\n'
        '            ok, detail = False, f"检查本身异常：{type(exc).__name__}: {exc}"\n'
        '        print(("[PASS] " if ok else "[FAIL] ") + name + ": " + detail)\n'
        '        failed = failed or not ok\n'
        '    print("smoke result:", "FAILED" if failed else "OK")\n'
        '    return 1 if failed else 0\n\n\n'
        'if __name__ == "__main__":\n'
        '    sys.exit(asyncio.run(main()))\n')
    return files


def write_files(project_dir, files: dict) -> None:
    directory = Path(project_dir)
    directory.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        target = directory / name
        if target.exists():  # keep a .bak of the previous render
            (directory / f"{name}.bak").write_text(target.read_text(encoding="utf-8"), encoding="utf-8")
        target.write_text(content, encoding="utf-8")


def regenerate(
    project_dir,
    gates: str = "strict",
    keep_filters: bool = False,
    write_confirm: bool = True,
) -> dict:
    """Re-render server.py etc. from the project's registry (admin-side action)."""
    from .project import load_project

    project = load_project(project_dir)
    if project.get("locked"):
        return {"success": False, "error": "project_locked",
                "message": "project.json 标记为 locked，拒绝再生成。解锁需人工修改 project.json。"}
    registry = load_registry(project_dir)
    files = render_server(registry, gates=gates, keep_filters=keep_filters,
                          write_confirm=write_confirm)
    files.pop("registry.json", None)  # registry is owned by merge, not render
    write_files(project_dir, files)
    return {"success": True, "output_dir": str(project_dir), "files": sorted(files),
            "registry_version": registry.get("registry_version"),
            "endpoint_count": len([e for e in registry.get("endpoints", [])
                                   if e.get("status") != "deprecated"])}


# --------------------------------------------------------------------------- #
# Legacy single-shot generation (generate_mcp_server compatibility)
# --------------------------------------------------------------------------- #
def _site_name_from_analysis(session_id: str, analysis: dict) -> str:
    """推导项目名（同时决定生成的 `.env` 前缀 `__PREFIX__`）。

    优先用抓包里出现最多的域名（``api.example.com`` → ``api-example-com``）。
    改造前是从 ``session_id`` 里切出来的，而同站点的多轮抓包 session_id 各不相同
    （时间戳 + 随机后缀），于是**同一站点每次生成会得到不同的前缀**，用户 `.env` 里
    配好的凭据就失效了。域名推导对同一站点是稳定的。

    退化顺序：域名 → session_id 片段 → ``"site"``。
    """
    hosts: dict[str, int] = {}
    for endpoint in analysis.get("endpoints", []) or []:
        host = endpoint.get("host") or ""
        if host:
            hosts[host] = hosts.get(host, 0) + 1
    if hosts:
        primary = max(hosts, key=hosts.get)
        name = re.sub(r"[^a-z0-9]+", "-", primary.lower()).strip("-")
        if name:
            return name
    # 退化：session_id 形如 20260101_000000_<host>_<hex>。去掉开头的日期时间戳与末尾的
    # 随机后缀，只留中间那段——否则每次生成的前缀都不一样，用户 .env 里的凭据又会失效。
    parts = session_id.split("_")
    if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
        parts = parts[2:]
    if len(parts) >= 2:
        parts = parts[:-1]          # 去掉随机后缀
    name = re.sub(r"[^a-z0-9]+", "-", "_".join(parts).lower()).strip("-")
    return name or "site"


def generate(
    session_dir: Path,
    output_dir: Path,
    endpoint_ids: list | None = None,
    include_noise: bool | None = None,
    gates: str = "strict",
    keep_filters: bool = False,
    write_confirm: bool = True,
    overwrite: bool = False,
) -> dict:
    """One-shot: analysis.json → fresh project → rendered files.

    ``include_noise`` 为 None 时取设置项 ``generate.include_noise`` 的值；
    显式传 True/False 则单次覆盖（MCP 工具层就是靠这个把开关暴露出去的）。

    ``overwrite=False``（默认）时**拒绝**在已有项目上生成，返回 ``project_exists``。
    这一版之前的实现会直接 ``init_project()``：覆写 ``project.json``（locked 抹成 False、
    registry_version 归 0）并重建空 registry —— 既存端点、人工写的说明与锁定状态
    全部静默丢失。增量更新请用 ``merge_capture``；确实要重建时显式传 ``overwrite=True``，
    届时仍会拒绝 ``locked`` 的项目。
    """
    output_dir = Path(output_dir)
    session_dir = Path(session_dir)
    if include_noise is None:
        from .settings import SettingsStore
        include_noise = bool(
            SettingsStore(session_dir.parent.parent).current().values.get(
                "generate.include_noise", False)
        )
    analysis = json.loads((session_dir / "analysis.json").read_text(encoding="utf-8"))
    session_id = session_dir.name

    # 覆盖保护：必须在**任何写入之前**判断，否则就已经把旧项目毁掉了。
    if project_exists(output_dir):
        if not overwrite:
            existing = {}
            try:
                existing = load_project(output_dir)
            except (FileNotFoundError, json.JSONDecodeError):
                pass
            return {
                "success": False,
                "error": "project_exists",
                "output_dir": str(output_dir),
                "existing_site_name": existing.get("site_name"),
                "existing_registry_version": existing.get("registry_version"),
                "existing_locked": bool(existing.get("locked")),
                "message": (
                    "目标目录已是一个项目，已拒绝生成（避免覆盖已有端点与人工编辑）。"
                    "请二选一：改用 merge_capture 增量更新；或换一个空目录；"
                    "确实要重建则显式传 overwrite=true。"
                ),
            }
        if load_project(output_dir).get("locked"):
            return {
                "success": False,
                "error": "project_locked",
                "output_dir": str(output_dir),
                "message": "project.json 标记为 locked，拒绝覆盖。解锁需人工修改 project.json。",
            }

    entries, hosts = session_to_registry_entries(analysis, session_id, include_noise=include_noise)
    selection_problems: list[dict] = []
    if endpoint_ids is not None:
        # 按**分析阶段的原始编号**筛选，再交给过滤后的 entries 匹配。
        # 不能用「过滤后重新 enumerate」：那会让 ep_00N 指向另一个接口（见 #1）。
        wanted, selection_problems = select_endpoints_by_id(
            analysis, endpoint_ids, include_noise=bool(include_noise))
        not_found = [p for p in selection_problems if p["reason"] == "not_found"]
        filtered = [p for p in selection_problems if p["reason"] != "not_found"]
        if not_found and not filtered:
            raise ValueError(f"Unknown endpoint_ids: {', '.join(sorted(p['endpoint_id'] for p in not_found))}")
        if not wanted:
            # 全部存在但都被过滤：不抛异常，回一份说得清的结果，让调用方决定下一步
            return {
                "success": False,
                "error": "endpoints_filtered",
                "filtered": filtered,
                "message": (
                    "选定的端点存在，但按当前规则默认不生成（噪音 / 不可独立调用 / 非 JSON 响应）。"
                    "如要保留它们，请改用 include_noise=true。"
                ),
            }
        wanted_ids = {str(e.get("endpoint_id")) for e in wanted}
        entries = [e for e in entries if e.get("analysis_endpoint_id") in wanted_ids]
    site_name = _site_name_from_analysis(session_id, analysis)
    init_project(output_dir, site_name, exist_ok=overwrite)
    set_auth_login(output_dir, analysis.get("auth_login"))
    result = merge_registry(output_dir, entries, hosts, session_id)
    if not result.get("success"):
        return result
    registry = load_registry(output_dir)
    files = render_server(registry, gates=gates, keep_filters=keep_filters,
                          write_confirm=write_confirm)
    _warn_if_capture_was_unredacted(Path(session_dir), files)
    write_files(output_dir, files)
    out = {"output_dir": str(output_dir), "files": sorted(files),
           "endpoint_count": len(registry["endpoints"]),
           "registry_version": registry["registry_version"],
           "requires_auth_setup": any(e.get("auth_required") for e in registry["endpoints"])}
    if include_noise:
        out["include_noise"] = True
        out["noise_note"] = "本次生成包含了被标记为噪音的端点（可能含埋点/轮询接口）。"
    if selection_problems:
        # 明确区分「已生成」与「被过滤」：用户选了 M 个编号、只生成了 N 个，要说清差在哪。
        out["filtered"] = selection_problems
        out["filtered_note"] = (
            f"选定的端点中有 {len(selection_problems)} 个被默认规则跳过"
            "（噪音 / 不可独立调用 / 非 JSON 响应）；要保留它们请传 include_noise=true。"
        )
    return out


def _warn_if_capture_was_unredacted(session_dir: Path, files: dict) -> None:
    """抓包用的是「完整保留」模式时，在生成的 README 顶部加警告。

    生成的 registry/README 会带上抓包时的样本值（参数默认值、Cookie 名等）。
    如果那一轮抓包根本没脱敏，分发包里的痕迹就更重——使用者在分享前应该知道。
    """
    metadata_path = session_dir / "session.json"
    if not metadata_path.exists():
        return
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not metadata.get("redaction_full"):
        return
    readme = files.get("README.md")
    if not readme:
        return
    warning = (
        "> ⚠️ **本项目的源抓包使用了「完整保留」模式（不脱敏）。**\n"
        "> 生成的参数默认值与样本 URL 可能含真实业务数据，"
        "分享或提交前请先检查，必要时切回 standard 重抓一轮。\n\n"
    )
    files["README.md"] = warning + readme
