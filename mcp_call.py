# -*- coding: utf-8 -*-
"""Minimal streamable-HTTP MCP client driver for web-api-extractor.

Usage:
    python mcp_call.py <tool_name> [json_arguments]
    python mcp_call.py <tool_name> @args.json     # read arguments from a JSON file
    python mcp_call.py <tool_name> -              # read arguments from stdin

The @file / stdin forms avoid Windows shell quoting issues entirely and are the
recommended way to pass arguments containing Windows paths.

Prints the tool result as JSON. Reuses a session id cached in .mcp_session.
"""
import json
import os
import sys
import pathlib

import httpx

# 默认连 8422；用 MCP_URL 覆盖（服务跑在别的端口时，例如同时测两套配置）。
BASE = os.environ.get("MCP_URL", "http://127.0.0.1:8422/mcp")
HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}
CACHE = pathlib.Path(__file__).resolve().parent / ".mcp_session"


def load_args(raw: str) -> dict:
    """Parse tool arguments from a literal JSON string, '@file' or '-' (stdin).

    读文件用 ``utf-8-sig``：Windows 上 ``Set-Content -Encoding UTF8`` 与记事本都会写
    BOM，而带 BOM 的 JSON 会让 ``json.loads`` 报 "Unexpected UTF-8 BOM"——那是一次
    纯属工具链的失败，没有任何诊断价值。
    """
    raw = raw.strip()
    if raw == "-":
        raw = sys.stdin.read().lstrip("\ufeff")
    elif raw.startswith("@"):
        raw = pathlib.Path(raw[1:]).read_text(encoding="utf-8-sig")
    return json.loads(raw) if raw.strip() else {}


def post(client: httpx.Client, payload: dict, sid: str | None):
    h = dict(HEADERS)
    if sid:
        h["Mcp-Session-Id"] = sid
    r = client.post(BASE, headers=h, json=payload)
    new_sid = r.headers.get("mcp-session-id")
    out = r.text
    # 不要在这里 raise_for_status()：陈旧会话会得到 HTTP 404，而 404 正是
    # _is_stale_session 要识别的恢复信号——先抛异常会让恢复分支永远执行不到
    # （issue #17）。把状态码原样带回，由调用方判定。
    if r.status_code >= 400:
        return {"http_status": r.status_code, "http_body": out[:500]}, new_sid
    # parse SSE or JSON
    if out.startswith("event:") or "\ndata: " in out:
        for line in out.splitlines():
            if line.startswith("data:"):
                out = line[5:].strip()
                break
    if not out:
        return None, new_sid
    return json.loads(out), new_sid


def main():
    tool = sys.argv[1]
    args = load_args(sys.argv[2]) if len(sys.argv) > 2 else {}
    sid = CACHE.read_text().strip() if CACHE.exists() else None

    def initialize(client):
        resp, new_sid = post(client, {
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "driver", "version": "0"}},
        }, None)
        if not new_sid:
            raise SystemExit("no session id returned:\n" + json.dumps(resp))
        CACHE.write_text(new_sid)
        post(client, {"jsonrpc": "2.0", "method": "notifications/initialized"}, new_sid)
        return new_sid

    # trust_env=False：本客户端只连 127.0.0.1 回环地址，不该走任何代理——
    # 这比「清洗 NO_PROXY」更彻底。若放任 trust_env=True，httpx 会在**构造
    # 阶段**解析环境代理变量，遇到 NO_PROXY 含方括号 IPv6 字面量（Cherry
    # Studio 默认写入的 `...,::1,...,[::1]`）会直接抛
    # InvalidURL: Invalid port: ':1]'，客户端根本没建起来——即使请求压根不经过代理。
    with httpx.Client(timeout=300, trust_env=False) as client:
        if not sid:
            sid = initialize(client)
        resp, _ = post(client, {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        }, sid)
        # E-2: cached session id goes stale after a server restart; the server
        # then answers 404. Detect, re-initialize once, retry automatically.
        # 该恢复分支此前是死代码——post() 的 raise_for_status() 会把 404 提前
        # 抛成异常（issue #17）。
        if _is_stale_session(resp):
            sys.stderr.write("缓存的 MCP 会话已失效（服务可能重启过），重新初始化并重试...\n")
            try:
                CACHE.unlink()
            except OSError:
                pass
            sid = initialize(client)
            resp, _ = post(client, {
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": tool, "arguments": args},
            }, sid)
        elif isinstance(resp, dict) and resp.get("http_status"):
            # 非「会话失效」的 HTTP 错误：保持原先硬失败的语义，但给出可读信息
            # 而非裸 traceback。
            raise SystemExit(
                f"HTTP {resp['http_status']} from {BASE}\n{resp.get('http_body', '')}")
        print(json.dumps(resp, ensure_ascii=False, indent=2))


def _is_stale_session(resp) -> bool:
    """陈旧会话的判据：服务端对未知 Mcp-Session-Id 答 404。

    post() 对 HTTP >= 400 返回 ``{"http_status": N, "http_body": ...}``，
    故这里先认该形态；其余分支兼容 JSON-RPC 协议错误形态。
    """
    if not isinstance(resp, dict):
        return False
    if resp.get("http_status") == 404:
        return True
    if "http_status" in resp:
        # 明确的 HTTP 错误：已由状态码判定，不再靠字符串猜（否则 500 响应体里
        # 恰好出现 "404" 就会被误判成会话失效，白白重建一次会话）。
        return False
    err = resp.get("error")
    if isinstance(err, dict) and (err.get("code") == -32001 or "404" in str(err.get("message", ""))):
        return True
    return "result" not in resp and "404" in str(resp)


if __name__ == "__main__":
    main()
