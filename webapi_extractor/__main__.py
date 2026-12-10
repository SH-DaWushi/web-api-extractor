"""CLI entry for ``python -m webapi_extractor``.

Subcommands:
    (default)   start the MCP server over stdio
    doctor      run the environment self-check
    serve-http  start the MCP server over streamable HTTP on 127.0.0.1:8422/mcp
    settings    open the local settings page in its own process (port 8423)
"""
from __future__ import annotations

import sys


def main() -> None:
    argv = sys.argv[1:]
    command = argv[0] if argv else ""

    if command == "doctor":
        from .doctor import main as doctor_main

        raise SystemExit(doctor_main(argv[1:]))

    if command == "settings":
        raise SystemExit(settings_main(argv[1:]))

    if command == "serve-http":
        # Same launcher as run_http.py, exposed as a subcommand for convenience.
        from fastmcp import FastMCP  # noqa: F401  (ensure dependency present early)
        from .settings import SettingsStore
        from .config import Settings
        from .server import mcp

        settings = Settings.from_environment()
        mcp.run(transport="http", host="127.0.0.1", port=8422, path="/mcp")
        return

    # Default: stdio MCP server. Imported lazily so `doctor` works even if a
    # heavy dependency (fastmcp) is missing.
    from .server import main as server_main

    server_main()


def settings_main(argv: list[str]) -> int:
    """独立的设置页面进程。

    用途：MCP 服务是 stdio 模式、或服务没起来时，仍然能打开设置页。
    正常情况下不需要它——默认设置页挂在 MCP 服务的同一个端口上
    （http://127.0.0.1:8422/settings）。
    """
    import argparse
    import webbrowser

    from .audit import AuditLog
    from .config import Settings
    from .settings import SettingsStore, SettingsError
    from .settings_ui import SettingsApi, starlette_app

    parser = argparse.ArgumentParser(
        prog="python -m webapi_extractor settings",
        description="打开本地设置页面（默认 http://127.0.0.1:8423/settings）")
    parser.add_argument("--host", default="127.0.0.1",
                        help="监听地址；默认只监听环回地址，改成 0.0.0.0 会暴露给局域网")
    parser.add_argument("--port", type=int, default=8423)
    parser.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    args = parser.parse_args(argv)

    settings = Settings.from_environment()
    settings.ensure_directories()
    store = SettingsStore(settings.data_root)
    try:
        store.current()
    except SettingsError as exc:
        print(f"[settings] {exc}", file=sys.stderr)
        print("[settings] 修复或删除该文件后重试；删除会回到默认值 + 环境变量。", file=sys.stderr)
        return 2

    audit = AuditLog(settings.audit_path)
    api = SettingsApi(store, audit=lambda tool, params: audit.record(tool, params))
    app = starlette_app(api)
    url = f"http://{args.host}:{args.port}/settings"
    print(f"[settings] 设置页面：{url}")
    print(f"[settings] 配置文件：{store.path}")
    if not args.no_browser:
        webbrowser.open(url)

    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    main()