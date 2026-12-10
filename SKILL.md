---
name: web-api-extractor
description: Extract web API traffic through browser authentication and CDP capture, analyze endpoints, and generate a Python FastMCP server.
install_method: upload
---

# Web API Extractor — 操作手册 (Runbook)

让 Agent 在真实站点上完成「登录 → 操作 → 抓包 → 分析 → 生成 MCP」的闭环。

本文件是**主索引**：只保留核心流程与硬性规则；各步骤的详细操作拆在 `runbook/` 下，
**按需加载**（顺利时不加载排错等无关章节，避免无关内容全量进上下文）。
需要环境变量、工具清单、项目结构等技术细节时查 `docs/reference.md`。

## 核心流程

按顺序执行；每步的「怎么做」见对应模块（`runbook/xx.md`，相对本目录）。

1. **环境准备 + 传输引导**（新部署一次）：`bootstrap` → `doctor`；工具无法直接调用时用 `start_server.py` + `mcp_call.py`。→ `runbook/00-environment.md`
2. **探测登录方式 → 登录**：`probe_login`；`open_browser_login`（或 `http_login`）；
   **用户确认登录完成后**调 `confirm_login` 拿 `auth_state`。→ `runbook/01-authentication.md`
3. **抓包**：`start_capture`（带 `auth_state_path`），用户操作目标功能，`stop_capture`。→ `runbook/02-capture.md`
4. **分析**：`analyze_traffic`。→ `runbook/03-analyze.md`
5. **加密与凭据核实**（强制，禁止跳过）：看 `crypto_found`，必要时 `extract_crypto_logic`。→ `runbook/04-crypto.md`
6. **生成**：`generate_mcp_server(session_id, output_dir)`。→ `runbook/05-generate.md`
7. **持续迭代**：`diff_capture` → `merge_capture` → `regenerate_server` → `export_project`。→ `runbook/06-iterate.md`

## 关键限制（硬规则）

- **步骤 5 不可跳过**：`standard` / `strict` 脱敏级别下，抓包中 JSON / 表单编码请求体里的凭据值
  被抹为 `***`，明文/密文不可区分，禁止假设，必须核实。（这两个级别下 URL 与响应体**不**脱敏，
  别据此认定抓到的是明文。）`full` 级别下值可见，但仍建议核对前端 JS 加密策略。
- **登录完成必须由用户确认**：`open_browser_login` 后先问用户是否已登录完成，得到答复再调
  `confirm_login`；抓包未带 `auth_state_path` 时，问用户后再调 `confirm_login_ready`。
  不便在对话里问时，改用 `request_login_confirm_dialog` / `request_capture_confirm_dialog`
  弹系统对话框让用户点选（点「否」不丢弃，可再次弹出）。
  工具返回的 `auth_evidence` 只是旁证，**不得据此自行判定并往下走**——用户确认前不要开始抓包或分析。
- **启动服务务必用 `start_server.py`**，不要直接在宿主 shell 后台跑 `run_http.py`（否则浏览器「打开后立刻消失」）。
- **不要擅自替用户切到 `full`（完整保留）模式**：该模式会把真实凭据与业务数据原样落盘。
  只在该用户**明确要求**、且确认自己用的是测试账号与测试数据时，才调
  `update_settings(level="full", acknowledge_full=true)`；否则保持默认 `standard`。

## 设置（用户抱怨「内容丢了 / 功能不对」时先看这里）

所有「安全 vs 可用」的取舍都是设置项，存于 `~/.webapiextractor/settings.json`，
优先级 **settings.json > 环境变量 > 默认**。

- 查当前设置：`get_settings`（返回 `level` / `values` / 每项来源）；
- 改设置：`update_settings(level=…, values={…})`，保存即生效（新建会话立即用新值）；
- 引导用户自己改：让用户打开 **`http://127.0.0.1:8422/settings`**（与 MCP 同端口）；
  服务是 stdio 模式时用 `python -m webapi_extractor settings` 单独拉起。

常见的「内容丢失」对应关系：

| 现象 | 该调的设置 |
|---|---|
| 某端点没有 `response_schema` / 响应结构 | `capture.response_body_limit` 调大或设 0；或 `capture.over_limit_behavior` 改 `truncate` |
| 生成的工具参数全是 `None`，没用上抓包里的值 | `generate.default_value_gates` → `relaxed` |
| 生成的 FetchXML 工具查不到想要的数据 | `generate.fetchxml_keep_filters` → `true` |
| 埋点/轮询接口也被生成了工具（或反过来被漏掉） | `generate.include_noise`（也可单次传 `include_noise`） |
| 看不到密码是明文还是密文 | `redaction.level` → `full`（**须用户确认且仅用测试数据**） |

## 模块索引

| 模块 | 内容 | 何时加载 |
|---|---|---|
| `runbook/00-environment.md` | 环境准备、传输引导 | 新部署 / 工具无法调用时 |
| `runbook/01-authentication.md` | 探测登录、登录（用户确认登录完成、SSO 交互式授权生命周期） | 登录环节 |
| `runbook/02-capture.md` | 抓包 | 抓包环节 |
| `runbook/03-analyze.md` | 分析能力（噪音/参数化/登录接口/站点档案） | 分析环节 |
| `runbook/04-crypto.md` | 加密与凭据核实 | `crypto_found=true` 时必读 |
| `runbook/05-generate.md` | 生成项目、生成器能力、Basic 口令验证 | 生成环节 |
| `runbook/06-iterate.md` | 增量合并、锁定、用户态隔离 | IT 管理态迭代 |
| `runbook/90-reference.md` | 数据目录、环境变量、**设置项与设置页** | 查配置/路径时 |
| `runbook/99-troubleshooting.md` | 排错速查 | 出问题时 |

> 能力边界（做不到什么）、平台限制、安全语义与工具参数速查见 `docs/reference.md`。
