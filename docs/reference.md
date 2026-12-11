# 技术参考

> **简体中文** | [English](reference.en.md)
>
> 面向开发与运维。想快速上手请看 [README.md](../README.md)；Agent 的操作流程见 [SKILL.md](../SKILL.md)。

---

## 传统开发 vs 用本技能

对接一个「只有网页界面、没有 API」的系统，两条路的差别在这里 ——
**红框是你要动手的，绿框是工具自己做完的**：

```mermaid
flowchart TB
    subgraph T["传统做法 —— 你要动手 4 步"]
        direction TB
        T1["① 找接口文档<br/>（往往不存在）"] --> T2["② 开 F12 逐条翻请求<br/>猜参数含义"]
        T2 --> T3["③ 自己写鉴权<br/>Cookie / Basic / 密码加密"]
        T3 --> T4["④ 手写胶水代码 → 联调"]
        T4 -.->|系统改版| T5["几乎全部重做"]
        T4 -.->|登录过期| T6["再实现一遍"]
    end
    subgraph S["用本技能 —— 你要动手 2 步"]
        direction TB
        S1["① 完成登录<br/>（在真实浏览器里点一次）"] --> S2["② 正常用一遍目标功能<br/>像平常那样点"]
        S2 --> S3["自动完成，你不用管：<br/>抓包 → 参数化 / Schema / 噪音标记<br/>凭据脱敏 / 加密识别<br/>→ 生成可运行项目"]
        S3 -.->|系统改版| S4["再操作一遍 → diff → merge<br/>只补差异"]
        S3 -.->|登录过期| S5["重新授权一次<br/>覆盖同一份登录态"]
    end
    T4 --> D["上线"]
    S3 --> D
    classDef human fill:#ffe3e3,stroke:#c0392b,stroke-width:2px,color:#000
    classDef auto fill:#e3f4e4,stroke:#2e7d32,stroke-width:2px,color:#000
    classDef rework fill:#ffd6d6,stroke:#922b21,stroke-dasharray:5 3,color:#000
    classDef increment fill:#e8eef7,stroke:#2471a3,stroke-dasharray:5 3,color:#000
    classDef done fill:#f2f3f4,stroke:#566573,stroke-width:2px,color:#000
    class T1,T2,T3,T4,S1,S2 human
    class S3 auto
    class T5,T6 rework
    class S4,S5 increment
    class D done
```

> **读图**：红框 = 你要亲手做的事（传统 **4** 步 → 本技能 **2** 步，而且这 2 步就是「登录」和「像平常一样用一遍网站」，不需要敲代码）；
> 绿框 = 全自动，你不用管；红色虚线 = 传统路线遇到改版/过期的代价（重做），蓝色虚线 = 本技能的代价（只补差异）。
> 两条路最后都落在同一步「上线」—— 差别只在**上线之前你要亲手做多少**。

### 具体省在哪

| 传统做法 | 用本技能 |
|---|---|
| 对着 F12 手工翻请求、复制 curl | 打开浏览器正常使用网站，后台自动记录全部请求/响应 |
| 接口文档靠猜，参数靠试 | 从真实流量归纳参数结构、请求/响应 Schema；同构接口自动合并（`/user/123` + `/user/456` → `/user/{user_id}`） |
| 登录态、token、密码加密逻辑难复刻 | 识别账号密码登录接口（含密码加密策略与公钥提取），生成的 MCP 自带 `login()`，凭据加密持久化、401 自动重登录（**仅识别到登录接口时**；纯 Cookie / SSO 站点走交互式授权，见「续期语义」） |
| 拿到接口还要手写胶水代码 | 直接生成 registry 项目：多域名路由 + 类型化参数 + 实测鉴权 + 写操作护栏 + 冒烟测试 |
| 抓包数据含敏感信息，得人工清洗 | 记录即时脱敏（值抹掉但保留长度/形态元数据，明密文仍可区分）；凭据/Token 走系统级加密存储 |
| 初次漏抓的 API 要推倒重来 | registry 增量迭代：再抓一轮 → diff → merge → regenerate |

### 本质差别

传统路径的输入是**文档与推测**，本技能的输入是**你真实的操作**。这决定了三件事：

- **不需要文档** —— 没有 API 文档的系统一样能做，包括带验证码、短信验证、SSO 的内部系统
  （这类站点走交互式授权，**没有自动重登录**）；
- **不需要猜参数** —— 参数结构来自真实流量，而不是从 JS 里反推；
- **改版成本低** —— 端点只标 `unseen_since`、**永不自动删除**，所以增量合并即可，不必推倒重建。

---

## 安装形态

**A. 作为技能导入（推荐，使用者走这条）** —— 把技能文件夹（或 `web-api-extractor-agent.zip`
导入包）拖进 AI 助手的「技能 / Skill」设置页；或直接拖进对话，让 Agent 自己装。
**使用者不需要装库、也不需要跑任何命令**，首次使用的运行环境（含浏览器内核）由 Agent
引导完成（见下「环境准备」）。

技能文件夹里的 `SKILL.md`、`runbook/`、`bootstrap.*`、`start_server.py`、`mcp_call.py`
都是**给 Agent 消费**的文件，`docs/reference.md`（本文件）是给人看的技术文档。
`web-api-extractor-agent.zip` 由 `package-agent.py`（跨平台）或 `package-agent.ps1`（Windows）
打包 —— 两份脚本的清单与产物一致，用哪份都行；内容与技能文件夹相同。
**官方包挂在 GitHub Releases**（`v0.1.0` 起，每个 tag 挂一份对应的 zip），使用者直接下载即可，
不必自己拉仓库再打包。

发布前建议带上 `--verify`：它会把打好的包**解包到临时目录并实跑测试**，确认「实际发出去的
那份东西」是能用的，而不只是仓库源码能跑（包内是子集，路径与依赖都可能不同）：

```bash
python package-agent.py --verify
```

**B. 从源码用（自己动手 / 二次开发）** —— 本节以下内容都是给这类使用者的。
**本项目未发布到 PyPI，必须先从源码取用。**

```bash
git clone https://github.com/SH-DaWushi/web-api-extractor.git
cd web-api-extractor
```

作为 Python 库可编辑安装：

```bash
pip install -e .
python -m playwright install chromium
```

此时入口为 `web-api-extractor`（stdio，见 `pyproject.toml` 的 `[project.scripts]`）与
`python -m webapi_extractor serve-http`；仓库内的驱动脚本（`mcp_call.py`、`start_server.py`
等）不在发行包里。注意 `pip install -e .` **不会**装测试运行器，跑测试需另装
`pytest` / `pytest-asyncio`，否则 `asyncio_mode=auto` 会被静默忽略（详见「测试」）。

### 环境准备

```bash
# 推荐：纯 Python 引导（受限环境免疫，不依赖 PowerShell/bash）
python bootstrap.py

# 或平台脚本引导（创建独立 .venv，装依赖 + Chromium，跑自检）
powershell -ExecutionPolicy Bypass -File .\bootstrap.ps1   # Windows
bash ./bootstrap.sh                                        # macOS / Linux
```

> `bootstrap.sh` 与 macOS / Linux 命令属"尽力而为"，未做完整验证；完整支持平台见「平台矩阵」。

已装过环境，只做检查：

```bash
python -m webapi_extractor doctor             # 自检：依赖 / Chromium / 数据目录 / 端口
python -m webapi_extractor doctor --install   # 自检并自动补装缺失项
```

依赖：Python ≥ 3.10，`fastmcp / httpx / playwright` + Playwright Chromium 内核。

---

## 启动服务

```bash
# HTTP 传输（推荐）：务必用 start_server.py
python start_server.py              # 监听 http://127.0.0.1:8422/mcp
python start_server.py --status     # 查看状态（端口 / PID / 日志）
python start_server.py --stop       # 停止
python start_server.py --port 8423  # 换端口

# 或 stdio 方式（供 MCP 客户端直接拉起）：
python -m webapi_extractor
```

> ⚠️ **不要用宿主 shell 的「后台任务」方式直接跑 `run_http.py`** —— 该脚本自己的
> docstring 也是这么写的。那样进程仍留在宿主 shell 的 job object 内，宿主回收
> shell 时，服务连同它拉起的 Chromium 会被一起杀掉：症状是浏览器窗口**一闪即消失**、
> 端口失去监听，而日志末尾完全正常，极易误判成「目标网站有问题」。
> `start_server.py` 用 `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP |
> CREATE_BREAKAWAY_FROM_JOB` 让服务彻底独立，并把日志与 PID 落盘。

### 调用工具

宿主环境已注册本技能的 MCP 工具时直接调用；否则用自带驱动脚本：

```bash
python mcp_call.py probe_login '{"url":"https://example.com/"}'
# 复杂参数（含 Windows 路径）用文件或 stdin 传，避开 shell 引号问题：
python mcp_call.py start_capture @args.json
echo '{...}' | python mcp_call.py start_capture -
```

`mcp_call.py` 把会话 id 缓存到 `.mcp_session`，多次调用复用同一服务进程
（会话状态在内存里）。**服务中途重启会让已缓存的会话失效**，但驱动脚本检测到后会
自动重新初始化会话并重试一次（`.mcp_session` 自愈，见 `mcp_call.py` 的 `_is_stale`）。

> **Windows 传参**：JSON 里路径用正斜杠 `C:/dir/file.json`（反斜杠破坏 JSON 转义）。

---

## 工具清单（23 个）

| 阶段 | 工具 | 作用 |
|---|---|---|
| 设置 | `get_settings` / `update_settings` | 查看 / 修改全部设置（含脱敏级别、体积上限），立即生效 |
| 探测 | `probe_login` | 判断站点登录方式（SPA 友好，含登录入口探测） |
| 登录 | `http_login` / `open_browser_login` / `get_login_status` / `confirm_login` / `request_login_confirm_dialog` | 表单登录 / 交互式登录 / 查进度 / **用户确认登录完成** / 系统对话框兜底确认 |
| 抓包 | `start_capture` / `get_capture_status` / `stop_capture` / `resume_capture` / `confirm_login_ready` / `request_capture_confirm_dialog` | 开始 / 查看 / 结束 / 恢复抓包 / 确认已登录、开始记录 / 同上，改用系统对话框让用户点选 |
| 会话 | `list_sessions` | 列出历史会话 |
| 分析 | `analyze_traffic` / `update_endpoint` | 精简摘要 + 鉴权 scheme / 补充接口描述 |
| 加密 | `extract_crypto_logic` | 加密检测：URL 参数信号 + 密文形态 + JS 公钥 |
| 生成 | `generate_mcp_server` | 生成 registry 项目 |
| 迭代 | `diff_capture` / `merge_capture` / `regenerate_server` / `export_project` | 只读差异 / 确认合并（version+1）/ 从 registry 重生成 / 导出用户态分发包 |

### 工具参数速查（衔接键与容易漏的参数）

- `analyze_traffic` 返回的 `endpoints[].endpoint_id` 是**衔接键**：`update_endpoint` 与
  `generate_mcp_server(endpoint_ids=[...])` 都用它；不传 `endpoint_ids` 则生成全部端点。
- `update_endpoint(session_id, endpoint_id, description=None, notes=None)`：`notes` 是自由文本备注，
  与 `description`（工具描述，会进生成物的工具清单）分开。
- `generate_mcp_server(..., endpoint_ids=None, language="python", framework="fastmcp")`：
  目前仅支持 python + fastmcp，其它取值直接报错。
- `merge_capture(..., endpoint_keys=None, allow_auth_change=False)`：`endpoint_keys` 形如
  `["GET|api.example.com|/pets"]`；**鉴权 scheme 变化必须显式传 `allow_auth_change=true`**。
- `http_login(url, username, password, login_endpoint=None)`：给了 `login_endpoint` 才按 JSON POST
  登录，否则取首页第一个表单提交。
- `start_capture(url, auth_state_path=None, session_id=None)`：`session_id` 可由调用方自定。
- `generate_mcp_server(..., include_noise=None, overwrite=False)`：传 `true` 则本次生成包含被标记为
  噪音的端点（覆盖设置项 `generate.include_noise`）；不传则用设置值。
  **默认拒绝覆盖已有项目**（返回 `project_exists`）——增量更新请走 `merge_capture`，
  确实要整份重建才传 `overwrite=true`（仍会拒绝 `locked` 的项目）。
- `update_settings(level=None, values=None, acknowledge_full=False)`：`level` 只改脱敏级别，
  `values` 逐项改（键名见 `get_settings`）；切到 `full` 必须传 `acknowledge_full=true`。

---

## 设置（settings.json 与本地设置页）

改造前所有「安全 vs 可用」的取舍都写死在代码里，改任何一项都要重启服务，而且大部分
根本改不了。现在它们全部是设置项：默认可配置、可通过本地页面修改、保存即生效。

### 打开设置页

```bash
# 推荐：服务在跑的时候，直接开这个地址（与 MCP 同端口、同进程）
#   http://127.0.0.1:8422/settings

# 服务是 stdio 模式 / 没在跑时，单独拉起一个设置页进程（默认 8423）
python -m webapi_extractor settings
python -m webapi_extractor settings --no-browser --port 8424
```

页面只监听 **127.0.0.1**，并且每个请求都校验来源是环回地址、变更请求要求页面下发的
一次性 token（挡住本机其它网页的跨站提交）。它**不是**对外管理界面——不要用
`--host 0.0.0.0` 把它暴露到局域网。

### 配置文件与优先级

```
~/.webapiextractor/settings.json     # schema_version + values
```

优先级：**settings.json > 环境变量 > 内置默认**。

- 设置页保存过的项以页面为准；
- **从未保存过的项仍然认环境变量**——升级后既有的环境变量用法不会被打破；
- 页面对被环境变量提供的项显示「来自环境变量」徽标，保存后即由页面接管；
- 文件里只写「与默认值不同」的项，升级带来的新默认值不会被旧的整份快照冻住。

### 热生效范围

- **新建的抓包会话**立即使用新设置；
- **进行中的会话**沿用创建时的快照（不会出现同一次抓包「前半段抹、后半段不抹」）；
- **分析与生成**在每次调用时读取当前设置。

会话元数据里记录了 `redaction_level` 与 `capture_settings`，事后能说清每份抓包是在
什么模式下抓的。

### 脱敏级别

| 级别 | 请求体凭据 | Authorization / Cookie | URL query | JSON 响应体 | 适用 |
|---|---|---|---|---|---|
| `full` 完整保留 | 不抹 | 不抹 | 不抹 | 不抹 | **测试账号 + 测试数据**下打通功能、分析加密链路 |
| `standard` 标准（默认） | 抹 | 抹（保留 scheme / Cookie 名） | 不抹 | 不抹 | 日常抓包（= 改造前行为） |
| `strict` 严格 | 抹 | 抹 | 抹 | 抹 | 要把抓包数据给别人看 |
| `custom` 自定义 | 逐项开关 | 逐项开关 | 逐项开关 | 逐项开关 | 精细控制 |

无论哪一级，被抹掉的值都会写 `redaction_meta`（`len` / `shape`），所以**密文判定不依赖
脱敏是否发生**；`full` 模式下同样如此。

> ⚠️ **`full` 模式的代价**：`capture.jsonl` 会原样写入真实账号、密码、token 与业务数据。
> 切到该级别必须显式勾选确认，且会写审计日志。**只使用测试账号与测试数据**；分享前
> 切回 `standard` 重抓一轮，或先人工清洗。该模式抓的会话在 `session.json`、
> `get_capture_status`、`analyze_traffic` 与生成项目的 README 里都会带警告标记。

### 体积与抓包

| 设置项 | 默认 | 说明 |
|---|---|---|
| `capture.response_body_limit` | 262144 | 响应体上限（字节）。**0 = 不限制** |
| `capture.over_limit_behavior` | `drop` | 超限时：`drop` 整条丢弃 / `truncate` 保留前 N 字节 / `store` 完整保留 |
| `capture.script_save_limit` | 2097152 | 单个 JS/CSS 留存上限。0 = 不限制 |
| `capture.idle_timeout_seconds` | 300 | 无操作自动暂停 |
| `capture.max_sessions` | 3 | 并发抓包会话上限 |
| `probe.timeout_ms` | 15000 | 登录探测超时 |

改造前超限是**整条丢弃**，该端点因此永远拿不到 `response_schema`。现在可以选
`truncate`（有内容总比没有强）或直接把上限设成 0。若目标站的列表/报表接口总是超限，
这是首个该调的地方。

### 分析与生成

| 设置项 | 默认 | 说明 |
|---|---|---|
| `analysis.noise_response_bytes` | 1048576 | 单端点累计响应体超此值 → 标记待复核 |
| `analysis.noise_sample_count` | 50 | 单端点采样次数超此值 → 标记待复核 |
| `analysis.builtin_noise_rules` | true | 内置埋点域名/框架路径规则 |
| `generate.include_noise` | false | 生成时包含噪音端点（工具参数可单次覆盖） |
| `generate.default_value_gates` | `strict` | 参数默认值门槛：`strict` / `relaxed` / `off` |
| `generate.fetchxml_keep_filters` | false | 保留抓包时的 FetchXML 过滤条件 |
| `generate.write_confirm` | true | 非 GET 工具需要 `confirm=true` |

`default_value_gates` 的三级：

- `strict`（默认，= 改造前）：采样 ≥ 2、值唯一、≤ 24 字符、纯 ASCII、不含逗号、
  参数名不属于身份/时间类，全部满足才烘默认值；
- `relaxed`：放开长度/ASCII/逗号/单样本限制，仍排除身份与时间类参数；
- `off`：稳定值直接烘焙（连身份/时间类也烘）——真实数据会进分发包。

任何一级下，**`***` 占位符都不会被烘成默认值**——那是脱敏标记，不是真实取值。

---

## 典型工作流

编号与 [`SKILL.md`](../SKILL.md) 的 7 步流程一一对应。

```
1. bootstrap → doctor                            环境准备（新机器只需一次）
2. probe_login(url)                              判断登录需求
   open_browser_login(url)                       弹浏览器 → 用户完成登录
   → 问用户 → confirm_login(login_session_id)     登录完成只由用户确认，不自动判定
3. start_capture(url, auth_state_path)           带登录态开始抓包
   ↳ 用户在浏览器里正常操作目标功能                 （想变成工具的功能都要真实点一遍）
   ↳ stop_capture(session_id)                     操作完结束收集
4. analyze_traffic(session_id)                   精简摘要：噪音标记 / 命名参数化 / 登录接口识别
5. 凭据与加密核实（强制，禁止跳过）                抓包中凭据必然是 ***，禁止假设明文，四层手段核实
6. generate_mcp_server(session_id, dir, endpoint_ids)   生成 registry 项目
7. diff_capture → merge_capture → regenerate_server → export_project   持续迭代
```

**持续迭代（漏了 API 不用推倒重来）**：命令序列与注意事项见
[`runbook/06-iterate.md`](../runbook/06-iterate.md)，本节只定义语义 —— `registry.json` 由 merge
维护、每次合并 `version+1`、端点一轮没抓到只标 `unseen_since`（**永不自动删除**）。

> 提示：抓包记录的是**真实用户操作**——你操作了什么，才会发现什么接口。

---

## 数据目录与环境变量

```
~/.webapiextractor/
├─ settings.json           # 用户设置（schema_version + values），见「设置」一节
├─ sessions/<id>/          # 每次抓包：capture.jsonl / analysis.json / session.json / scripts/
├─ auth_states/<site_key>.json   # 登录态（**明文**，禁止提交/同步/截图），文件名规则见「安全设计」
└─ audit.log               # 工具调用审计日志（含设置变更）
```

环境变量的**完整清单以本表为准**；实现见 `webapi_extractor/settings.py` 的 `ENV_KEYS`
（**例外**：`WEB_API_EXTRACTOR_DATA` 决定数据目录，在 `config.py` 读取）。

**优先级：settings.json > 环境变量 > 内置默认。** 页面保存过的项以页面为准；从未保存过的项
仍认环境变量。

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `WEB_API_EXTRACTOR_DATA` | `~/.webapiextractor` | 数据根目录 |
| `WEB_API_EXTRACTOR_REDACTION_LEVEL` | `standard` | 脱敏级别：full / standard / strict / custom |
| `WEB_API_EXTRACTOR_RESPONSE_LIMIT` | `262144` | 响应体上限（字节，0 = 不限制） |
| `WEB_API_EXTRACTOR_OVER_LIMIT_BEHAVIOR` | `drop` | 超限行为：drop / truncate / store |
| `WEB_API_EXTRACTOR_IDLE_TIMEOUT` | `300` | 无操作自动暂停（秒） |
| `WEB_API_EXTRACTOR_MAX_SESSIONS` | `3` | 并发抓包会话上限 |
| `WEB_API_EXTRACTOR_PROBE_TIMEOUT` | `15000` | 登录探测超时（毫秒） |
| `WEB_API_EXTRACTOR_NOISE_RESPONSE_BYTES` | `1048576` | 单端点累计响应体超此值 → 标记待复核 |
| `WEB_API_EXTRACTOR_NOISE_SAMPLE_COUNT` | `50` | 单端点采样次数超此值 → 标记待复核 |
| `WEB_API_EXTRACTOR_INCLUDE_NOISE` | `false` | 生成时是否包含噪音端点 |
| `WEB_API_EXTRACTOR_DEFAULT_VALUE_GATES` | `strict` | 默认值门槛：strict / relaxed / off |

### 数据目录体积与响应上限语义

- **响应上限的默认行为仍是「整条丢弃」**：`capture.response_body_limit`（默认 256 KB）按
  **解码后字节数**判定；`drop` 下超限的响应体整条不记录，只留 `size` / `body_truncated` /
  `body_dropped` 元数据，**后果是该端点拿不到 `response_schema`**。
  现在可以改用 `truncate`（保留前 N 字节）或把上限设为 `0`（不限制），见「设置」一节。
- **`capture.jsonl` 只追加，无轮转、无保留期**：静态资源（图片 / JS / CSS）的响应体也照写，
  长会话会持续增长，需人工清理。把上限设为 0 会让它长得多——这正是「完整保留」模式的代价。
  脚本类响应另存 `sessions/<id>/scripts/`（默认每个最多取前 2 MB，`capture.script_save_limit`
  可调，0 = 不限制；加密检测从中提取 PEM 公钥）。
- **分析是整文件读入内存**：`analyze_traffic` 会把整个 `capture.jsonl` 读进来，超大文件会显著吃内存。

---

## 安全设计

- **脱敏保留形态**：凭据值抹为 `***`，但保留长度/形态元数据（`len` / `shape` =
  `base64` / `hex` / `plain`）——下游可判明密文而不见值。密文的判定门槛是
  `shape ∈ {base64, hex}` 且 `len >= 128`，**不依赖任何固定长度常量**（不同算法与密钥
  长度会给出不同长度）；
- **脱敏是可配置的，默认值与改造前一致**：`standard` 级别下只有**请求**侧的 JSON 体与
  表单编码体会被清洗（另外 `authorization` 头保留 scheme、`cookie` 头保留 Cookie 名），
  以下**不脱敏**：
  - **URL 原样记录**——query 里的 token 会留在 `capture.jsonl` 与 `analysis.json` 里
    （`strict` 级别才会抹）；
  - **响应体原样记录**（只做大小判断，`strict` 级别才会抹其中的 JSON 凭据字段）；
  - **非 JSON、非表单编码的请求体不脱敏**（`multipart/form-data`、XML、部分纯文本原样保留）；
- **`full` 级别完全不脱敏**：此时上面全部「不脱敏」的项再加上请求体与鉴权头，全部原样落盘。
  该级别必须显式确认才能开启，会话与生成物都带警告标记，详见「设置」一节；
- **生成的子项目不落明文凭据**：`.env` 留空即可；`login()` 成功后凭据与 token 以
  **DPAPI 加密**持久化（`cred_cache.bin` / `token_cache.bin`，仅同一 Windows 用户可解密；
  **非 Windows 上退化为仅内存**，重启不恢复），401 自动重登录（仅识别到登录接口时）；
- **本工具自身的登录态是明文的**：`auth_states/<site_key>.json` 里，`open_browser_login`
  存下的 Cookie 是明文，`http_login` 默认还会把**账号与密码**一并写入该文件的
  `secrets` 字段。文件名由目标站点推导：取 netloc 并把 `.` 与 `:` 换成 `_`
  （`https://oa.example.com/` → `oa_example_com.json`）。它只应留在本机数据目录
  （`config.py` 会在该目录写入 `*` 规则的 `.gitignore`），**禁止提交、同步、截图或分享**。
  复用它给子项目时，真正被需要的是其中的 Cookie，不是密码；
- **审计规范**：日志只记脱敏账号与加密策略，永不记密码；设置变更（含模式切换）也会记一条；
- **强制核实规则**（步骤 5）：`standard` / `strict` 下抓包中的凭据字段明密文不可区分，禁止假设，
  必须按四层手段核实后再实现；`full` 下可直接观察，但仍建议核对前端 JS 加密策略。

---

## 分析器内置能力

- **噪音标记**（`noise: true`，不删除）：埋点/心跳/面包屑/菜单配置/第三方统计域名，
  生成时默认跳过；
- **命名参数化**：单样本数字段也参数化（`/user/127733/info` → `/user/{user_id}/info`），
  同构自动合并；
- **登录接口识别**：识别「账号+密码换 token」接口（含密码加密策略与 PEM 公钥提取）；
- **站点档案**：可选的 `webapi_extractor/site_profiles/` 支持为已知站点应用语义化工具
  命名与中文描述；仓库不内置任何档案，其它站点走通用推导。

### 判定依据（排障时先看这里）

`analyze_traffic` 的每个端点都带判定结果，**判定依据也会一并写进 `analysis.json`**，
不必猜「它为什么这么判」：

| 判定 | 依据 | 在哪看 |
|---|---|---|
| 是否需要鉴权 | ① 有 `Authorization` 头；② 登录接口（`auth_candidate`）；③ **携带凭据 Cookie** | 端点的 `auth_required` |
| 凭据 Cookie 是哪些 | 三条通道：**名字**（内置标记）/ **行为**（全站覆盖 + 值恒定）/ **形态**（样本稀疏时看值是否像会话凭据） | `auth_metadata.auth_schemes[host].credential_cookie_names` 与 `cookie_evidence`（值即 `name` / `behavior` / `shape`） |
| 端点为何不建议独立生成 | OData 绑定函数（路径形态）或其他标记 | 端点的 `not_callable_reason` |
| 端点为何是噪音 | 内置规则 / 体积频次启发式 / 站点档案 | 端点的 `noise` + `review_reasons` |

> **凭据 Cookie 为什么不用纯名字匹配**：企业内网与 OWA 这类系统的 Cookie 命名没有统一约定
> （`cadata` / `X-OWA-CANARY` / `SPOIDCRL` / `cf_clearance` 都不含 sess/token/auth 之类词根）。
> 只按名字匹配会判成「不需要鉴权」，而后果是**静默的**——生成的工具能 import、能启动、
> 工具列表正常，只有实际调用才 401。因此改为「名字 + 行为 + 形态」三通道：
> 行为通道看「该 Cookie 是否出现在几乎全部请求上、且值恒定」，这正是会话凭据的形态；
> 名字通道作为样本稀疏时的补充。
>
> 代价是**可能多带几个非凭据 Cookie 进鉴权头**（如 `ClientId`）。这个方向是刻意选的：
> 多带一个 Cookie 通常无害，漏判却会让整个工具集全部 401。

## 生成的子 MCP 自带的能力

- **多域名路由 + 类型化签名**（query/path 样本 → `page: int = 1`）。默认值门槛默认是
  **6 个**，全部满足才写入：采样 ≥ 2 次、样本值唯一、长度 ≤ 24、纯 ASCII、不含逗号、
  参数名不属于身份/时间类（user / account / time / date / token / session 等）——目的是
  杜绝把抓包时的真实用户 ID / 时间戳烘进代码。可用设置项 `generate.default_value_gates`
  放宽到 `relaxed`（仍排除身份/时间类）或 `off`（连身份/时间类也用抓包值）。**任何级别下
  `***` 占位符都不会成为默认值**；
- **鉴权按实测 scheme 生成**（Basic / Bearer / Cookie 分别处理）；纯 Cookie 站点不会被
  误写成「公开接口」（有回归测试守护）；
- **登录工具**（**仅当识别到账号密码登录接口时**）：`login()` / `auth_status()`——凭据与
  token 以 **DPAPI 加密**持久化（**仅 Windows**，其它平台退化为仅内存），重启自动恢复，
  **401 自动重登录并重试一次**；密码按前端实测策略加密传输（如 RSA-OAEP + 前端 JS 公钥）；
- **写操作护栏**：非 GET 工具需显式 `confirm=true`，执行写 audit.log；
- **只读诊断**：`tool_catalog`（工具清单 + registry_version）/ `error_log_tail`。

### 续期语义（什么时候才有自动重登录）

`login()` 与 401 自动重登录**只在识别到账号密码登录接口（registry 里的 `auth_login`）时才生成**。
所以：

- **表单 / JSON 登录的站点** —— 有 `login()`，token 过期可自动恢复；
- **纯 Cookie / SSO / 验证码站点** —— **没有自动重登录**。登录态过期后只能重跑一次
  `open_browser_login` 覆盖同一份 auth_state（端点与工具集不受影响，不必重建项目）。

**角色分离**：**IT 管理态**（装本工具）可 diff/merge/regenerate；**用户态**（只拿分发包）
的 server.py **不含任何修改工具集的能力**（没有 registry 写入与再生成代码），AI Agent 只能
调用其中的业务工具与只读诊断。注意：业务写操作工具**仍在**分发包里（带 `confirm=true` 护栏），
被剥离的是「改工具集」的能力，不是「写业务数据」的能力。

---

## 能力边界（做不到什么）

按「最容易被误以为支持」排序。这些不是缺陷清单，而是设计边界——遇到时应改用别的手段。

| 做不到 | 说明 | 代码依据 |
|---|---|---|
| **文件上传** | `multipart/form-data` 的上传体既**不解析为参数**、也**不脱敏**；附件内容不分析 | `analyzer.py`、`bodies.py`（只处理 JSON 与 urlencoded）、`redaction.py` |
| **实时推送** | WebSocket 只记录「建立连接」，**帧内容不采集**；SSE / 流式响应无专门处理 | `capture.py`（仅订阅 `Network.webSocketCreated`） |
| **文件下载** | 无 `Content-Disposition` / 附件专门处理，下载与普通响应同样对待 | 无相关实现 |
| **GraphQL 语义** | 当普通 POST 端点处理，不展开 query / mutation | 无相关实现 |
| **query 分发（`?action=`）** | 同一路径靠 query 区分动作（如 OWA 的 `service.svc?action=GetItem`）不展开：端点按 `(method, host, path)` 归组，路径参数化只认路径段，于是几十个动作会塌缩成一个端点。`analyze_traffic` 的 `unique` 与生成的 `endpoint_count` 会明显偏小 | `analyzer.py`（归组键）+ `project.py` |
| **protobuf / 二进制响应** | 不解码（base64 只用于算长度），拿不到结构化字段 | `capture.py`、`analyzer.py` |
| **大响应拿 Schema** | 默认（`drop`）下超响应上限的响应体**整条丢弃**，该端点没有 `response_schema`。可改用 `capture.over_limit_behavior=truncate` 或上限设 0 来避免（见「设置」一节） | `capture.py` |
| **超大响应的内存占用** | 响应体是**整条读进内存**再判断是否超限的；上限设 0 时单个响应就会占满内存。写入队列有总字节预算（`capture.capture_max_queue_bytes`，超预算丢最旧并计数），但**单条响应本身**没有内存上限 | `capture.py` |
| **纯 Cookie / SSO 站点自动续期** | 没有自动重登录，过期须重新授权（见「续期语义」） | `generator.py`（`if auth_login:`） |
| **无桌面环境** | 抓包与交互式登录必须弹出真实浏览器窗口，只有登录探测是无头的 | `capture.py`、`auth.py`、`probe.py` |
| **非 Windows 的加密持久化** | DPAPI 不可用 → 凭据/token 只在内存，重启不恢复（静默降级） | `generator.py` |

另外两点如实说明：

- **只有你操作过的功能才会被发现**——没点过的接口不会被猜到；
- **不提供验证码 / 登录加密的逆向或绕过**，遇到就走交互式授权（见 `runbook/01-authentication.md`）。

---

## 平台矩阵

抓包与交互式登录必须**有桌面环境**（`headful`），只有 `probe_login` 是无头的。
凭据加密持久化依赖 Windows DPAPI。

| 能力 | Windows | macOS | Linux |
|---|---|---|---|
| 抓包（headful） | ✅ | ✅ 需桌面 | ✅ 需桌面 |
| 交互式登录（headful） | ✅ | ✅ 需桌面 | ✅ 需桌面 |
| 登录探测（headless） | ✅ | ✅ | ✅ |
| 凭据 / token 加密持久化 | ✅ DPAPI | ❌ 仅内存，重启不恢复 | ❌ 仅内存，重启不恢复 |
| 401 自动重登录 | ✅ | 仅当前进程内 | 仅当前进程内 |
| `bootstrap.ps1` / `start_server.py` 的进程脱离 | ✅ | 尽力而为 | 尽力而为 |
| **支持级别** | **完整** | 实验 | 实验 |

`pyproject.toml` 的平台 classifier 与 README 徽章都只声明 Windows，与上表一致；
`bootstrap.sh` 与文档里的 macOS / Linux 命令属"尽力而为"，未做完整验证。

---

## 项目结构

```
WebAPIExtractor/
├─ SKILL.md                     # Agent 操作手册主索引（按步骤照做）
├─ README.md                    # 人类入口：这是什么、怎么用起来
├─ docs/reference.md            # 本文件（技术参考）
├─ runbook/                     # SKILL 的分步模块，按需加载
│                               #   00 环境 / 01 登录 / 02 抓包 / 03 分析 / 04 加密
│                               #   05 生成 / 06 迭代 / 90 参考 / 99 排错
├─ bootstrap.py / .ps1 / .sh    # 环境引导（纯 Python 版免疫受限环境）
├─ start_server.py              # 启动 HTTP 服务的推荐方式（脱离 shell job object）
├─ run_http.py                  # 等价的 HTTP 启动器（勿用后台任务方式直接跑）
├─ mcp_call.py                  # MCP 工具驱动（@file / stdin 传参，404 自愈）
├─ install-agent.ps1            # 装依赖 + Chromium（供 Agent 导入）
├─ package-agent.py / .ps1      # 打包成可分发的 zip（清单一致，产物相同）
├─ pyproject.toml               # 打包元数据（含 license / readme / classifiers）
├─ requirements.txt             # 运行依赖（精确锁定）
├─ requirements-dev.txt         # 开发/测试依赖（含 -r requirements.txt）
├─ LICENSE                      # 自拟使用条款（非 SPDX / OSI）
├─ .gitignore / .gitattributes  # 忽略运行产物；锁定行尾（*.sh 必须为 LF）
├─ .vscode/mcp.json             # 把本服务注册为 stdio MCP（无本机绝对路径）
├─ tests/                       # pytest 套件（42 个文件）
└─ webapi_extractor/
   ├─ __main__.py               # CLI：doctor | serve-http | settings |（默认）stdio
   ├─ server.py                 # MCP Server 与工具注册
   ├─ auth.py                   # 登录流程（用户确认完成，不自动判定）
   ├─ capture.py                # Playwright/CDP 抓包
   ├─ settings.py               # 设置项规范 / 校验 / 优先级（文件 > 环境变量 > 默认）
   ├─ settings_ui.py            # 本地设置页面与 /api/settings
   ├─ analyzer.py               # 参数化 / 噪音标记 / 登录识别
   ├─ crypto_analyzer.py        # 加密检测 + PEM 公钥提取
   ├─ generator.py              # registry 驱动的项目生成
   ├─ project.py                # registry 唯一事实源（diff / merge / export）
   ├─ redaction.py / bodies.py  # 脱敏（四档分级 + 保留形态元数据）/ 请求体解析
   ├─ dialog.py                 # 系统原生确认对话框（登录与抓包共用一份实现）
   ├─ doctor.py                 # 环境自检
   ├─ domain.py / probe.py / proxy_env.py
   ├─ audit.py / storage.py / config.py
   └─ site_profiles/            # 站点档案（可选加载，仓库不内置）
```

---

## 测试

```bash
# pytest 配置在 pyproject.toml（testpaths + asyncio_mode=auto）
uv run --with pytest --with pytest-asyncio --with httpx --with playwright \
       --with fastmcp python -m pytest tests -q

# 装了环境的话直接：
python -m pytest tests -q
```

注意三点：

- **依赖分成两份**：`requirements.txt` 是运行依赖（精确锁定版本），`requirements-dev.txt`
  是开发/测试依赖（`-r requirements.txt` + `pytest` / `pytest-asyncio`）。
  走 bootstrap 的环境会装 dev 那份，可以直接跑；而 `pip install -e .` 只装
  `pyproject.toml` 的 `dependencies`，**不会**装测试运行器 —— 此时需
  `pip install -r requirements-dev.txt`，否则 `asyncio_mode=auto` 会被静默忽略、
  异步用例全部失败。
- 套件是单元级的，**不会启动浏览器**。
- **测试没覆盖什么**（如实说明，别把「没测到」当成「没问题」）：
  - `server.py` 的**会话与抓包类**工具（probe / login / capture / analyze / update_endpoint /
    extract_crypto）仍无测试 —— 它们要真实浏览器；**项目类 4 个工具与 doctor 已覆盖**
    （`tests/test_iterate_tools.py`、`tests/test_doctor.py`，导入 `server.py` 前把数据目录
    指到临时目录，不碰本机 `~/.webapiextractor`）；
  - 迭代链路（`runbook/06-iterate.md`）、用户态隔离、`locked` 拒绝由
    `tests/test_iterate_chain.py` 覆盖（此前无覆盖，本轮补上）；
  - 设置层由 `tests/test_settings_store.py`（优先级 / 校验 / 持久化）、
    `tests/test_settings_ui.py`（页面 API / CSRF / 环源校验 / full 确认）、
    `tests/test_settings_tools.py`（工具层读写与热生效）覆盖；
  - 脱敏分级与 body 上限行为由 `tests/test_redaction_levels.py`、
    `tests/test_body_limits.py` 覆盖（含 full 逐字节原样、strict 只抹值不动结构）；
  - `test_proxy_env.py` 有一条 POSIX-only 用例，在 Windows 上会被 skip（属预期）。
