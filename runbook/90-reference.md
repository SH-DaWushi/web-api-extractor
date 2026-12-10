# 数据目录、环境变量与设置

> 主索引见 `SKILL.md`。查配置/路径、或用户抱怨「内容丢了 / 功能不对」时加载。

## 数据目录

```
~/.webapiextractor/
├─ settings.json                 # 用户设置（页面保存的项）
├─ sessions/<id>/{capture.jsonl, analysis.json, session.json, scripts/}
├─ auth_states/<site_key>.json  # 登录态，**明文**，勿提交/同步/截图
└─ audit.log                    # 工具调用审计（含设置变更与模式切换）
```

> ⚠️ `auth_states/<site_key>.json` 是**明文**文件：Cookie 原样保存，`http_login` 默认还会把
> 账号与密码写进 `secrets` 字段。文件名取 netloc 并把 `.` / `:` 换成 `_`
> （`oa.example.com` → `oa_example_com.json`）。字段说明与脱敏范围见
> `docs/reference.md` 的「安全设计」。
>
> ⚠️ 若某个会话是 `full`（完整保留）模式抓的，`capture.jsonl` 里就是**真实凭据与业务数据**，
> 与 `auth_states` 同等敏感。`session.json` 的 `redaction_full` / `redaction_level` 可判定。

## 设置：优先级与读写

**优先级：`settings.json` > 环境变量 > 内置默认。**

| 目的 | 做法 |
|---|---|
| 查当前设置 | MCP 工具 `get_settings`（返回 `level`、`values`、每项来源、`full` 标记） |
| 改设置 | MCP 工具 `update_settings(level=…, values={…})`，保存即生效 |
| 让用户自己改 | 打开 `http://127.0.0.1:8422/settings`（与 MCP 同端口、同进程） |
| 服务没在跑 / stdio 模式 | `python -m webapi_extractor settings`（默认 8423，可 `--no-browser`） |

**生效范围**：新建的抓包会话立即用新设置；进行中的会话沿用创建时的快照；`analyze_traffic`
与 `generate_mcp_server` 每次调用都读当前值。

> 硬规则：**不要擅自切到 `full`**。只在该用户明确要求、并确认用的是测试账号与测试数据时才切，
> 且必须传 `acknowledge_full=true`。

## 用户抱怨「内容丢了」时的对照表

| 现象 | 设置项 | 合理取值 |
|---|---|---|
| 端点没有 `response_schema`、生成的工具无结构化响应 | `capture.response_body_limit` | 调大，或 `0`（不限制） |
| 同上，但不想让 capture.jsonl 无限变大 | `capture.over_limit_behavior` | `truncate` |
| 生成的工具参数几乎全是 `None`，没继承抓包里的值 | `generate.default_value_gates` | `relaxed`（仍排除身份/时间类） |
| 生成的 FetchXML 工具查不到业务想要的数据 | `generate.fetchxml_keep_filters` | `true` |
| 埋点/轮询端点被生成成了工具 | `generate.include_noise` | `false`（默认） |
| 真正的业务端点被误判成噪音、没生成 | `generate.include_noise`；或关 `analysis.builtin_noise_rules` | `true` |
| 看不到密码是明文还是密文（步骤 5 难核实） | `redaction.level` | `full`（**仅限测试数据**） |
| 要把抓包给别人看，但 URL/响应体里有敏感值 | `redaction.level` | `strict` |

## 环境变量

完整清单见 **`docs/reference.md` 的「数据目录与环境变量」**一节（含脱敏级别、超限行为、
噪音阈值等）。这里不再重复维护 —— 两处各存一份表正是上轮出现漂移的原因。
实现见 `webapi_extractor/settings.py` 的 `ENV_KEYS`；**例外**：`WEB_API_EXTRACTOR_DATA`
决定数据根目录，在 `config.py` 读取。

> 环境变量只在**该项从未被设置页保存过**时生效；一旦在页面上保存，就以页面为准（页面会显示
> 「来自环境变量」徽标提示当前来源）。
