# Technical Reference

> **English** | [简体中文](reference.md)
>
> For developers and operators. For a quick start see [README.en.md](../README.en.md);
> for the agent's operating procedure see [SKILL.md](../SKILL.md).

---

## Traditional development vs using this skill

For integrating a system that has only a web UI and no API, here is where the two paths diverge —
**red boxes are what you do yourself, green boxes are what the tool finishes on its own**:

```mermaid
flowchart TB
    subgraph T["Traditional — you do 4 steps yourself"]
        direction TB
        T1["① Find API docs<br/>(usually do not exist)"] --> T2["② Dig through F12<br/>request by request, guess params"]
        T2 --> T3["③ Write auth yourself<br/>Cookie / Basic / password encryption"]
        T3 --> T4["④ Hand-write glue code → integrate"]
        T4 -.->|system changes| T5["Redo almost everything"]
        T4 -.->|session expires| T6["Implement it again"]
    end
    subgraph S["This skill — you do 2 steps yourself"]
        direction TB
        S1["① Log in<br/>(once, in a real browser)"] --> S2["② Use the target features once<br/>click through as usual"]
        S2 --> S3["Done automatically; not your concern:<br/>capture → parameterization / schemas / noise tagging<br/>credential redaction / crypto detection<br/>→ generate a runnable project"]
        S3 -.->|system changes| S4["Walk through it again → diff → merge<br/>patch only the differences"]
        S3 -.->|session expires| S5["Re-authorize once<br/>overwrite the same session"]
    end
    T4 --> D["Ship"]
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

> **Reading it**: red boxes = what you do by hand (traditional **4** steps → this skill **2** steps,
> and those 2 are just "log in" and "use the site as usual" — no code involved);
> green = fully automatic, not your concern; dashed red = what the traditional path costs you when
> the system changes or the session expires (a redo), dashed blue = what this skill costs (patching
> the differences).
> Both paths end at the same step, "Ship" — the difference is only **how much you do by hand before that**.

### What exactly is saved

| Traditional | With this skill |
|---|---|
| Dig through F12 by hand, copy curl commands | Use the site normally in a browser; every request/response is recorded automatically |
| Guess at docs, trial-and-error on parameters | Parameter structure and request/response schemas are derived from real traffic; structurally identical endpoints merge automatically (`/user/123` + `/user/456` → `/user/{user_id}`) |
| Session state, tokens, and password-encryption logic are hard to reproduce | Login endpoints are recognized (including the password encryption strategy and public-key extraction); the generated MCP ships with `login()`, encrypted credential persistence, and 401 auto re-login (**only when a login endpoint is recognized**; pure-Cookie / SSO sites use interactive authorization, see "Renewal semantics") |
| Even with the endpoints you still hand-write glue code | A registry project is generated directly: multi-host routing, typed parameters, measured auth, write guardrails, smoke test |
| Captured data contains sensitive information and needs manual cleaning | Redaction happens at record time (values erased, but length/shape metadata kept so plaintext and ciphertext remain distinguishable); credentials/tokens use OS-level encrypted storage |
| Missed endpoints mean starting over | Registry incremental iteration: capture another round → diff → merge → regenerate |

### The essential difference

The traditional path takes **documentation and guesswork** as input. This skill takes
**what you actually did** as input. That determines three things:

- **No documentation needed** — systems without API docs work just as well, including internal
  systems behind CAPTCHAs, SMS verification, or SSO
  (those go through interactive authorization and get **no automatic re-login**);
- **No guessing at parameters** — parameter structure comes from real traffic, not from
  reverse-engineering JavaScript;
- **Cheap to keep up to date** — endpoints are only marked `unseen_since` and are **never
  deleted automatically**, so you merge incrementally instead of rebuilding.

---

## Installation forms

**A. Import as a skill (recommended — this is the path a user takes)** — drag the skill folder
(or the `web-api-extractor-agent.zip` import package) into your AI assistant's **Skills** settings
page; or drop it straight into the conversation and let the agent install it.
**A user installs no library and runs no command**; the first-run environment (including the browser
engine) is set up by the agent (see "Environment setup" below).

Inside the skill folder, `SKILL.md`, `runbook/`, `bootstrap.*`, `start_server.py` and `mcp_call.py`
are all files **consumed by the agent**; `docs/reference.en.md` (this file, with the Chinese
original at `docs/reference.md`) is the human-facing
technical documentation. `web-api-extractor-agent.zip` is built by `package-agent.py`
(cross-platform) or `package-agent.ps1` (Windows) — the two scripts have identical manifests and
identical output, so either will do; the contents match the skill folder.
**Official packages are attached to GitHub Releases** (from `v0.1.0` onward, each tag carries its own
zip), so users can just download one instead of pulling the repository and packaging it themselves.

Before publishing, pass `--verify`: it **unpacks the built zip into a temporary directory and runs the
tests there**, confirming that the thing you are actually shipping works — not merely that the
repository source does (the package is a subset, with different paths and dependencies):

```bash
python package-agent.py --verify
```

**B. Working from source (doing it yourself / secondary development)** — everything below this point
is for that audience. **This project is not published to PyPI, so you must work from source.**

```bash
git clone https://github.com/SH-DaWushi/web-api-extractor.git
cd web-api-extractor
```

Editable install as a Python library:

```bash
pip install -e .
python -m playwright install chromium
```

The entry points are then `web-api-extractor` (stdio, see `[project.scripts]` in `pyproject.toml`)
and `python -m webapi_extractor serve-http`; the repository-local driver scripts (`mcp_call.py`,
`start_server.py`, …) are not in the package. Note that `pip install -e .` does **not** install a
test runner — running the tests needs `pytest` / `pytest-asyncio` installed separately, otherwise
`asyncio_mode=auto` is silently ignored (see "Tests").

### Environment setup

```bash
# Recommended: pure-Python bootstrap (immune to restricted environments,
# does not depend on PowerShell/bash)
python bootstrap.py

# Or the platform scripts (create an isolated .venv, install deps + Chromium, self-check)
powershell -ExecutionPolicy Bypass -File .\bootstrap.ps1   # Windows
bash ./bootstrap.sh                                        # macOS / Linux
```

> `bootstrap.sh` and the macOS / Linux commands are "best effort" and have not been fully verified;
> see "Platform matrix" for the fully supported platforms.

If the environment is already set up, just run the check:

```bash
python -m webapi_extractor doctor             # deps / Chromium / data dir / port
python -m webapi_extractor doctor --install   # check and install whatever is missing
```

Requirements: Python ≥ 3.10, `fastmcp / httpx / playwright` + the Playwright Chromium engine.

---

## Starting the server

```bash
# HTTP transport (recommended): always use start_server.py
python start_server.py              # listens on http://127.0.0.1:8422/mcp
python start_server.py --status     # status (port / PID / log)
python start_server.py --stop       # stop
python start_server.py --port 8423  # use another port

# Or stdio (for an MCP client to launch directly):
python -m webapi_extractor
```

> ⚠️ **Do not run `run_http.py` as a background task of the host shell** — the script's own
> docstring says the same. The process stays inside the host shell's job object, so when the host
> reclaims the shell, the service is killed along with the Chromium it launched: the browser window
> **flashes and disappears**, the port stops listening, and the end of the log looks completely
> normal — very easy to misdiagnose as "the target site is broken".
> `start_server.py` uses `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP |
> CREATE_BREAKAWAY_FROM_JOB` to fully detach the service, and writes the log and PID to disk.

### Calling the tools

If the host environment has registered this skill's MCP tools, call them directly. Otherwise use the
bundled driver script:

```bash
python mcp_call.py probe_login '{"url":"https://example.com/"}'
# For complex arguments (including Windows paths) pass a file or stdin, to avoid shell quoting issues:
python mcp_call.py start_capture @args.json
echo '{...}' | python mcp_call.py start_capture -
```

`mcp_call.py` caches the session id in `.mcp_session`, so repeated calls reuse the same server
process (session state lives in memory). **Restarting the service mid-way invalidates the cached
session**, but the driver detects this and re-initializes the session, retrying once
(`.mcp_session` self-heals; see `_is_stale` in `mcp_call.py`).

> **Windows argument passing**: use forward slashes in JSON paths (`C:/dir/file.json`) —
> backslashes break JSON escaping.

---

## Tool list (23)

| Stage | Tools | Purpose |
|---|---|---|
| Settings | `get_settings` / `update_settings` | Read / change every setting (redaction level, size limits, …); takes effect immediately |
| Probe | `probe_login` | Determine how a site authenticates (SPA-friendly, probes for the login entry point) |
| Login | `http_login` / `open_browser_login` / `get_login_status` / `confirm_login` / `request_login_confirm_dialog` | Form login / interactive login / poll progress / **user confirms login is complete** / system-dialog fallback confirmation |
| Capture | `start_capture` / `get_capture_status` / `stop_capture` / `resume_capture` / `confirm_login_ready` / `request_capture_confirm_dialog` | Start / inspect / stop / resume capture / confirm logged in and begin recording / same, but let the user answer via a system dialog |
| Sessions | `list_sessions` | List historical sessions |
| Analysis | `analyze_traffic` / `update_endpoint` | Compact summary + auth scheme / annotate endpoint descriptions |
| Crypto | `extract_crypto_logic` | Encryption detection: URL parameter signals + ciphertext shape + JS public key |
| Generate | `generate_mcp_server` | Generate a registry project |
| Iterate | `diff_capture` / `merge_capture` / `regenerate_server` / `export_project` | Read-only diff / confirmed merge (version+1) / regenerate from registry / export the user-mode distribution package |

### Tool argument quick reference (the hand-off key, and arguments that are easy to miss)

- `endpoints[].endpoint_id` returned by `analyze_traffic` is the **hand-off key**: both
  `update_endpoint` and `generate_mcp_server(endpoint_ids=[...])` take it. Omitting `endpoint_ids`
  generates every endpoint.
- `update_endpoint(session_id, endpoint_id, description=None, notes=None)`: `notes` is free-text
  commentary, kept separate from `description` (the tool description, which goes into the generated
  project's tool list).
- `generate_mcp_server(..., endpoint_ids=None, language="python", framework="fastmcp")`:
  currently only python + fastmcp are supported; any other value errors out.
- `merge_capture(..., endpoint_keys=None, allow_auth_change=False)`: `endpoint_keys` looks like
  `["GET|api.example.com|/pets"]`; **a change of auth scheme requires explicitly passing
  `allow_auth_change=true`**.
- `http_login(url, username, password, login_endpoint=None)`: only when `login_endpoint` is given
  does it log in via JSON POST; otherwise it submits the first form on the landing page.
- `start_capture(url, auth_state_path=None, session_id=None)`: `session_id` may be chosen by the caller.
- `generate_mcp_server(..., include_noise=None, overwrite=False)`: pass `true` to include
  noise-marked endpoints in this one run (overriding the `generate.include_noise` setting); omit it
  to use the setting. It **refuses to overwrite an existing project by default** (returns
  `project_exists`) — update incrementally with `merge_capture`; pass `overwrite=true` only to
  rebuild from scratch (a `locked` project is still refused).
- `update_settings(level=None, values=None, acknowledge_full=False)`: `level` changes only the
  redaction level, `values` patches individual keys (see `get_settings`); switching to `full`
  **requires** `acknowledge_full=true`.

---

## Settings (settings.json and the local settings page)

Every security-versus-usability trade-off used to be hard-coded, and changing any of them meant
restarting the service. They are now settings: configurable, editable from a local page, and applied
without a restart.

### Opening the settings page

```bash
# Recommended: while the service is running, open this address (same port, same process as MCP)
#   http://127.0.0.1:8422/settings

# stdio mode / service not running: start a standalone settings page (default 8423)
python -m webapi_extractor settings
python -m webapi_extractor settings --no-browser --port 8424
```

The page listens on **127.0.0.1** only, checks that every request comes from a loopback address, and
requires a per-page token on mutations (blocking cross-site requests from other local web pages). It
is **not** a remote admin interface — do not expose it with `--host 0.0.0.0`.

### File and precedence

```
~/.webapiextractor/settings.json     # schema_version + values
```

Precedence: **settings.json > environment variables > built-in defaults**.

- Keys saved from the page win;
- Keys never saved still honour environment variables, so existing scripted setups keep working;
- The page badges every key supplied by an environment variable; saving takes it over;
- Only keys that differ from the defaults are written, so new defaults shipped by an upgrade are
  not frozen by an old full-file snapshot.

### When changes apply

- **Newly started capture sessions** use the new settings immediately;
- **Running sessions** keep the snapshot taken when they were created (a single capture never ends up
  half-redacted);
- **Analysis and generation** read the current settings on every call.

Each session records its `redaction_level` and `capture_settings`, so you can always tell in which
mode a capture was taken.

### Redaction levels

| Level | Request-body secrets | Authorization / Cookie | URL query | JSON response body | Use it for |
|---|---|---|---|---|---|
| `full` | kept | kept | kept | kept | **Test account + test data** when you need the real values to make features work |
| `standard` (default) | masked | masked (scheme / cookie names kept) | kept | kept | Everyday capture (= the previous behaviour) |
| `strict` | masked | masked | masked | masked | Sharing capture data with someone else |
| `custom` | per switch | per switch | per switch | per switch | Fine-grained control |

At every level, masked values still produce `redaction_meta` (`len` / `shape`), so **ciphertext
detection does not depend on whether redaction happened** — including in `full` mode.

> ⚠️ **The cost of `full`**: `capture.jsonl` will contain real accounts, passwords, tokens and
> business data verbatim. Switching to it requires an explicit acknowledgement and is written to the
> audit log. **Use test accounts and test data only**; before sharing, switch back to `standard` and
> capture again, or clean the file by hand. Sessions captured this way are flagged in `session.json`,
> `get_capture_status`, `analyze_traffic`, and the generated project's README.

### Size and capture

| Setting | Default | Meaning |
|---|---|---|
| `capture.response_body_limit` | 262144 | Response body ceiling in bytes. **0 = unlimited** |
| `capture.over_limit_behavior` | `drop` | Over the ceiling: `drop` discards the body / `truncate` keeps the first N bytes / `store` keeps everything |
| `capture.script_save_limit` | 2097152 | Per-script retention limit. 0 = unlimited |
| `capture.idle_timeout_seconds` | 300 | Idle auto-pause |
| `capture.max_sessions` | 3 | Concurrent capture sessions |
| `probe.timeout_ms` | 15000 | Login probe timeout |

Previously an over-limit body was **dropped entirely**, so that endpoint never got a
`response_schema`. You can now choose `truncate` (some content beats none) or set the ceiling to 0.
If list/report endpoints on your target site always exceed the default, this is the first thing to change.

### Analysis and generation

| Setting | Default | Meaning |
|---|---|---|
| `analysis.noise_response_bytes` | 1048576 | Endpoint flagged for review past this cumulative size |
| `analysis.noise_sample_count` | 50 | Endpoint flagged for review past this sample count |
| `analysis.builtin_noise_rules` | true | Built-in telemetry-domain / framework-path rules |
| `generate.include_noise` | false | Include noise endpoints when generating (override per call) |
| `generate.default_value_gates` | `strict` | Default-value gates: `strict` / `relaxed` / `off` |
| `generate.fetchxml_keep_filters` | false | Keep the FetchXML filters seen during capture |
| `generate.write_confirm` | true | Non-GET tools require `confirm=true` |

`default_value_gates` in detail:

- `strict` (default, = the previous behaviour): at least 2 samples, one distinct value, ≤ 24 chars,
  pure ASCII, no comma, and the parameter is not identity/time-like;
- `relaxed`: lifts the length/ASCII/comma/single-sample limits, still excludes identity/time params;
- `off`: bakes stable values as-is, identity/time included — real data ends up in the package.

At every level the **`***` placeholder is never baked into a default** — it is a redaction marker,
not a real value.

---

## Typical workflow

The numbering matches the 7 steps in [`SKILL.md`](../SKILL.md).

```
1. bootstrap → doctor                            environment setup (once per machine)
2. probe_login(url)                              determine auth requirements
   open_browser_login(url)                       open browser → user completes login
   → ask the user → confirm_login(login_session_id)   completion is user-confirmed, never automatic
3. start_capture(url, auth_state_path)           start capture with the saved session
   ↳ user operates the target features normally   (walk through every feature you want as a tool)
   ↳ stop_capture(session_id)                     finish collecting
4. analyze_traffic(session_id)                   compact summary: noise tagging / param naming / login detection
5. Verify credentials and encryption (mandatory, never skip)   credential values are always ***; never assume plaintext
6. generate_mcp_server(session_id, dir, endpoint_ids)   generate the registry project
7. diff_capture → merge_capture → regenerate_server → export_project   continuous iteration
```

**Continuous iteration (a missed API does not mean starting over)**: for the command sequence and
caveats see [`runbook/06-iterate.md`](../runbook/06-iterate.md); this section only defines the
semantics — `registry.json` is maintained by merge, each merge bumps `version+1`, and endpoints
missed in a round are only marked `unseen_since` (**never deleted automatically**).

> Remember: capture records **real user operations** — whatever you operate is what gets discovered.

---

## Data directory and environment variables

```
~/.webapiextractor/
├─ sessions/<id>/          # per capture: capture.jsonl / analysis.json / session.json / scripts/
├─ auth_states/<site_key>.json   # session state (**plaintext**, never commit/sync/screenshot); filename rules in "Security design"
└─ audit.log               # tool-call audit log
```

This table is the **complete and authoritative list** of environment variables; the implementation
is in `webapi_extractor/settings.py` (`ENV_KEYS`) — **exception**: `WEB_API_EXTRACTOR_DATA` picks the
data root and is read in `config.py`.

**Precedence: settings.json > environment variables > built-in defaults.** Keys saved from the
settings page win; keys never saved still honour environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `WEB_API_EXTRACTOR_DATA` | `~/.webapiextractor` | Data root directory |
| `WEB_API_EXTRACTOR_REDACTION_LEVEL` | `standard` | Redaction level: full / standard / strict / custom |
| `WEB_API_EXTRACTOR_RESPONSE_LIMIT` | `262144` | Response body ceiling (bytes, 0 = unlimited) |
| `WEB_API_EXTRACTOR_OVER_LIMIT_BEHAVIOR` | `drop` | Over-limit behaviour: drop / truncate / store |
| `WEB_API_EXTRACTOR_IDLE_TIMEOUT` | `300` | Pause after inactivity (seconds) |
| `WEB_API_EXTRACTOR_MAX_SESSIONS` | `3` | Max concurrent capture sessions |
| `WEB_API_EXTRACTOR_PROBE_TIMEOUT` | `15000` | Login probe timeout (milliseconds) |
| `WEB_API_EXTRACTOR_NOISE_RESPONSE_BYTES` | `1048576` | Cumulative response bytes per endpoint above which it is flagged for review |
| `WEB_API_EXTRACTOR_NOISE_SAMPLE_COUNT` | `50` | Sample count per endpoint above which it is flagged for review |
| `WEB_API_EXTRACTOR_INCLUDE_NOISE` | `false` | Include noise endpoints when generating |
| `WEB_API_EXTRACTOR_DEFAULT_VALUE_GATES` | `strict` | Default-value gates: strict / relaxed / off |

### Data directory size, and what the response limit really means

- **The default behaviour of the response limit is still an all-or-nothing drop**:
  `capture.response_body_limit` (default 256 KB) is measured on the **decoded** byte count; under
  `drop` an over-limit body is not recorded at all, leaving only `size` / `body_truncated` /
  `body_dropped` metadata — **the consequence is that this endpoint gets no `response_schema`**.
  You can now switch to `truncate` (keep the first N bytes) or set the ceiling to `0` (unlimited);
  see the Settings section.
- **`capture.jsonl` only appends — no rotation, no retention period**: responses for static assets
  (images / JS / CSS) are written too, so long sessions keep growing and need manual cleanup. Setting
  the ceiling to 0 makes it grow far faster — that is the price of full preservation. Script
  responses are additionally saved under `sessions/<id>/scripts/` (first 2 MB each by default;
  `capture.script_save_limit`, 0 = unlimited; crypto detection extracts PEM public keys from there).
- **Analysis reads the whole file into memory**: `analyze_traffic` loads the entire `capture.jsonl`,
  so very large files consume significant memory.

---

## Security design

- **Redaction preserves shape**: credential values become `***`, but length/shape metadata is kept
  (`len` / `shape` = `base64` / `hex` / `plain`) — downstream code can tell ciphertext from plaintext
  without seeing the value. The ciphertext test is `shape ∈ {base64, hex}` and `len >= 128`, and
  **does not rely on any fixed length constant** (different algorithms and key sizes produce
  different lengths);
- **Redaction is configurable, and the defaults match the previous behaviour**: at the `standard`
  level only **request**-side JSON bodies and form-encoded bodies are cleaned (and `authorization`
  keeps its scheme while `cookie` keeps the cookie names). The following are **not redacted**:
  - **URLs are recorded verbatim** — a token in the query string stays in `capture.jsonl` and
    `analysis.json` (only the `strict` level masks it);
  - **Response bodies are recorded verbatim** (only size-checked; only the `strict` level masks
    credential fields inside JSON bodies);
  - **Request bodies that are neither JSON nor form-encoded are not redacted**
    (`multipart/form-data`, XML, and some plain text are preserved as-is);
- **The `full` level redacts nothing at all**: everything listed above, plus request bodies and auth
  headers, lands on disk verbatim. It requires an explicit acknowledgement, and both the session and
  the generated project carry warnings — see the Settings section;
- **Generated sub-projects never store plaintext credentials**: leaving `.env` empty is enough;
  after a successful `login()`, credentials and tokens are persisted with **DPAPI encryption**
  (`cred_cache.bin` / `token_cache.bin`, decryptable only by the same Windows user;
  **on non-Windows this degrades to in-memory only** and does not survive a restart), with 401 auto
  re-login (only when a login endpoint was recognized);
- **This tool's own session state is plaintext**: in `auth_states/<site_key>.json`, the cookies saved
  by `open_browser_login` are plaintext, and `http_login` by default also writes the **username and
  password** into its `secrets` field. The filename is derived from the target site: take the netloc
  and replace `.` and `:` with `_` (`https://oa.example.com/` → `oa_example_com.json`). It should only
  ever live in the local data directory (`config.py` writes a `*`-rule `.gitignore` into that
  directory) — **never commit, sync, screenshot or share it**. When reusing it for a sub-project, the
  cookies are what is actually needed, not the password;
- **Audit discipline**: logs record only redacted accounts and encryption strategies, never passwords;
- **Mandatory verification rule** (step 5): plaintext and ciphertext are indistinguishable in a
  capture, so never assume — verify via the four means before implementing.

---

## Built-in analyzer capabilities

- **Noise tagging** (`noise: true`, nothing is deleted): analytics/heartbeat/breadcrumb/menu-config
  endpoints and third-party tracking hosts; skipped by default at generation time;
- **Named parameterization**: even single-sample numeric segments are parameterized
  (`/user/127733/info` → `/user/{user_id}/info`), with structurally identical endpoints merged
  automatically;
- **Login endpoint detection**: recognizes "username + password for a token" endpoints (including
  the password encryption strategy and PEM public-key extraction);
- **Site profiles**: the optional `webapi_extractor/site_profiles/` lets known sites apply semantic
  tool naming and Chinese descriptions; the repository ships no profiles, and other sites fall back
  to generic derivation.

### How decisions are made (check here first when debugging)

Every endpoint from `analyze_traffic` carries its verdict, and **the basis for each verdict is
written into `analysis.json`**, so you never have to guess why something was decided:

| Verdict | Basis | Where |
|---|---|---|
| Whether auth is required | ① an `Authorization` header; ② a login endpoint (`auth_candidate`); ③ **credential cookies present** | endpoint's `auth_required` |
| Which cookies are credentials | Three channels: **name** (built-in markers) / **behaviour** (near-full-site coverage + constant value) / **shape** (when samples are sparse, does the value look like a session credential) | `auth_metadata.auth_schemes[host].credential_cookie_names` and `cookie_evidence` (values: `name` / `behavior` / `shape`) |
| Why an endpoint is not independently callable | OData bound function (path shape) or other flags | endpoint's `not_callable_reason` |
| Why an endpoint is noise | Built-in rules / size-and-frequency heuristic / site profile | endpoint's `noise` + `review_reasons` |

> **Why credential cookies are not matched by name alone**: intranet systems and OWA have no
> naming convention — `cadata`, `X-OWA-CANARY`, `SPOIDCRL` and `cf_clearance` contain none of the
> usual sess/token/auth roots. Name-only matching marks endpoints as "no auth required", and the
> consequence is **silent**: the generated project imports, starts and lists its tools normally,
> and only fails with 401 when actually called. Hence the three channels: the behavioural one asks
> "does this cookie appear on nearly every request with a constant value?" — which is exactly the
> shape of a session credential — while name matching remains the fallback for sparse samples.
>
> The cost is that **a few non-credential cookies may be sent along** (e.g. `ClientId`). That
> direction is deliberate: sending one extra cookie is usually harmless, whereas missing one makes
> the whole tool set return 401.

## Capabilities of the generated sub-MCP

- **Multi-host routing + typed signatures** (query/path samples → `page: int = 1`). By default there
  are **6** default-value gates and all must hold: at least 2 samples, unique sampled values,
  length ≤ 24, pure ASCII, no commas, and a parameter name that is not identity/time-like
  (user / account / time / date / token / session, etc.) — the point being to keep real user IDs and
  timestamps from the capture out of the code. The `generate.default_value_gates` setting relaxes this
  to `relaxed` (still excludes identity/time params) or `off` (bakes identity/time values too). **At
  every level the `***` placeholder never becomes a default**;
- **Auth generated from the scheme actually observed** (Basic / Bearer / Cookie handled separately);
  a pure-Cookie site is never misreported as a "public endpoint" (guarded by a regression test);
- **Login tools** (**only when an account/password login endpoint is recognized**):
  `login()` / `auth_status()` — credentials and tokens persisted with **DPAPI encryption**
  (**Windows only**; other platforms degrade to in-memory), restored automatically after a restart,
  with **401 auto re-login and one retry**; passwords are transmitted using the encryption strategy
  measured on the frontend (e.g. RSA-OAEP with the frontend's JS public key);
- **Write guardrails**: non-GET tools require an explicit `confirm=true` and write to audit.log;
- **Read-only diagnostics**: `tool_catalog` (tool list + registry_version) / `error_log_tail`.

### Renewal semantics (when automatic re-login exists at all)

`login()` and 401 auto re-login are generated **only when an account/password login endpoint is
recognized** (an `auth_login` entry in the registry). Therefore:

- **Sites with form / JSON login** — they have `login()`, and an expired token recovers automatically;
- **Pure-Cookie / SSO / CAPTCHA sites** — **no automatic re-login**. Once the session expires you can
  only re-run `open_browser_login` to overwrite the same auth_state (endpoints and the tool set are
  unaffected; no need to rebuild the project).

**Role separation**: the **IT admin role** (the one who installs this tool) can diff/merge/regenerate;
the **user role** (whoever only gets the distribution package) runs a server.py that has **no ability
to modify the tool set** (no registry writes, no regeneration code), so an AI agent can only call the
business tools in it and read diagnostics. Note: the business *write* tools **are still present** in
the distribution package (with the `confirm=true` guardrail) — what is stripped is the ability to
change the tool set, not the ability to write business data.

---

## Capability boundaries (what it cannot do)

Ordered by "most likely to be mistaken for supported". These are design boundaries, not a bug list —
when you hit one, use a different approach.

| Cannot | Why | Code |
|---|---|---|
| **File upload** | A `multipart/form-data` upload body is **neither parsed into parameters nor redacted**; attachment contents are not analyzed | `analyzer.py`, `bodies.py` (handles only JSON and urlencoded), `redaction.py` |
| **Real-time push** | WebSockets are recorded only as "a connection was established"; **frame contents are not captured**, and SSE / streaming responses get no special handling | `capture.py` (subscribes only to `Network.webSocketCreated`) |
| **File download** | No `Content-Disposition` / attachment handling; downloads are treated like ordinary responses | No implementation |
| **GraphQL semantics** | Treated as an ordinary POST endpoint; queries / mutations are not expanded | No implementation |
| **Query-based dispatch (`?action=`)** | Actions distinguished by a query parameter on one path (e.g. OWA's `service.svc?action=GetItem`) are not expanded: endpoints are grouped by `(method, host, path)` and path parameterisation only looks at path segments, so dozens of actions collapse into a single endpoint. `unique` from `analyze_traffic` and the generated `endpoint_count` will look suspiciously small | `analyzer.py` (grouping key) + `project.py` |
| **protobuf / binary responses** | Not decoded (base64 is used only to compute length), so no structured fields | `capture.py`, `analyzer.py` |
| **Schemas for large responses** | By default (`drop`) a response over the ceiling is **dropped entirely**; that endpoint has no `response_schema`. Switch `capture.over_limit_behavior` to `truncate` or set the ceiling to 0 to avoid it (see Settings) | `capture.py` |
| **Memory for very large responses** | A response body is **read into memory whole** before the ceiling is applied; with a ceiling of 0 a single response can occupy all of it. The write queue has a total byte budget (`capture.capture_max_queue_bytes`, oldest events dropped and counted), but an individual response has no memory cap | `capture.py` |
| **Automatic renewal for pure-Cookie / SSO sites** | No automatic re-login; expiry requires re-authorizing (see "Renewal semantics") | `generator.py` (`if auth_login:`) |
| **Machines without a desktop** | Capture and interactive login must open a real browser window; only login probing is headless | `capture.py`, `auth.py`, `probe.py` |
| **Encrypted persistence on non-Windows** | DPAPI is unavailable → credentials/tokens stay in memory and do not survive a restart (a silent degradation) | `generator.py` |

Two more points, stated plainly:

- **Only the features you actually operated will be discovered** — endpoints you never clicked are
  not guessed;
- **No reverse-engineering or bypassing of CAPTCHAs or login encryption is provided** — when you hit
  one, you go through interactive authorization (see `runbook/01-authentication.md`).

---

## Platform matrix

Capture and interactive login require a **desktop environment** (`headful`); only `probe_login` is
headless. Encrypted credential persistence depends on Windows DPAPI.

| Capability | Windows | macOS | Linux |
|---|---|---|---|
| Capture (headful) | ✅ | ✅ needs a desktop | ✅ needs a desktop |
| Interactive login (headful) | ✅ | ✅ needs a desktop | ✅ needs a desktop |
| Login probing (headless) | ✅ | ✅ | ✅ |
| Encrypted credential / token persistence | ✅ DPAPI | ❌ memory only, lost on restart | ❌ memory only, lost on restart |
| 401 auto re-login | ✅ | current process only | current process only |
| Process detachment for `bootstrap.ps1` / `start_server.py` | ✅ | best effort | best effort |
| **Support level** | **Full** | Experimental | Experimental |

`pyproject.toml`'s platform classifier and the README badge both declare Windows only, consistent
with the table above; `bootstrap.sh` and the macOS / Linux commands in the docs are "best effort"
and have not been fully verified.

---

## Project structure

```
web-api-extractor/
├─ SKILL.md                     # Agent runbook index (follow step by step)
├─ README.md / README.en.md     # Human entry point: what this is, how to get started
├─ docs/reference.md            # Technical reference (Chinese)
├─ docs/reference.en.md         # This file
├─ runbook/                     # SKILL's per-step modules, loaded on demand
│                               #   00 env / 01 auth / 02 capture / 03 analyze / 04 crypto
│                               #   05 generate / 06 iterate / 90 reference / 99 troubleshooting
├─ bootstrap.py / .ps1 / .sh    # Environment bootstrap (pure-Python version is immune to restricted envs)
├─ start_server.py              # The recommended way to start the HTTP service (escapes the shell job object)
├─ run_http.py                  # Equivalent HTTP launcher (do not run it as a background task)
├─ mcp_call.py                  # MCP tool driver (@file / stdin arguments, 404 self-healing)
├─ install-agent.ps1            # Install deps + Chromium (for agent import)
├─ package-agent.py / .ps1      # Package into a distributable zip (identical manifests, identical output)
├─ pyproject.toml               # Packaging metadata (incl. license / readme / classifiers)
├─ requirements.txt             # Runtime dependencies (exact pins)
├─ requirements-dev.txt         # Dev/test dependencies (includes -r requirements.txt)
├─ LICENSE                      # Custom terms of use (not SPDX / OSI)
├─ .gitignore / .gitattributes  # Ignore runtime artifacts; pin line endings (*.sh must be LF)
├─ .vscode/mcp.json             # Registers this server as a stdio MCP server (no absolute local paths)
├─ tests/                       # pytest suite (42 files)
└─ webapi_extractor/
   ├─ __main__.py               # CLI: doctor | serve-http | settings | (default) stdio
   ├─ server.py                 # MCP server and tool registration
   ├─ auth.py                   # Login flows (user-confirmed completion, never automatic)
   ├─ capture.py                # Playwright/CDP capture
   ├─ settings.py               # Setting spec / validation / precedence (file > env > default)
   ├─ settings_ui.py            # Local settings page and /api/settings
   ├─ analyzer.py               # Parameterization / noise tagging / login detection
   ├─ crypto_analyzer.py        # Encryption detection + PEM public-key extraction
   ├─ generator.py              # Registry-driven project generation
   ├─ project.py                # Registry single source of truth (diff / merge / export)
   ├─ redaction.py / bodies.py  # Redaction (four levels, shape metadata kept) / request body parsing
   ├─ dialog.py                 # Native OS confirmation dialog (shared by login and capture)
   ├─ doctor.py                 # Environment self-check
   ├─ domain.py / probe.py / proxy_env.py
   ├─ audit.py / storage.py / config.py
   └─ site_profiles/            # Site profiles (optional, none ship in the repository)
```

---

## Tests

```bash
# pytest config lives in pyproject.toml (testpaths + asyncio_mode=auto)
uv run --with pytest --with pytest-asyncio --with httpx --with playwright \
       --with fastmcp python -m pytest tests -q

# Or if the environment is already set up:
python -m pytest tests -q
```

Three things to note:

- **Dependencies are split in two files**: `requirements.txt` holds the runtime dependencies
  (exact pinned versions) and `requirements-dev.txt` holds the dev/test ones
  (`-r requirements.txt` plus `pytest` / `pytest-asyncio`). An environment set up via bootstrap
  installs the dev file and can run the suite directly; `pip install -e .` only installs the
  `dependencies` from `pyproject.toml` and does **not** install a test runner — run
  `pip install -r requirements-dev.txt`, otherwise `asyncio_mode=auto` is silently ignored and
  every async test fails.
- The suite is unit-level and **never launches a browser**.
- **What the tests do not cover** (stated plainly — do not read "untested" as "fine"):
  - the **session and capture** tools in `server.py` (probe / login / capture / analyze /
    update_endpoint / extract_crypto) still have no tests — they need a real browser; **the 4
    project tools and doctor are covered** (`tests/test_iterate_tools.py`, `tests/test_doctor.py`,
    which point the data directory at a temporary directory before importing `server.py` so the
    local `~/.webapiextractor` is untouched);
  - the iteration chain (`runbook/06-iterate.md`), user-mode isolation, and `locked` rejection are
    covered by `tests/test_iterate_chain.py` (previously uncovered; added in this round);
  - the settings layer is covered by `tests/test_settings_store.py` (precedence / validation /
    persistence), `tests/test_settings_ui.py` (page API / CSRF / origin checks / full-mode
    acknowledgement) and `tests/test_settings_tools.py` (tool-layer read-write and hot reload);
  - redaction levels and body-limit behaviour are covered by `tests/test_redaction_levels.py` and
    `tests/test_body_limits.py` (including byte-exact `full` mode, and `strict` masking values only);
  - `test_proxy_env.py` has one POSIX-only case that is skipped on Windows (expected).
