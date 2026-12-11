# -*- coding: utf-8 -*-
"""回归测试：分析层对「非 REST 形态」的误判（#1 / #2 / #3）。

三个缺陷的共同点是**静默**：不报错，只是产出的工具少了端点、少了参数、或不发认证，
直到实际调用才发现。因此这里的断言都针对「真实抓包会是什么样」。

背景（来自企业内网 OWA / 传统服务端系统的实测反馈）：

  #1 OData 判定用**扩展名白名单**，白名单外的 `.php` / `.jsp` / `.owa` / `.ashx` /
     `.do` / `.cfm` 全部落到「末段有点号即 OData」，被标成不可独立调用并在生成时静默跳过，
     而且理由是错的（排障会往 OData 方向查）。
     既有测试只覆盖了 `.htm` / `.js` / `.aspx` / `.asmx` —— 恰好全在白名单里，
     所以 43 个用例全绿而 bug 健在。

  #2 凭据 Cookie 只按**名字**匹配（sess/auth/token/sid/...）。OWA 的 14 个 Cookie 里
     关键的那几个（cadata / cadataKey / X-OWA-CANARY）无一命中 → auth_required=False →
     生成的工具**根本不发认证**。普通站点也漏（SPOIDCRL / cf_clearance）。

  #3 请求体只读 postData。OWA 把 JSON 放在 `x-owa-urlpostdata` 请求头里，
     于是 31 份真实信封一份都读不到，每个动作的入参形状全丢。
     抓包层是好的（headers 完整保留了那个头），是分析层没去读。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webapi_extractor.analyzer import (  # noqa: E402
    analyze_capture,
    credential_cookie_names,
    cookie_credential_profile,
    is_odata_bound_function,
    request_body_text,
)

HOST = "mail.example.com"


def _req(cookie: str | None = None, headers: dict | None = None) -> dict:
    h = dict(headers or {})
    if cookie:
        h["Cookie"] = cookie
    return {"headers": h}


def _session(tmp_path: Path, events: list[dict]) -> Path:
    d = tmp_path / "s1"
    d.mkdir(parents=True, exist_ok=True)
    with (d / "capture.jsonl").open("w", encoding="utf-8") as fh:
        for e in events:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")
    return d


# --------------------------------------------------------------------------- #
class TestODataNotOverMatched:
    """#1：普通服务端脚本不该被判成 OData 绑定函数。"""

    @pytest.mark.parametrize("path", [
        "/api/user.php", "/api/user.jsp", "/owa/ping.owa", "/owa/ev.owa2",
        "/owa/plt1.ashx", "/api/report.do", "/api/x.cfm", "/api/x.py",
        "/api/x.cgi", "/api/x.pl", "/api/x.action", "/WebServices/Service.svc",
    ])
    def test_server_scripts_are_not_odata(self, path):
        assert is_odata_bound_function(path) is False, (
            f"{path} 被判成 OData 绑定函数 → 生成时会被静默跳过，且理由是错的"
        )

    @pytest.mark.parametrize("path", [
        "/api/data/v9.0/systemusers(abc)/Microsoft.Dynamics.CRM.RetrievePrincipalAccess",
        "/api/data/v9.0/accounts(1)/Microsoft.Dynamics.CRM.WinOpportunity",
        "/api/data/v9.0/System.WhoAmI",
    ])
    def test_real_odata_functions_still_detected(self, path):
        assert is_odata_bound_function(path) is True, "真正的 OData 绑定函数不该漏判"

    @pytest.mark.parametrize("path", [
        "/api/data/v9.0/annotations", "/api/user/login", "/api/orders",
        "/owa/service.svc",     # 纯 .svc 端点（非绑定函数）
    ])
    def test_plain_endpoints_not_odata(self, path):
        assert is_odata_bound_function(path) is False

    def test_whitelisted_extensions_still_fine(self):
        """既有测试覆盖的那批必须继续正确（不能因为改实现而反向退化）。"""
        for path in ("/static/blank.htm", "/api/data/v9.0/dashboard.aspx",
                     "/WebServices/SampleService.asmx/Report"):
            assert is_odata_bound_function(path) is False


# --------------------------------------------------------------------------- #
class TestCredentialCookieBehavior:
    """#2：凭据 Cookie 用「名字 + 行为」双通道判定。"""

    def _samples(self, cookie_fn, n: int = 10) -> list[dict]:
        return [_req(cookie_fn(i)) for i in range(n)]

    def test_owa_cookies_detected_by_behavior(self):
        """OWA 的关键 Cookie 名字匹配不到，但行为（全站恒定）能认出来。"""
        samples = self._samples(lambda i: (
            "cadata=v1.Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5; cadataKey=K1abcDEFghiJKL; "
            f"X-OWA-CANARY=AbCdEf123456; segment={i}; RowSelected={i}"))
        profile = cookie_credential_profile(samples)
        names = credential_cookie_names(profile)
        for must in ("cadata", "cadataKey", "X-OWA-CANARY"):
            assert must in names, f"{must} 未被识别为凭据 Cookie"
        # 值会变的偏好类不该被认成凭据
        assert "segment" not in names
        assert "RowSelected" not in names

    def test_short_constant_values_not_credentials(self):
        """短标量（状态位）即使全站恒定也不当凭据——它们不可能是会话令牌。"""
        samples = self._samples(lambda i: (
            "cadata=v1.Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5; segment=0; RowSelected=0; theme=dark"),
            n=10)
        names = credential_cookie_names(cookie_credential_profile(samples))
        assert "cadata" in names
        for never in ("segment", "RowSelected", "theme"):
            assert never not in names, f"{never} 是短状态位，不该当凭据"

    def test_owa_by_name_only_when_behavior_unavailable(self):
        """只抓到一两个请求时，退回名字匹配（行为判定样本不足）。"""
        samples = self._samples(lambda i: "OutlookSession=S1; __SessionId=X1", n=2)
        profile = cookie_credential_profile(samples)
        names = credential_cookie_names(profile)
        assert "OutlookSession" in names, "名字通道在稀疏样本时必须仍工作"

    def test_analytics_cookies_never_credentials(self):
        """埋点 Cookie 值恒定（稳定用户指纹），必须在行为判定前按名字排除。"""
        samples = self._samples(lambda i: (
            f"ai_user=abc|2026; ai_session=AS{i}; _ga=GA1.2.3; _gid=GID{i}; JSESSIONID=S1"))
        names = credential_cookie_names(cookie_credential_profile(samples))
        assert "JSESSIONID" in names
        for never in ("ai_user", "ai_session", "_ga", "_gid"):
            assert never not in names, f"{never} 是埋点 Cookie，不该进鉴权"

    def test_constant_device_id_not_flagged_as_session(self):
        """值恒定的偏好类（语言/主题）不该被当成凭据。"""
        samples = self._samples(lambda i: "lang=zh-CN; theme=dark; JSESSIONID=S1")
        names = credential_cookie_names(cookie_credential_profile(samples))
        assert "lang" not in names and "theme" not in names
        assert "JSESSIONID" in names

    def test_coverage_threshold(self):
        """只出现在少数请求上的 Cookie 不算会话凭据。"""
        def cookie(i: int) -> str:
            return "JSESSIONID=S1; " + ("tracking=x" if i == 0 else "")
        names = credential_cookie_names(cookie_credential_profile(self._samples(cookie)))
        assert "tracking" not in names


class TestAuthRequiredEndToEnd:
    """#2 的最终后果：`auth_required` 与生成的 cookie 名单。"""

    def _capture(self, tmp_path: Path, cookie: str) -> Path:
        rid = "r1"
        url = f"https://{HOST}/owa/service.svc?action=GetItem"
        events = [
            {"type": "request", "requestId": rid, "url": url, "method": "POST",
             "headers": {"Cookie": cookie, "Content-Type": "application/json"},
             "resourceType": "XHR", "postData": None, "auth_candidate": False,
             "token_paths": [], "redaction_meta": {}},
            {"type": "response", "requestId": rid, "status": 200, "url": url,
             "headers": {"content-type": "application/json"},
             "mimeType": "application/json", "resourceType": "XHR"},
            {"type": "response_body", "requestId": rid, "size": 20, "stored_size": 20,
             "body_truncated": False, "body_dropped": False, "base64Encoded": False,
             "body": json.dumps({"ok": True})},
        ]
        return _session(tmp_path, events)

    def test_owa_endpoint_requires_auth(self, tmp_path: Path):
        """改造前：auth_required=False → 生成的工具根本不发认证。"""
        # 用真实形态的值：OWA 的 cadata 是长串，X-OWA-CANARY 是随机 token
        d = self._capture(
            tmp_path,
            "cadata=v1.Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5; cadataKey=K1abcDEFghiJKL; "
            "X-OWA-CANARY=AbCdEf123456")
        result = analyze_capture(d)
        endpoint = result["endpoints"][0]
        assert endpoint["auth_required"] is True, "OWA 端点未被判定为需要鉴权"
        host_info = result["auth_metadata"]["auth_schemes"][HOST]
        names = host_info["credential_cookie_names"]
        assert "cadata" in names
        assert "X-OWA-CANARY" in names
        # 单请求场景走形态通道；多请求会走行为通道
        assert host_info["cookie_evidence"]["cadata"] in {"shape", "behavior"}


# --------------------------------------------------------------------------- #
class TestPayloadInHeaders:
    """#3：请求体可能在请求头里（OWA 的 x-owa-urlpostdata）。"""

    def test_postdata_preferred(self):
        request = {"postData": '{"a":1}',
                   "headers": {"x-owa-urlpostdata": "%7B%22b%22%3A2%7D"}}
        assert request_body_text(request) == '{"a":1}'

    def test_owa_header_extracted(self):
        payload = json.dumps({"Action": "GetItem", "Id": "AAMk"})
        from urllib.parse import quote
        request = {"postData": None,
                   "headers": {"x-owa-urlpostdata": quote(payload)}}
        got = request_body_text(request)
        assert got is not None
        assert json.loads(got) == {"Action": "GetItem", "Id": "AAMk"}

    def test_plain_header_not_mistaken_for_payload(self):
        """普通头不该被当载荷（只认解析得出 JSON 对象的已知头名）。"""
        request = {"postData": None, "headers": {"User-Agent": "Mozilla/5.0"}}
        assert request_body_text(request) is None

    def test_non_json_header_value_ignored(self):
        request = {"postData": None, "headers": {"x-payload": "not json at all"}}
        assert request_body_text(request) is None

    def test_end_to_end_request_schema(self, tmp_path: Path):
        """OWA 式载荷 → 端点应有 request_schema，而不是空。"""
        from urllib.parse import quote
        rid = "r1"
        url = f"https://{HOST}/owa/service.svc"
        body = json.dumps({"Action": "GetItem", "Id": "AAMk", "Depth": 1})
        events = [
            {"type": "request", "requestId": rid, "url": url, "method": "POST",
             "headers": {"Cookie": "cadata=v1; X-OWA-CANARY=C1",
                         "x-owa-urlpostdata": quote(body)},
             "resourceType": "XHR", "postData": None, "auth_candidate": False,
             "token_paths": [], "redaction_meta": {}},
            {"type": "response", "requestId": rid, "status": 200, "url": url,
             "headers": {"content-type": "application/json"},
             "mimeType": "application/json", "resourceType": "XHR"},
            {"type": "response_body", "requestId": rid, "size": 20, "stored_size": 20,
             "body_truncated": False, "body_dropped": False, "base64Encoded": False,
             "body": json.dumps({"ok": True})},
        ]
        result = analyze_capture(_session(tmp_path, events))
        schema = result["endpoints"][0]["request_schema"]
        assert schema is not None, "请求头里的载荷没被读到，request_schema 为空"
        assert set(schema["properties"]) == {"Action", "Id", "Depth"}