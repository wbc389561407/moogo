#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
moogo — wsgi_mini.py
零依赖微型 WSGI 框架（仅 Python 标准库）

提供 Flask 的最小子集，满足 server.py 的路由 / 鉴权 / JSON / Cookie 需求：

    app = App()

    @app.before_request
    def guard(req):
        if not allowed(req):
            return Response.json({"ok": False}, 403)

    @app.route("/api/hello", methods=["GET", "POST"])
    def hello(req):
        return Response.json({"ok": True})

    @app.route("/api/item/<name>")
    def item(req, name):            # 路径参数：<name> 匹配非 / 字符串，<int:id> 匹配整数
        return Response.json({"name": name})

    wsgi_server(app)                # App 本身是 WSGI 可调用对象

行为约定：
  - 路径末尾的 / 会被归一化，/a 与 /a/ 视为同一路由
  - before_request 按注册顺序执行，任一钩子返回非 None 即作为响应，不再进入路由
  - HEAD 请求按同路径的 GET 处理，响应体置空
  - 未匹配路径返回 404 JSON，路径匹配但方法不允许返回 405 JSON
  - 视图或钩子抛出未捕获异常时，向 wsgi.errors 打印堆栈并返回 500 JSON
"""

import json
import re
import sys
import time
import traceback
from email.utils import formatdate
from http import HTTPStatus
from http.cookies import SimpleCookie

# 状态码 → 原因短语（200 → OK）
_REASON_PHRASES = {s.value: s.phrase for s in HTTPStatus}


def _norm_path(path):
    """归一化路径：去掉末尾所有 /（根路径保持为 /）"""
    if not path.startswith("/"):
        path = "/" + path
    stripped = path.rstrip("/")
    return stripped or "/"


# ============================================================
# Request
# ============================================================

class Request:
    """封装一次请求的 WSGI environ，提供常用字段的便捷读取"""

    def __init__(self, environ):
        self.environ = environ
        self.method = environ.get("REQUEST_METHOD", "GET").upper()
        self.path = _norm_path(environ.get("PATH_INFO", "/"))
        self.query_string = environ.get("QUERY_STRING", "")
        self.remote_addr = environ.get("REMOTE_ADDR", "")
        self._body = None
        self._cookies = None

    def header(self, name, default=""):
        """读取请求头（大小写不敏感）"""
        low = name.lower()
        if low == "content-type":
            key = "CONTENT_TYPE"
        elif low == "content-length":
            key = "CONTENT_LENGTH"
        else:
            key = "HTTP_" + name.upper().replace("-", "_")
        return self.environ.get(key, default)

    @property
    def cookies(self):
        """解析后的 Cookie 字典"""
        if self._cookies is None:
            jar = SimpleCookie()
            raw = self.environ.get("HTTP_COOKIE", "")
            if raw:
                try:
                    jar.load(raw)
                except Exception:
                    pass
            self._cookies = {k: m.value for k, m in jar.items()}
        return self._cookies

    @property
    def body(self):
        """请求体原始字节（按 CONTENT_LENGTH 读取，重复访问返回缓存）"""
        if self._body is None:
            try:
                length = int(self.environ.get("CONTENT_LENGTH") or 0)
            except ValueError:
                length = 0
            stream = self.environ.get("wsgi.input")
            self._body = stream.read(length) if (stream is not None and length > 0) else b""
        return self._body

    def get_json(self, silent=True):
        """把请求体解析为 JSON。
        silent=True 时，空请求体或非法 JSON 返回 None（与 Flask 行为一致）。
        """
        if not self.body:
            return None
        try:
            return json.loads(self.body.decode("utf-8"))
        except Exception:
            if silent:
                return None
            raise


# ============================================================
# Response
# ============================================================

class Response:
    """HTTP 响应：同时也是 WSGI 响应迭代器（app(environ, start_response) 的返回值）"""

    def __init__(self, body=b"", status=200, content_type="text/plain; charset=utf-8"):
        self.status = int(status)
        self.body = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        self._headers = [["Content-Type", content_type]]
        self._cookies = []

    @classmethod
    def json(cls, obj, status=200):
        """返回 JSON 响应（中文原样输出，不转义为 \\uXXXX）"""
        text = json.dumps(obj, ensure_ascii=False)
        return cls(text, status, "application/json; charset=utf-8")

    def set_header(self, name, value):
        """设置响应头（覆盖同名头）"""
        self._headers = [[k, v] for k, v in self._headers if k.lower() != name.lower()]
        self._headers.append([name, value])

    def set_cookie(self, key, value, max_age=None, path="/", http_only=False, same_site=None):
        """追加 Set-Cookie（同名多次调用会设置多个 Cookie）

        max_age=0 表示让浏览器立即删除该 Cookie。
        http_only=True 后脚本不可读取；same_site 取 "Lax" / "Strict" / "None"。
        """
        parts = ["%s=%s" % (key, value), "Path=%s" % path]
        if max_age is not None:
            parts.append("Max-Age=%d" % int(max_age))
            # 兼容不支持 Max-Age 的旧浏览器
            parts.append("Expires=" + formatdate(time.time() + int(max_age), usegmt=True))
        if same_site:
            parts.append("SameSite=%s" % same_site)
        if http_only:
            parts.append("HttpOnly")
        self._cookies.append("; ".join(parts))

    def __call__(self, start_response):
        headers = [tuple(h) for h in self._headers]
        headers += [("Set-Cookie", c) for c in self._cookies]
        headers.append(("Content-Length", str(len(self.body))))
        reason = _REASON_PHRASES.get(self.status, "Unknown")
        start_response("%d %s" % (self.status, reason), headers)
        return [self.body]


# ============================================================
# App
# ============================================================

# 路由参数语法：<name> 或 <int:name>
_PARAM_RE = re.compile(r"<(?:(int):)?([A-Za-z_][A-Za-z0-9_]*)>")


class App:
    """路由容器 + WSGI 应用。用法见模块顶部说明"""

    def __init__(self, name="app"):
        self.name = name
        self._exact = {}        # 归一化路径 -> {"methods", "func"}
        self._patterns = []     # (编译后的正则, 参数名列表, 是否整数列表, {"methods", "func"})
        self._before_request = []

    # ---------- 注册 ----------

    def route(self, rule, methods=("GET",)):
        """装饰器：注册路由"""
        def decorator(fn):
            self.add_url_rule(rule, fn, methods)
            return fn
        return decorator

    def add_url_rule(self, rule, fn, methods=("GET",)):
        method_set = {m.upper() for m in methods}
        norm = _norm_path(rule)

        # 把 <name> / <int:name> 替换为正则分组，其余部分按字面量转义
        pieces = []
        names = []
        is_int = []
        pos = 0
        for m in _PARAM_RE.finditer(norm):
            pieces.append(re.escape(norm[pos:m.start()]))
            names.append(m.group(2))
            int_flag = m.group(1) == "int"
            is_int.append(int_flag)
            pieces.append(r"(\d+)" if int_flag else r"([^/]+)")
            pos = m.end()
        pieces.append(re.escape(norm[pos:]))

        entry = {"methods": method_set, "func": fn}
        if not names:
            self._exact[norm] = entry
        else:
            self._patterns.append((re.compile("^" + "".join(pieces) + "$"), names, is_int, entry))

    def before_request(self, fn):
        """装饰器：注册请求前置钩子（按注册顺序执行）"""
        self._before_request.append(fn)
        return fn

    # ---------- 分发 ----------

    def _match(self, path, method):
        """返回 (视图函数, 路径参数)。
        未找到路径 → (None, {})；路径匹配但方法不允许 → (False, {})。
        """
        entry = self._exact.get(path)
        params = {}
        if entry is None:
            for regex, names, is_int, candidate in self._patterns:
                m = regex.match(path)
                if m:
                    entry = candidate
                    params = {
                        name: (int(value) if as_int else value)
                        for name, value, as_int in zip(names, m.groups(), is_int)
                    }
                    break
        if entry is None:
            return None, {}
        if method in entry["methods"] or (method == "HEAD" and "GET" in entry["methods"]):
            return entry["func"], params
        return False, {}

    def __call__(self, environ, start_response):
        req = Request(environ)
        try:
            resp = None
            for hook in self._before_request:
                result = hook(req)
                if result is not None:
                    resp = self._coerce(result)
                    break
            if resp is None:
                fn, params = self._match(req.path, req.method)
                if fn is None:
                    resp = Response.json({"ok": False, "error": "not found"}, 404)
                elif fn is False:
                    resp = Response.json({"ok": False, "error": "method not allowed"}, 405)
                else:
                    resp = self._coerce(fn(req, **params))
        except Exception:
            traceback.print_exc(file=environ.get("wsgi.errors") or sys.stderr)
            resp = Response.json({"ok": False, "error": "internal server error"}, 500)

        if req.method == "HEAD":
            resp.body = b""
        return resp(start_response)

    @staticmethod
    def _coerce(result):
        """把视图返回值统一成 Response：支持 Response、(Response, status)、str / bytes"""
        if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], Response):
            result[0].status = int(result[1])
            return result[0]
        if isinstance(result, Response):
            return result
        return Response(result if result is not None else "")
