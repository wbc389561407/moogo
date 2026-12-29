#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MooGo导航（牛达） — server.py
端口检测 + 自动导航 FPK 应用主服务

两个入口：
  1. Unix Socket（飞牛统一网关）→ app       管理页面 + 端口检测 + 全部管理 API（仅飞牛管理员）+ 网关侧导航页（所有登录用户）
  2. TCP 端口（局域网直连）      → public_app 导航页 + 只读/排序 API（可选安全入口 + 可选安全密码）

仅依赖 Python 标准库：路由 / 请求 / 响应由同目录的 wsgi_mini.py 提供，不需要 pip 安装任何第三方包。
"""

import os
import sys
import time
import json
import base64
import socket
import ipaddress
import threading
from functools import wraps
from socketserver import ThreadingMixIn, UnixStreamServer

# 端口检测引擎 + 导航持久化 + 访问密码 + 微型 WSGI 框架
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import port_scanner
import nav_store
import access_store
from wsgi_mini import App, Response

# ============================================================
# 应用信息 / 环境变量（由 cmd/main 注入）
# ============================================================
APP_NAME = "moogo"
APP_VERSION = "1.3.75"

GATEWAY_PREFIX = os.environ.get("GATEWAY_PREFIX", "/app/moogo")
SOCKET_PATH = os.environ.get("SOCKET_PATH", "/tmp/app.sock")
APP_DIR = os.environ.get("APP_DIR", os.path.dirname(os.path.abspath(__file__)))
# 独立 TCP 端口（局域网直接访问，不需要登录飞牛）
DIRECT_PORT = int(os.environ.get("NASNAV_PORT", "9800"))
# 安全入口路径的初始值（来自安装向导；留空则不启用）
# 运行期间以 access_settings.json 中保存的值为准，可在管理页「访问安全」中修改
ENV_SECRET_PATH = os.environ.get("NASNAV_SECRET", "").strip().strip("/")
ENV_PASSWORD = os.environ.get("NASNAV_PASSWORD", "")

# 网关侧路由前缀（与 app/ui/config 中的 gatewayPrefix / url 一致）
GW = "/app/moogo"


def _get_lan_ip():
    """获取本机局域网 IP"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def _get_nav_url():
    """拼接导航页完整 URL：局域网 IP + 端口 + 安全入口"""
    ip = _get_lan_ip()
    port = DIRECT_PORT
    secret = access_store.get_secret_path()
    if secret:
        return f"http://{ip}:{port}/{secret}"
    return f"http://{ip}:{port}/"


# 持久数据目录
def _config_dir():
    d = os.environ.get("TRIM_PKGVAR")
    if d:
        try:
            os.makedirs(d, exist_ok=True)
            return d
        except Exception:
            pass
    # 兜底：自动查找飞牛 @appdata 目录
    import glob
    for cand in glob.glob("/vol*/@appdata/moogo"):
        try:
            os.makedirs(cand, exist_ok=True)
            return cand
        except Exception:
            pass
    return APP_DIR

CONFIG_DIR = _config_dir()

# 安装向导设置的安全密码：cmd/main 以一次性文件传入（避免出现在进程命令行里），
# 这里读取后立即删除，并写入 access_settings.json（已有配置时以管理页为准）
BOOT_PASSWORD_FILE = os.path.join(CONFIG_DIR, ".access_boot")


def _init_access_settings():
    raw_password = ENV_PASSWORD
    try:
        if os.path.exists(BOOT_PASSWORD_FILE):
            with open(BOOT_PASSWORD_FILE, "rb") as f:
                raw = f.read(4096)
            os.remove(BOOT_PASSWORD_FILE)
            raw_password = base64.b64decode(raw.strip()).decode("utf-8")
    except Exception as e:
        print(f"[WARN] read boot password file failed: {e}", file=sys.stderr)
    # 安全入口路径：配置里保存过就用保存值，否则用安装向导的值
    access_store.init_from_env(raw_password, ENV_SECRET_PATH)


access_store.init_tour()
_init_access_settings()


def _html_response(html):
    """返回 HTML 页面。页面升级后会变，禁止浏览器和网关缓存，保证升级后刷新即可看到新页面
    （图标等静态文件走 _send_file，仍允许缓存一天）"""
    resp = Response(html, content_type="text/html; charset=utf-8")
    resp.set_header("Cache-Control", "no-cache, no-store, must-revalidate")
    resp.set_header("Pragma", "no-cache")
    resp.set_header("Expires", "0")
    return resp


def _read_html(filename):
    """读取 app 目录下的静态页面"""
    html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
    with open(html_path, "r", encoding="utf-8") as f:
        return _html_response(f.read())


def _send_file(path, mimetype):
    """返回文件内容（图标等小文件，整体读入内存），并允许浏览器缓存一天"""
    with open(path, "rb") as f:
        resp = Response(f.read(), content_type=mimetype)
    resp.set_header("Cache-Control", "public, max-age=86400")
    return resp


# ============================================================
# Unix Socket WSGI 服务器（不依赖 wsgiref.simple_server）
# ============================================================
class WSGIUnixHandler:
    """处理 Unix Socket 上的 HTTP 请求，转交给 WSGI app。

    参考 wsgiref.simple_server.WSGIRequestHandler，但改为 Unix Socket。
    不依赖 WSGIServer 的 base_environ，自己构建 environ。
    """

    def __init__(self, request, client_address, server):
        self.request = request
        self.client_address = client_address
        self.server = server
        # 用 socket.makefile 包装成文件类对象
        self.rfile = request.makefile("rb", buffering=8192)
        self.wfile = request.makefile("wb", buffering=0)
        self.raw_requestline = self.rfile.readline(65537)
        self.handle()

    def handle(self):
        """解析 HTTP 请求并调用 WSGI app"""
        if not self.parse_request():
            return

        # 构建 WSGI environ
        environ = {
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": self.rfile,
            "wsgi.errors": sys.stderr,
            "wsgi.multithread": True,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            "SERVER_NAME": "localhost",
            "SERVER_PORT": "0",
            "SERVER_PROTOCOL": self.request_version,
            "REQUEST_METHOD": self.command,
            "PATH_INFO": self.path.split("?", 1)[0],
            "QUERY_STRING": self.path.split("?", 1)[1] if "?" in self.path else "",
            "REMOTE_ADDR": "127.0.0.1",
            "REMOTE_HOST": "localhost",
            "CONTENT_TYPE": self.headers.get("Content-Type", ""),
            "CONTENT_LENGTH": self.headers.get("Content-Length", ""),
        }

        # 添加所有 HTTP 头到 environ（HTTP_ 前缀）
        for key in self.headers:
            env_key = "HTTP_" + key.upper().replace("-", "_")
            environ[env_key] = self.headers[key]

        # 调用 WSGI app
        headers_sent = []

        def start_response(status, response_headers, exc_info=None):
            if exc_info:
                try:
                    if headers_sent:
                        raise exc_info[1].with_traceback(exc_info[2])
                finally:
                    exc_info = None
            # 写入 HTTP 响应头
            status_line = f"HTTP/1.1 {status}\r\n"
            self.wfile.write(status_line.encode("latin-1"))
            for name, value in response_headers:
                self.wfile.write(f"{name}: {value}\r\n".encode("latin-1"))
            self.wfile.write(b"\r\n")
            self.wfile.flush()
            headers_sent.append(True)
            return lambda data: (self.wfile.write(data), self.wfile.flush())

        # 调用 WSGI app
        try:
            result = self.server.app(environ, start_response)
            for data in result:
                if data:
                    self.wfile.write(data)
                    self.wfile.flush()
            if hasattr(result, "close"):
                result.close()
        except Exception as e:
            print(f"[ERROR] WSGI handler: {e}", file=sys.stderr)
            if not headers_sent:
                try:
                    self.wfile.write(b"HTTP/1.1 500 Internal Server Error\r\n")
                    self.wfile.write(b"Content-Type: text/plain\r\n\r\n")
                    self.wfile.write(f"Internal Server Error: {e}".encode("utf-8"))
                    self.wfile.flush()
                except Exception:
                    pass

        try:
            self.wfile.flush()
        except Exception:
            pass

    def parse_request(self):
        """解析 HTTP 请求行和头"""
        self.command = None
        self.request_version = "HTTP/1.1"
        self.headers = {}

        if not self.raw_requestline:
            return False

        request_line = self.raw_requestline.decode("latin-1").rstrip("\r\n")
        parts = request_line.split()

        if len(parts) >= 3:
            self.command = parts[0]
            self.path = parts[1]
            self.request_version = parts[2]
        elif len(parts) == 2:
            self.command = parts[0]
            self.path = parts[1]
        else:
            return False

        # 解析请求头
        while True:
            line = self.rfile.readline(65537)
            if not line or line in (b"\r\n", b"\n", b""):
                break
            line_str = line.decode("latin-1").rstrip("\r\n")
            if ":" in line_str:
                key, value = line_str.split(":", 1)
                self.headers[key.strip()] = value.strip()

        return True


class ThreadingUnixWSGIServer(ThreadingMixIn, UnixStreamServer):
    """多线程 Unix Socket WSGI 服务器"""
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, socket_path, wsgi_app):
        self.app = wsgi_app
        # 清理残留 Socket
        if os.path.exists(socket_path):
            os.unlink(socket_path)
        # 确保目录存在
        sock_dir = os.path.dirname(socket_path)
        if sock_dir and not os.path.isdir(sock_dir):
            os.makedirs(sock_dir, exist_ok=True)
        super().__init__(socket_path, WSGIUnixHandler)
        # 设置权限
        os.chmod(socket_path, 0o666)


# ============================================================
# 网关用户上下文
# ============================================================
def get_gateway_user(req):
    """读取飞牛统一网关转发的可信用户上下文"""
    uid = (req.header("X-Trim-Userid") or "").strip()
    return {
        "uid": uid or None,
        "username": (req.header("X-Trim-Username") or "").strip() or None,
        "isAdmin": (req.header("X-Trim-Isadmin") or "").strip().lower() == "true",
        "authenticated": bool(uid),
    }


def require_admin(fn):
    """装饰器：要求经网关鉴权且为管理员"""
    @wraps(fn)
    def wrapper(req, *args, **kwargs):
        u = get_gateway_user(req)
        if not u["authenticated"]:
            return Response.json({"ok": False, "error": "unauthorized: gateway login required"}, 403)
        if not u["isAdmin"]:
            return Response.json({"ok": False, "error": "forbidden: admin required"}, 403)
        return fn(req, *args, **kwargs)
    return wrapper


def _noop(fn):
    """空鉴权装饰器：公开端口侧的写接口由 before_request 的安全入口保护"""
    return fn


# ============================================================
# 导航卡片 API — 网关侧与公开侧共用同一份实现
# ============================================================
def _register_nav_api(target, prefix, guard, extended, item_fields=None):
    """把导航卡片 API 注册到指定 App。

    target:   wsgi_mini.App
    prefix:   路由前缀（网关侧 "/app/moogo"，公开侧 ""）
    guard:    写接口的鉴权装饰器（网关侧 require_admin，公开侧 _noop）
    extended: True 时额外注册仅管理页面使用的接口
              （触发扫描、删除、创建、单步重排、修改点击数、导入书签）
    item_fields: /item 接口允许修改的字段。None = 全部（管理用）；
              传入元组可收窄，例如网关侧导航页只允许改 status
    """
    base = prefix + "/api/nav"
    item_fields = item_fields or ("name", "remark", "category", "status", "visible", "custom_order", "endpoints")

    @target.route(base + "/config")
    def nav_config(req):
        """读取导航配置（JSON 文件），不存在则初始化"""
        data = nav_store.load_nav_data()
        if data is None:
            data = nav_store.initialize_nav_data()
        return Response.json({"ok": True, "data": data})

    @target.route(base + "/scan/status")
    def nav_scan_status(req):
        """查询扫描状态（前端轮询）"""
        return Response.json({"ok": True, "status": nav_store.get_scan_status()})

    @target.route(base + "/click", methods=["POST"])
    @guard
    def nav_click(req):
        """记录卡片点击"""
        item_id = (req.get_json(silent=True) or {}).get("id")
        if not item_id:
            return Response.json({"ok": False, "error": "id required"}, 400)
        return Response.json({"ok": nav_store.record_click(item_id)})

    @target.route(base + "/item", methods=["PUT"])
    @guard
    def nav_update_item(req):
        """编辑卡片"""
        body = req.get_json(silent=True) or {}
        item_id = body.get("id")
        if not item_id:
            return Response.json({"ok": False, "error": "id required"}, 400)
        updates = {key: body[key] for key in item_fields if key in body}
        result = nav_store.update_item(item_id, updates)
        if result is False or isinstance(result, str):
            return Response.json({"ok": False, "error": result if isinstance(result, str) else "卡片不存在"})
        return Response.json({"ok": True})

    @target.route(base + "/sort", methods=["POST"])
    @guard
    def nav_sort(req):
        """设置排序策略（port / click / seq / custom）"""
        strategy = (req.get_json(silent=True) or {}).get("strategy")
        if not strategy:
            return Response.json({"ok": False, "error": "strategy required"}, 400)
        return Response.json({"ok": nav_store.set_sort_strategy(strategy)})

    @target.route(base + "/reorder-all", methods=["POST"])
    @guard
    def nav_reorder_all(req):
        """按 DOM 顺序重新编号 custom_order"""
        ids = (req.get_json(silent=True) or {}).get("ids")
        if not ids or not isinstance(ids, list):
            return Response.json({"ok": False, "error": "ids list required"}, 400)
        return Response.json({"ok": nav_store.reorder_all(ids)})

    @target.route(base + "/icon/<filename>")
    def nav_icon(req, filename):
        """返回图标文件（按文件头识别真实类型；svg 禁止内嵌脚本执行）"""
        icon_path = nav_store.get_icon_path(filename)
        if icon_path:
            with open(icon_path, "rb") as f:
                data = f.read()
            mime = nav_store.sniff_image_mime(data) or "image/png"
            resp = _send_file(icon_path, mime)
            if mime == "image/svg+xml":
                # SVG 直接在浏览器打开时脚本会执行，这里禁止（<img> 引用不受影响）
                resp.set_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
                resp.set_header("X-Content-Type-Options", "nosniff")
            return resp
        return Response("Not found", 404)

    if not extended:
        return

    @target.route(base + "/detect", methods=["POST"])
    @guard
    def nav_detect(req):
        """识别地址：返回网页标题、端口和图标（管理页创建 / 编辑卡片时的「自动识别」）"""
        url = (req.get_json(silent=True) or {}).get("url")
        if not url:
            return Response.json({"ok": False, "error": "请先填写主地址"}, 400)
        result = nav_store.detect_url(url)
        icon = result.get("icon")
        if icon:
            import base64
            result["icon"] = base64.b64encode(icon).decode("ascii")
        return Response.json(result)

    @target.route(base + "/scan", methods=["POST"])
    @guard
    def nav_scan(req):
        """触发后台扫描，立即返回 scan_id"""
        return Response.json({"ok": True, "scan_id": nav_store.start_background_scan()})

    @target.route(base + "/new-card-visible", methods=["POST"])
    @guard
    def nav_new_card_visible(req):
        """设置之后扫描到的新服务是否默认显示在导航页（管理页面用，仅网关侧）"""
        enabled = (req.get_json(silent=True) or {}).get("enabled")
        if not isinstance(enabled, bool):
            return Response.json({"ok": False, "error": "enabled (bool) required"}, 400)
        return Response.json({"ok": nav_store.set_new_card_visible(enabled),
                              "new_card_visible": nav_store.get_new_card_visible()})

    @target.route(base + "/click-set", methods=["POST"])
    @guard
    def nav_click_set(req):
        """直接设置点击次数（管理页面编辑用）"""
        body = req.get_json(silent=True) or {}
        item_id = body.get("id")
        if not item_id:
            return Response.json({"ok": False, "error": "id required"}, 400)
        return Response.json({"ok": nav_store.set_click_count(item_id, int(body.get("count", 0)))})

    @target.route(base + "/delete", methods=["POST"])
    @guard
    def nav_delete(req):
        """删除卡片（同时清理图标）"""
        item_id = (req.get_json(silent=True) or {}).get("id")
        if not item_id:
            return Response.json({"ok": False, "error": "id required"}, 400)
        return Response.json({"ok": nav_store.delete_item(item_id)})

    @target.route(base + "/create", methods=["POST"])
    @guard
    def nav_create(req):
        """手动创建卡片"""
        body = req.get_json(silent=True) or {}
        name, url, endpoints = body.get("name"), body.get("url"), body.get("endpoints")
        if not url and not endpoints:
            return Response.json({"ok": False, "error": "请填写主地址"}, 400)
        try:
            port = int(body["port"]) if body.get("port") else None
        except (TypeError, ValueError):
            port = None
        ok, result = nav_store.create_item(
            name or "", url, port, body.get("remark", ""), body.get("visible", True), endpoints)
        return Response.json({"ok": ok, "id": result if ok else None, "error": result if not ok else None})

    @target.route(base + "/reorder", methods=["POST"])
    @guard
    def nav_reorder(req):
        """拖拽重排（source_id/target_id）或单步上移下移（id/direction）"""
        body = req.get_json(silent=True) or {}
        source_id, target_id = body.get("source_id"), body.get("target_id")
        if source_id and target_id:
            return Response.json({"ok": nav_store.reorder_item(source_id, target_id)})
        item_id, direction = body.get("id"), body.get("direction")
        if item_id and direction:
            return Response.json({"ok": nav_store.swap_custom_order(item_id, direction)})
        return Response.json({"ok": False, "error": "source_id and target_id required"}, 400)

    @target.route(base + "/icon/upload", methods=["POST"])
    @guard
    def nav_icon_upload(req):
        """上传自定义图标。请求体为图片二进制，卡片 id 放 query，文件名放 X-Icon-Filename 头

        不走 multipart（wsgi_mini 不解析表单），前端直接 fetch(body: file)。
        """
        from urllib.parse import parse_qs, unquote
        item_id = (parse_qs(req.query_string).get("id") or [""])[0]
        if not item_id:
            return Response.json({"ok": False, "error": "id required"}, 400)
        # 先按 Content-Length 粗拦，避免把超大请求体整个读进内存
        try:
            declared = int(req.header("Content-Length") or 0)
        except ValueError:
            declared = 0
        if declared > nav_store._MAX_ICON_SIZE * 2:
            return Response.json({"ok": False, "error": "文件超过 512KB 限制"}, 413)
        filename = unquote(req.header("X-Icon-Filename", ""))
        ok, result = nav_store.upload_icon(item_id, req.body, filename)
        if not ok:
            return Response.json({"ok": False, "error": result}, 400)
        return Response.json({"ok": True, "icon": result})

    @target.route(base + "/icon/reset", methods=["POST"])
    @guard
    def nav_icon_reset(req):
        """恢复自动获取图标（删除自定义图标并立即重新抓取）"""
        item_id = (req.get_json(silent=True) or {}).get("id")
        if not item_id:
            return Response.json({"ok": False, "error": "id required"}, 400)
        ok, result = nav_store.reset_icon(item_id)
        if not ok:
            return Response.json({"ok": False, "error": result}, 400)
        return Response.json({"ok": True, "icon": result})

    # ---------- 导入书签（请求体为书签文件的原始字节，不走 multipart）----------

    # 确认导入时，请求体 = 一行 JSON（勾选的书签序号）+ 换行 + 书签文件原始字节
    _IMPORT_HEAD_PAD = 64 * 1024

    def _read_import_body(req, with_head=False):
        """读取书签文件内容，超过大小限制直接拒绝。返回 (内容, 错误响应)"""
        limit = nav_store.MAX_IMPORT_SIZE + (_IMPORT_HEAD_PAD if with_head else 0)
        try:
            declared = int(req.header("Content-Length") or 0)
        except ValueError:
            declared = 0
        # 先按 Content-Length 粗拦，避免把超大请求体整个读进内存
        if declared > limit or len(req.body) > limit:
            return None, Response.json({"ok": False, "error": "书签文件超过 5MB 限制"}, 413)
        body = req.body
        if not body:
            return None, Response.json({"ok": False, "error": "书签文件为空"}, 400)
        return body, None

    @target.route(base + "/import/preview", methods=["POST"])
    @guard
    def nav_import_preview(req):
        """导入书签第一步：解析书签文件，标出重复和已有卡片。不写入任何数据"""
        body, err = _read_import_body(req)
        if err:
            return err
        return Response.json(nav_store.preview_bookmarks(body))

    @target.route(base + "/import/commit", methods=["POST"])
    @guard
    def nav_import_commit(req):
        """导入书签第二步：把勾选的书签写成卡片"""
        body, err = _read_import_body(req, with_head=True)
        if err:
            return err
        head, sep, raw = body.partition(b"\n")
        if not sep:
            return Response.json({"ok": False, "error": "请求格式不正确"}, 400)
        try:
            head = json.loads(head.decode("utf-8"))
        except ValueError:
            return Response.json({"ok": False, "error": "请求格式不正确"}, 400)
        indexes = head.get("indexes") if isinstance(head, dict) else None
        if not isinstance(indexes, list):
            return Response.json({"ok": False, "error": "indexes list required"}, 400)
        imported, skipped = nav_store.import_bookmarks(raw, indexes)
        return Response.json({"ok": True, "imported": imported, "skipped": skipped})


# ============================================================
# 网关应用（飞牛统一网关 — 需要登录；导航页所有登录用户可用，管理接口要求管理员）
# 注意：管理接口只挂在 /app/moogo 下，公开端口不提供这些路径
# ============================================================
app = App("moogo")


# 网关侧鉴权（入口可见性在 app/ui/config 中固定：导航页对所有用户可见，管理页仅管理员且不可修改）：
#   1. 健康检查：公开。管理页自己会调用，诊断脚本也以普通身份直连 Socket 访问。
#   2. 导航页（/app/moogo/view…）及其用到的静态文件：登录飞牛后即可使用，不做权限控制。
#      导航页与导航数据对所有登录用户相同，不含密码等敏感信息。
#   3. 其余（管理页面与全部管理接口）：仅管理员。入口可见性不拦截直接访问，必须在这里校验。
# 注意：导航页页面本身在 /app/moogo/view 下，但它引用的 logo.png 和 trimapp.js 在 /app/moogo 下，
# 与管理页的同名文件共用路径，所以这两个路径也要对普通用户开放。
_GW_PUBLIC_PATHS = {GW + "/api/health"}
_GW_VIEW_STATIC_PATHS = {GW + "/logo.png", GW + "/trimapp.js"}


def _on_view_path(path):
    """是否为导航页路径：/app/moogo/view 本身或其子路径（/app/moogo/viewx 这类相似前缀不算）"""
    return path == VIEW_PREFIX or path.startswith(VIEW_PREFIX + "/")


def _gateway_forbidden(user, admin_required):
    """按所需的最低权限返回拒绝响应；允许时返回 None"""
    if not user["authenticated"]:
        return Response.json({"ok": False, "error": "unauthorized: gateway login required"}, 403)
    if admin_required and not user["isAdmin"]:
        return Response.json({"ok": False, "error": "forbidden: admin required"}, 403)
    return None


@app.before_request
def require_gateway_admin(req):
    """网关侧统一鉴权：健康检查公开；导航页及其静态文件要求登录；其余要求管理员"""
    path = req.path
    if path in _GW_PUBLIC_PATHS:
        return None
    if _on_view_path(path) or path in _GW_VIEW_STATIC_PATHS:
        return _gateway_forbidden(get_gateway_user(req), admin_required=False)
    return _gateway_forbidden(get_gateway_user(req), admin_required=True)


@app.route(GW + "/api/health")
def api_health(req):
    """健康检查 — 验证应用存活"""
    return Response.json({
        "ok": True,
        "app": APP_NAME,
        "version": APP_VERSION,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "socket": SOCKET_PATH,
        "config_dir": CONFIG_DIR,
        "nav_url": _get_nav_url(),
        "password_protected": access_store.is_password_enabled(),
    })


@app.route(GW + "/nav")
def nav_redirect(req):
    """桌面「MooGo导航」图标的入口：按当前安全入口设置跳转到导航页。
    每次点击都读取最新配置，所以在管理页修改或关闭安全入口后立即跟随。
    主机名沿用浏览器当前访问飞牛的主机名（IP 或域名），仅把端口换成导航页端口。
    """
    return _redirect(_direct_nav_url(req))


def _direct_nav_url(req):
    """独立端口导航页地址（已带安全入口）。
    主机名沿用浏览器当前访问飞牛的主机名（IP 或域名），仅把端口换成导航页端口。
    """
    # IPv6 字面量形如 [fe80::1]:5666，方括号里也有冒号，不能直接按第一个冒号截断
    raw = (req.header("Host") or "").strip()
    host = raw
    if raw.startswith("["):
        end = raw.find("]")
        host = raw[:end + 1] if end > 0 else raw
    elif ":" in raw:
        host = raw.split(":", 1)[0]
    host = host.strip()
    secret = access_store.get_secret_path()
    path = "/" + secret if secret else "/"
    if not host:
        # 取不到主机名时退回局域网 IP
        return _get_nav_url()
    return f"http://{host}:{DIRECT_PORT}{path}"


# ---------- 访问安全设置（仅网关侧，要求管理员）----------

def _access_state():
    state = access_store.get_state()
    state["secret_enabled"] = bool(state["secret_path"])
    state["nav_url"] = _get_nav_url()
    state["tour_needed"] = access_store.is_tour_needed()
    return state


# wsgi_mini 同一路由只保留最后一次注册，GET 与 POST 需写在同一个视图里
@app.route(GW + "/api/access", methods=["GET", "POST"])
@require_admin
def api_access(req):
    """读取 / 修改导航页访问设置（不返回密码哈希）。

    返回值里的 password 是安全密码明文，供管理页回显；该接口只在飞牛网关侧提供且要求管理员权限，
    9800 公开端口的任何响应都不包含它。

    POST: password_enabled 是否需要安全密码（不传 = 不修改）；password 为新密码（留空表示不修改）；
          logout_all 使所有已登录状态失效；
          secret_path 为新的安全入口路径（空字符串 = 关闭；不传 = 不修改），保存后立即生效
    """
    if req.method == "GET":
        return Response.json({"ok": True, **_access_state()})
    body = req.get_json(silent=True)
    if not isinstance(body, dict):
        return Response.json({"ok": False, "error": "invalid body"}, 400)
    new_password = body.get("password")
    if new_password is not None and not isinstance(new_password, str):
        return Response.json({"ok": False, "error": "安全密码格式不正确"})
    password_enabled = body.get("password_enabled")
    if password_enabled is not None and not isinstance(password_enabled, bool):
        return Response.json({"ok": False, "error": "安全密码开关格式不正确"})
    secret_path = body.get("secret_path")
    if secret_path is not None and not isinstance(secret_path, str):
        return Response.json({"ok": False, "error": "安全入口路径格式不正确"})
    # 新手引导完成标记（看完或跳过）单独处理，不改动访问设置本身
    if body.get("tour_done") is True:
        return Response.json({"ok": access_store.mark_tour_done()})
    logout_all = bool(body.get("logout_all"))
    if (password_enabled is None and new_password is None and not logout_all
            and secret_path is None):
        return Response.json({"ok": False, "error": "没有要修改的内容"})
    ok, error = access_store.configure(
        password_enabled,
        new_password or None,
        logout_all,
        secret_path.strip() if secret_path is not None else None,
    )
    if not ok:
        return Response.json({"ok": False, "error": error})
    return Response.json({"ok": True, **_access_state()})


@app.route(GW + "/api/me")
def api_me(req):
    """返回当前网关登录用户"""
    return Response.json(get_gateway_user(req))


@app.route(GW + "/api/ports")
def api_ports(req):
    """端口检测接口 — 走缓存（60秒），不实时扫描"""
    data = port_scanner.scan_all_ports()
    return Response.json({"ok": "error" not in data, **data})


@app.route(GW + "/api/ports/scan", methods=["POST"])
def api_ports_scan(req):
    """触发端口扫描（异步），刷新缓存。立即返回 scan_id"""
    return Response.json({"ok": True, "scan_id": port_scanner.start_scan()})


@app.route(GW + "/api/app-icon/<appname>")
def api_app_icon(req, appname):
    """飞牛应用图标（管理页「飞牛应用」列表用，仅网关侧）"""
    path = nav_store.get_app_icon_path(appname)
    if not path:
        return Response("Not found", 404)
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return Response("Not found", 404)
    return _send_file(path, nav_store.sniff_image_mime(data) or "image/png")


@app.route(GW + "/api/ports/scan/status")
def api_ports_scan_status(req):
    """查询端口扫描状态（前端轮询）"""
    return Response.json({"ok": True, "status": port_scanner.get_scan_status()})


@app.route(GW + "/api/nav")
def api_nav_legacy(req):
    """导航页数据接口（旧接口，保留兼容）"""
    items = port_scanner.get_nav_items()
    return Response.json({"ok": True, "items": items, "count": len(items)})


_register_nav_api(app, GW, guard=require_admin, extended=True)


@app.route(GW)
def index(req):
    """管理页面 — 主页（/app/moogo 与 /app/moogo/ 等价）"""
    return _admin_page("admin_home.html")


# 管理页拆成多个独立页面：主页 + 卡片 / 安全密码 / 安全入口 / 高级工具。只读页面本身，接口另有鉴权。
# 安全密码与安全入口共用 admin_access.html，由第二个元素决定页面渲染哪一部分。
_ADMIN_PAGES = {
    "cards": "admin_cards.html",
    "password": ("admin_access.html", "password"),
    "secret": ("admin_access.html", "secret"),
    "tools": "admin_tools.html",
}
# 旧地址兼容：1.3.50 及更早版本的「访问安全」页，现拆成两个页面，跳到安全密码页
_ADMIN_REDIRECTS = {"access": "password"}


def _admin_page(filename):
    """返回管理页面的 HTML 文件"""
    try:
        return _read_html(filename)
    except Exception:
        return Response("Error loading admin page", 500)


def _admin_access_page(kind):
    """安全密码页 / 安全入口页：共用 admin_access.html，按 kind 决定显示哪张设置卡片。

    页面地址分别是 /app/moogo/password 和 /app/moogo/secret；
    模板中的 {{PAGE_KIND}} 占位符替换为 password 或 secret，前端脚本据此设置标题并只显示对应卡片。
    """
    try:
        with open(os.path.join(APP_DIR, "admin_access.html"), "r", encoding="utf-8") as f:
            html = f.read()
    except Exception:
        return Response("Error loading admin page", 500)
    html = html.replace("{{PAGE_KIND}}", kind)
    return _html_response(html)


@app.route(GW + "/<page>")
def admin_subpage(req, page):
    """管理子页面：/app/moogo/cards、/app/moogo/password、/app/moogo/secret、/app/moogo/tools。

    旧地址 /app/moogo/access 已拆成 password 和 secret 两页，这里跳转到安全密码页。
    """
    target = _ADMIN_REDIRECTS.get(page)
    if target:
        return _redirect(GW + "/" + target)
    entry = _ADMIN_PAGES.get(page)
    if not entry:
        return Response("Not found", 404)
    if isinstance(entry, tuple):
        return _admin_access_page(entry[1])
    return _admin_page(entry)


@app.route(GW + "/logo.png")
def gw_logo(req):
    """应用 logo"""
    logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")
    if os.path.exists(logo_path):
        return _send_file(logo_path, "image/png")
    return Response("Not found", 404)


@app.route(GW + "/trimapp.js")
def gw_trimapp(req):
    """飞牛前端 JS SDK（@trimjs/web-app，随包内置）— 手机 App 内用系统浏览器打开导航页"""
    sdk_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trimapp.js")
    if os.path.exists(sdk_path):
        return _send_file(sdk_path, "text/javascript; charset=utf-8")
    return Response("Not found", 404)


# ============================================================
# 网关侧导航页（/app/moogo/view）— 供手机飞牛 App 在应用内打开
# 飞牛网关已校验登录，这里不再叠加安全入口 / 安全密码。
# 所有登录用户均可使用，不做权限控制：由上方 require_gateway_admin 统一校验登录。
# 仅提供导航页需要的只读 + 排序 / 点击 / 自由排序接口，管理类接口不在此注册。
# ============================================================
VIEW_PREFIX = GW + "/view"


def _require_gateway_login(fn):
    """装饰器：要求经飞牛网关登录（任意登录用户，不要求管理员）"""
    @wraps(fn)
    def wrapper(req, *args, **kwargs):
        denied = _gateway_forbidden(get_gateway_user(req), admin_required=False)
        if denied is not None:
            return denied
        return fn(req, *args, **kwargs)
    return wrapper


@app.route(VIEW_PREFIX)
def gw_view_index(req):
    """网关侧导航页（/app/moogo/view 与 /app/moogo/view/ 等价）"""
    try:
        return _read_html("nav_page.html")
    except Exception:
        return Response("Error loading page", 500)


@app.route(VIEW_PREFIX + "/api/context")
def gw_view_context(req):
    """导航页运行所需的服务端信息：独立端口地址（已带安全入口）、是否启用安全密码"""
    return Response.json({
        "ok": True,
        "nav_url": _direct_nav_url(req),
        "password_protected": access_store.is_password_enabled(),
    })


@app.route(VIEW_PREFIX + "/logo.png")
def gw_view_logo(req):
    """应用 logo"""
    return gw_logo(req)


# 这里的 PUT /item 只允许改 status（点击后去掉「需验证」标记），不能改名称、地址等管理字段。
_register_nav_api(app, VIEW_PREFIX, guard=_require_gateway_login, extended=False,
                  item_fields=("status",))


# ============================================================
# 更新提醒 — 仅检查 GitHub Release 版本，不做下载/安装
# 用户自行前往 GitHub Release 页面下载 FPK 手动安装
# ============================================================
import urllib.request as _urllib_request

GITHUB_API = "https://api.github.com/repos/wbc389561407/moogo/releases/latest"
# GitHub API 国内镜像兜底（api.github.com 超时时使用）
GITHUB_API_MIRRORS = [
    "https://api.github.com/repos/wbc389561407/moogo/releases/latest",
    "https://ghproxy.net/https://api.github.com/repos/wbc389561407/moogo/releases/latest",
]
_update_cache = {"data": None, "ts": 0}  # 5 分钟缓存

@app.route(GW + "/api/update/check", methods=["GET"])
def gw_update_check(req):
    """检查 GitHub 最新 release，比对版本号（仅提醒，不下载不安装）"""
    now = time.time()
    # 5 分钟缓存（仅缓存成功结果）
    if _update_cache["data"] and _update_cache["data"].get("has_update") is not None and "error" not in _update_cache["data"] and (now - _update_cache["ts"]) < 300:
        return Response.json(_update_cache["data"])

    # 依次尝试 GitHub API 和镜像
    release = None
    last_error = None
    for api_url in GITHUB_API_MIRRORS:
        try:
            request = _urllib_request.Request(api_url, headers={
                "User-Agent": "moogo/1.0",
                "Accept": "application/vnd.github+json",
            })
            resp = _urllib_request.urlopen(request, timeout=8)
            release = json.loads(resp.read().decode("utf-8"))
            if release and release.get("tag_name"):
                break
        except Exception as e:
            last_error = str(e)
            continue

    if not release or not release.get("tag_name"):
        return Response.json({"has_update": False, "error": last_error or "无法访问 GitHub"})

    tag = release.get("tag_name", "")  # v1.0.4
    latest_version = tag.lstrip("v")
    current_version = APP_VERSION

    # 找 FPK 下载地址
    download_url = ""
    for asset in release.get("assets", []):
        if asset.get("name", "").endswith(".fpk"):
            download_url = asset.get("browser_download_url", "")
            break

    result = {
        "has_update": (latest_version != current_version),
        "current_version": current_version,
        "latest_version": latest_version,
        "download_url": download_url,
        "release_notes": release.get("body", "") or "",
        "release_url": release.get("html_url", ""),
    }
    _update_cache["data"] = result
    _update_cache["ts"] = now
    return Response.json(result)


# ============================================================
# 公开导航页应用（独立 TCP 端口 — 局域网无需登录）
# ============================================================
public_app = App("moogo-public")


@public_app.before_request
def check_lan_only(req):
    """限制 9800 端口仅局域网可访问，拒绝公网请求"""
    remote = req.remote_addr or ""
    # 本机回环直接放行
    if remote in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        return None
    try:
        ip = ipaddress.ip_address(remote)
        # 私网地址（10.x / 172.16-31.x / 192.168.x）、链路本地、本机 — 放行
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return None
    except ValueError:
        pass
    # 非局域网 IP，拒绝
    return Response("Forbidden: LAN access only", 403)


@public_app.before_request
def check_secret(req):
    """安全入口：启用了安全入口后，只有访问安全入口路径才能打开导航页。
    有 cookie 时 API 请求放行，但页面入口仍需走安全入口路径。
    cookie 为签名值（密钥存在 access_settings.json），无法伪造。
    路径每次请求都从配置读取，所以在管理页修改后立即生效。
    """
    secret = access_store.get_secret_path()
    if not secret:
        return None  # 未启用安全入口，全部放行

    path = req.path.strip("/")

    # logo.png 始终放行
    if path == "logo.png":
        return None

    passed_secret = access_store.verify_token(req.cookies.get(access_store.SECRET_COOKIE), "secret")

    # 访问安全入口路径 → 返回导航页 + 设 cookie（24 小时）
    if path == secret:
        if access_store.is_password_enabled() and not _has_valid_session(req):
            # 安全入口与安全密码同时开启：先去登录页，登录后回到安全入口
            resp = _redirect("/login")
        else:
            try:
                resp = _read_html("nav_page.html")
            except Exception:
                return Response("Error", 500)
        resp.set_cookie(access_store.SECRET_COOKIE, access_store.issue_token("secret"),
                        max_age=86400, http_only=True, same_site="Lax")
        return resp

    # 有 cookie → API 请求放行；启用了安全密码时登录页也放行
    # （访问安全入口后会跳转到登录页，这里不能拦截）
    if passed_secret:
        if path.startswith("api/") or (path == "login" and access_store.is_password_enabled()):
            return None
        # 有 cookie 但访问的不是安全入口路径也不是 API → are you ok ?
        return Response("are you ok ?")

    # 无 cookie 的 API 请求
    if path.startswith("api/"):
        return Response.json({"ok": False, "error": "unauthorized"}, 403)

    # 其他所有请求 → are you ok ?
    return Response("are you ok ?")


def _redirect(location):
    resp = Response("", 302)
    resp.set_header("Location", location)
    return resp


def _has_valid_session(req):
    """是否已通过安全密码登录"""
    return access_store.verify_token(req.cookies.get(access_store.SESSION_COOKIE))


@public_app.before_request
def check_password(req):
    """安全密码：启用后，导航页和接口都需要登录状态（签名 cookie，24 小时）。

    登录页、登录接口、状态接口可访问；未登录时页面请求跳转登录页，接口返回 403。
    安全入口的检查在前一个钩子里完成，这里不改变其行为。
    """
    if not access_store.is_password_enabled():
        return None

    path = req.path.strip("/")

    if path == "logo.png" or _has_valid_session(req):
        return None

    if path in ("login", "api/auth/login", "api/auth/status"):
        return None

    if path.startswith("api/"):
        return Response.json({"ok": False, "error": "unauthorized: password required"}, 403)

    if path == "":
        return _redirect("/login")

    return Response("are you ok ?")


def _login_redirect_target(req):
    """登录后的跳转目标：已通过安全入口时回到安全入口，否则回首页"""
    secret = access_store.get_secret_path()
    if secret and access_store.verify_token(req.cookies.get(access_store.SECRET_COOKIE), "secret"):
        return "/" + secret
    return "/"


@public_app.route("/login")
def public_login_page(req):
    """安全密码登录页"""
    if not access_store.is_password_enabled():
        return _redirect("/")
    if _has_valid_session(req):
        return _redirect(_login_redirect_target(req))
    try:
        return _read_html("login_page.html")
    except Exception:
        return Response("Error loading page", 500)


@public_app.route("/api/auth/login", methods=["POST"])
def public_login(req):
    """校验安全密码，通过后写入登录 cookie。同一 IP 连续失败 5 次锁定 5 分钟"""
    if not access_store.is_password_enabled():
        return Response.json({"ok": False, "error": "not found"}, 404)
    ip = req.remote_addr or ""
    remaining = access_store.locked_for(ip)
    if remaining:
        return Response.json({"ok": False, "error": "尝试次数过多，请 %d 秒后再试" % remaining,
                              "retry_after": remaining})
    body = req.get_json(silent=True)
    password = body.get("password") if isinstance(body, dict) else None
    if not access_store.verify_password(password):
        access_store.record_failure(ip)
        return Response.json({"ok": False, "error": "安全密码错误"})
    access_store.clear_failures(ip)
    resp = Response.json({"ok": True, "redirect": _login_redirect_target(req)})
    resp.set_cookie(access_store.SESSION_COOKIE, access_store.issue_token(),
                    max_age=access_store.SESSION_TTL, http_only=True, same_site="Lax")
    return resp


@public_app.route("/api/auth/logout", methods=["POST"])
def public_logout(req):
    """退出登录：清除登录 cookie"""
    resp = Response.json({"ok": True})
    resp.set_cookie(access_store.SESSION_COOKIE, "", max_age=0)
    return resp


@public_app.route("/api/auth/status")
def public_auth_status(req):
    """当前是否启用了安全密码、本浏览器是否已登录"""
    return Response.json({"ok": True, "enabled": access_store.is_password_enabled(),
                          "authed": _has_valid_session(req)})


@public_app.route("/")
def public_index(req):
    """公开导航页 — before_request 已处理安全入口检查"""
    try:
        return _read_html("nav_page.html")
    except Exception:
        return Response("Error loading page", 500)


@public_app.route("/logo.png")
def public_logo(req):
    """应用 logo"""
    logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")
    if os.path.exists(logo_path):
        return _send_file(logo_path, "image/png")
    return Response("Not found", 404)


_register_nav_api(public_app, "", guard=_noop, extended=False)


# ============================================================
# 启动
# ============================================================
def main():
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] moogo v{APP_VERSION} starting "
          f"(Python {sys.version.split()[0]}, stdlib only)")

    # 1. Unix Socket 服务器（飞牛统一网关用）
    unix_server = ThreadingUnixWSGIServer(SOCKET_PATH, app)
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] listening on: {SOCKET_PATH}")
    print(f"  Gateway prefix: {GATEWAY_PREFIX}")
    print(f"  Config dir:     {CONFIG_DIR}")

    # 2. TCP 端口服务器（公开导航页，多线程避免扫描阻塞）
    from wsgiref.simple_server import WSGIServer, make_server as wsgi_make_server

    class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    # 端口固定为向导 / 启动参数指定的端口：被占用时直接启动失败，绝不改绑其他端口
    # （改绑会让应用中心显示的地址打开别的应用）
    port = DIRECT_PORT
    try:
        tcp_server = wsgi_make_server("0.0.0.0", port, public_app, server_class=ThreadingWSGIServer)
    except OSError as exc:
        # 端口被占用：撤掉已建好的 Unix Socket 再退出，避免 cmd/main 把残留 Socket 误判为启动成功
        try:
            os.unlink(SOCKET_PATH)
        except OSError:
            pass
        print(f"FATAL: 导航页端口 {port} 无法监听（{exc}）。请打开 应用中心 → 已安装 → MooGo导航 → 应用设置 → 运行设置，换一个未被占用的端口后重新启动。", file=sys.stderr)
        sys.stderr.flush()
        raise SystemExit(1)

    print(f"  Direct HTTP:    http://0.0.0.0:{port} (局域网导航页，无需登录)")
    sys.stdout.flush()

    # TCP 服务器放后台线程运行
    threading.Thread(target=tcp_server.serve_forever, daemon=True).start()

    # 3. 启动自动扫描：启动时后台扫描一次 + 每 12 小时定时扫描
    #    JSON 已存在则秒开页面，扫描在后台静默更新
    nav_store.start_auto_scan()

    # Unix Socket 服务器主线程运行
    unix_server.serve_forever()


if __name__ == "__main__":
    main()
