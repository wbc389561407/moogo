#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
牛达 MooGo — server.py
端口检测 + 自动导航 FPK 应用主服务

通过 Unix Socket 提供服务，接入飞牛统一网关。
第一阶段：最小可运行骨架（占位页面 + 健康检查 API）。
后续阶段逐步加入端口检测、应用识别、导航页等功能。
"""

import os
import sys
import time
import json
import re
import socket

from flask import Flask, jsonify, request, Response, send_file
from socketserver import ThreadingMixIn, UnixStreamServer

# 端口检测引擎 + 导航持久化
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import port_scanner
import nav_store

# ============================================================
# Unix Socket WSGI 服务器（不依赖 wsgiref.simple_server）
# ============================================================
class WSGIUnixHandler:
    """处理 Unix Socket 上的 HTTP 请求，转交给 WSGI app（Flask）。
    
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

        # 调用 Flask app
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


class SilentWSGIHandler:
    """占位（WSGIUnixHandler 已内联日志静默）"""
    pass


# ============================================================
# 启动
# ============================================================
import threading

def main():
    # 1. Unix Socket 服务器（飞牛统一网关用）
    unix_server = ThreadingUnixWSGIServer(SOCKET_PATH, app)
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] moogo v{APP_VERSION} listening on: {SOCKET_PATH}")
    print(f"  Gateway prefix: {GATEWAY_PREFIX}")
    print(f"  Config dir:     {CONFIG_DIR}")

    # 2. TCP 端口服务器（公开导航页，多线程避免扫描阻塞）
    from wsgiref.simple_server import WSGIServer, make_server as wsgi_make_server
    from socketserver import ThreadingMixIn
    import socket as _socket_module

    class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    # 检查端口是否被占用，占用则递增
    port = DIRECT_PORT
    for try_port in range(port, port + 20):
        try:
            with _socket_module.socket(_socket_module.AF_INET, _socket_module.SOCK_STREAM) as test_sock:
                test_sock.setsockopt(_socket_module.SOL_SOCKET, _socket_module.SO_REUSEADDR, 1)
                test_sock.bind(("0.0.0.0", try_port))
                port = try_port
                break
        except OSError:
            continue

    # 用多线程 WSGI 服务器，避免后台扫描阻塞前端请求
    tcp_server = wsgi_make_server("0.0.0.0", port, public_app, server_class=ThreadingWSGIServer)
    print(f"  Direct HTTP:    http://0.0.0.0:{port} (局域网导航页，无需登录)")
    sys.stdout.flush()

    # TCP 服务器放后台线程运行
    tcp_thread = threading.Thread(target=tcp_server.serve_forever, daemon=True)
    tcp_thread.start()

    # Unix Socket 服务器主线程运行
    unix_server.serve_forever()

# ============================================================
# 应用信息
# ============================================================
APP_NAME = "moogo"
APP_VERSION = "1.0.8"

# 环境变量（由 cmd/main 注入）
GATEWAY_PREFIX = os.environ.get("GATEWAY_PREFIX", "/app/moogo")
SOCKET_PATH = os.environ.get("SOCKET_PATH", "/tmp/app.sock")
APP_DIR = os.environ.get("APP_DIR", os.path.dirname(os.path.abspath(__file__)))
# 独立 TCP 端口（局域网直接访问，不需要登录飞牛）
DIRECT_PORT = int(os.environ.get("NASNAV_PORT", "9800"))
# 安全入口路径（留空则不启用安全入口）
SECRET_PATH = os.environ.get("NASNAV_SECRET", "").strip().strip("/")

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
    if SECRET_PATH:
        return f"http://{ip}:{port}/{SECRET_PATH}"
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

# ============================================================
# Flask 应用
# ============================================================
app = Flask(__name__)

# ============================================================
# 网关用户上下文
# ============================================================
def get_gateway_user():
    """读取飞牛统一网关转发的可信用户上下文"""
    h = request.headers
    uid = (h.get("X-Trim-Userid") or "").strip()
    return {
        "uid": uid or None,
        "username": (h.get("X-Trim-Username") or "").strip() or None,
        "isAdmin": (h.get("X-Trim-Isadmin") or "").strip().lower() == "true",
        "authenticated": bool(uid),
    }


def require_admin():
    """装饰器：要求经网关鉴权且为管理员"""
    from functools import wraps

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            u = get_gateway_user()
            if not u["authenticated"]:
                return jsonify({"ok": False, "error": "unauthorized: gateway login required"}), 403
            if not u["isAdmin"]:
                return jsonify({"ok": False, "error": "forbidden: admin required"}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator


# ============================================================
# API 路由（网关专用 — 需要飞牛登录）
# 注意：不带 /api/* 根路径别名，管理接口只在网关内可见
# ============================================================

@app.route("/app/moogo/api/health")
def api_health():
    """健康检查 — 验证应用存活"""
    return jsonify({
        "ok": True,
        "app": APP_NAME,
        "version": APP_VERSION,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "socket": SOCKET_PATH,
        "config_dir": CONFIG_DIR,
        "nav_url": _get_nav_url(),
    })


@app.route("/app/moogo/api/me")
def api_me():
    """返回当前网关登录用户"""
    return jsonify(get_gateway_user())


@app.route("/app/moogo/api/ports")
def api_ports():
    """端口检测接口 — 扫描所有监听端口 + 三层识别 + 可达性 + Web 探测"""
    data = port_scanner.scan_all_ports()
    return jsonify({
        "ok": "error" not in data,
        **data,
    })


@app.route("/app/moogo/api/nav")
def api_nav():
    """导航页数据接口（旧接口，保留兼容）"""
    items = port_scanner.get_nav_items()
    return jsonify({
        "ok": True,
        "items": items,
        "count": len(items),
    })

# 网关端导航管理 API（与 public_app 相同的路由，供管理页面使用）
@app.route("/app/moogo/api/nav/config")
def gw_nav_config():
    data = nav_store.load_nav_data()
    if data is None:
        data = nav_store.initialize_nav_data()
    return jsonify({"ok": True, "data": data})

@app.route("/app/moogo/api/nav/scan", methods=["POST"])
def gw_nav_scan():
    scan_id = nav_store.start_background_scan()
    return jsonify({"ok": True, "scan_id": scan_id})

@app.route("/app/moogo/api/nav/scan/status")
def gw_nav_scan_status():
    status = nav_store.get_scan_status()
    return jsonify({"ok": True, "status": status})

@app.route("/app/moogo/api/nav/click", methods=["POST"])
def gw_nav_click():
    body = request.get_json(silent=True) or {}
    item_id = body.get("id")
    if not item_id:
        return jsonify({"ok": False, "error": "id required"}), 400
    ok = nav_store.record_click(item_id)
    return jsonify({"ok": ok})

@app.route("/app/moogo/api/nav/click-set", methods=["POST"])
def gw_nav_click_set():
    body = request.get_json(silent=True) or {}
    item_id = body.get("id")
    count = body.get("count", 0)
    if not item_id:
        return jsonify({"ok": False, "error": "id required"}), 400
    ok = nav_store.set_click_count(item_id, int(count))
    return jsonify({"ok": ok})

@app.route("/app/moogo/api/nav/item", methods=["PUT"])
def gw_nav_update_item():
    body = request.get_json(silent=True) or {}
    item_id = body.get("id")
    if not item_id:
        return jsonify({"ok": False, "error": "id required"}), 400
    updates = {}
    for key in ("name", "remark", "category", "status", "visible", "custom_order", "endpoints"):
        if key in body:
            updates[key] = body[key]
    ok = nav_store.update_item(item_id, updates)
    return jsonify({"ok": ok})

@app.route("/app/moogo/api/nav/delete", methods=["POST"])
def gw_nav_delete():
    body = request.get_json(silent=True) or {}
    item_id = body.get("id")
    if not item_id:
        return jsonify({"ok": False, "error": "id required"}), 400
    ok = nav_store.delete_item(item_id)
    return jsonify({"ok": ok})

@app.route("/app/moogo/api/nav/create", methods=["POST"])
def gw_nav_create():
    """手动创建标签"""
    body = request.get_json(silent=True) or {}
    name = body.get("name")
    url = body.get("url")
    port = body.get("port")
    if not name or not url or not port:
        return jsonify({"ok": False, "error": "name, url, port required"}), 400
    ok, result = nav_store.create_item(name, url, int(port), body.get("remark", ""), body.get("visible", True), body.get("endpoints"))
    return jsonify({"ok": ok, "id": result if ok else None, "error": result if not ok else None})

@app.route("/app/moogo/api/nav/sort", methods=["POST"])
def gw_nav_sort():
    body = request.get_json(silent=True) or {}
    strategy = body.get("strategy")
    if not strategy:
        return jsonify({"ok": False, "error": "strategy required"}), 400
    ok = nav_store.set_sort_strategy(strategy)
    return jsonify({"ok": ok})

@app.route("/app/moogo/api/nav/reorder", methods=["POST"])
def gw_nav_reorder():
    body = request.get_json(silent=True) or {}
    source_id = body.get("source_id")
    target_id = body.get("target_id")
    if source_id and target_id:
        ok = nav_store.reorder_item(source_id, target_id)
        return jsonify({"ok": ok})
    item_id = body.get("id")
    direction = body.get("direction")
    if item_id and direction:
        ok = nav_store.swap_custom_order(item_id, direction)
        return jsonify({"ok": ok})
    return jsonify({"ok": False, "error": "source_id and target_id required"}), 400

@app.route("/app/moogo/api/nav/reorder-all", methods=["POST"])
def gw_nav_reorder_all():
    """按 DOM 顺序重新编号 custom_order"""
    body = request.get_json(silent=True) or {}
    ids = body.get("ids")
    if not ids or not isinstance(ids, list):
        return jsonify({"ok": False, "error": "ids list required"}), 400
    ok = nav_store.reorder_all(ids)
    return jsonify({"ok": ok})

@app.route("/app/moogo/api/nav/icon/<filename>")
def gw_nav_icon(filename):
    icon_path = nav_store.get_icon_path(filename)
    if icon_path:
        return send_file(icon_path, mimetype="image/png")
    return Response("Not found", status=404)


# ============================================================
# 主页面（网关 — 完整管理面板）
# ============================================================
@app.route("/app/moogo/")
@app.route("/app/moogo")
def index():
    """管理页面 — 返回独立 HTML 文件"""
    html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin_page.html")
    try:
        with open(html_path, "r", encoding="utf-8") as f:
            html = f.read()
        return Response(html, content_type="text/html; charset=utf-8")
    except Exception:
        return Response("Error loading admin page", status=500)

@app.route("/app/moogo/logo.png")
def gw_logo():
    """应用 logo"""
    logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")
    if os.path.exists(logo_path):
        return send_file(logo_path, mimetype="image/png")
    return Response("Not found", status=404)


# ============================================================
# 公开导航页（独立端口 — 局域网无需登录）
# ============================================================
public_app = Flask(__name__)

@public_app.before_request
def check_secret():
    """安全入口：配置了 SECRET_PATH 后，只有访问安全入口路径才能打开导航页。
    有 cookie 时 API 请求放行，但页面入口仍需走安全入口路径。
    """
    if not SECRET_PATH:
        return None  # 未配置安全入口，全部放行

    from flask import request as req

    path = req.path.strip("/")

    # logo.png 始终放行
    if path == "logo.png":
        return None

    # 访问安全入口路径 → 返回导航页 + 设 cookie
    if path == SECRET_PATH or path == SECRET_PATH + "/":
        html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nav_page.html")
        try:
            with open(html_path, "r", encoding="utf-8") as f:
                html = f.read()
            resp = Response(html, content_type="text/html; charset=utf-8")
            resp.set_cookie("moogo_authed", "1", max_age=86400)
            return resp
        except Exception:
            return Response("Error", status=500)

    # 有 cookie → API 请求放行
    if req.cookies.get("moogo_authed") == "1":
        if path.startswith("api/"):
            return None
        # 有 cookie 但访问的不是安全入口路径也不是 API → are you ok ?
        return Response("are you ok ?", content_type="text/plain; charset=utf-8")

    # 无 cookie 的 API 请求
    if path.startswith("api/"):
        return jsonify({"ok": False, "error": "unauthorized"}), 403

    # 其他所有请求 → are you ok ?
    return Response("are you ok ?", content_type="text/plain; charset=utf-8")

@public_app.route("/")
def public_index():
    """公开导航页 — before_request 已处理安全入口检查"""
    html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nav_page.html")
    try:
        with open(html_path, "r", encoding="utf-8") as f:
            html = f.read()
        return Response(html, content_type="text/html; charset=utf-8")
    except Exception:
        return Response("Error loading page", status=500)

@public_app.route("/logo.png")
def public_logo():
    """应用 logo"""
    logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")
    if os.path.exists(logo_path):
        return send_file(logo_path, mimetype="image/png")
    return Response("Not found", status=404)

@public_app.route("/api/nav/config")
def public_nav_config():
    """读取导航配置（JSON 文件），不存在则初始化"""
    data = nav_store.load_nav_data()
    if data is None:
        data = nav_store.initialize_nav_data()
    return jsonify({"ok": True, "data": data})

@public_app.route("/api/nav/scan", methods=["POST"])
def public_nav_scan():
    """触发后台扫描（异步），立即返回 scan_id"""
    scan_id = nav_store.start_background_scan()
    return jsonify({"ok": True, "scan_id": scan_id})

@public_app.route("/api/nav/scan/status")
def public_nav_scan_status():
    """查询扫描状态（前端轮询）"""
    status = nav_store.get_scan_status()
    return jsonify({"ok": True, "status": status})

@public_app.route("/api/nav/click", methods=["POST"])
def public_nav_click():
    """记录标签点击"""
    body = request.get_json(silent=True) or {}
    item_id = body.get("id")
    if not item_id:
        return jsonify({"ok": False, "error": "id required"}), 400
    ok = nav_store.record_click(item_id)
    return jsonify({"ok": ok})

@public_app.route("/api/nav/item", methods=["PUT"])
def public_nav_update_item():
    """编辑标签（改名/备注/分类/确认新增）"""
    body = request.get_json(silent=True) or {}
    item_id = body.get("id")
    if not item_id:
        return jsonify({"ok": False, "error": "id required"}), 400
    updates = {}
    for key in ("name", "remark", "category", "status", "visible", "custom_order", "endpoints"):
        if key in body:
            updates[key] = body[key]
    ok = nav_store.update_item(item_id, updates)
    return jsonify({"ok": ok})

@public_app.route("/api/nav/category", methods=["POST"])
def public_nav_add_category():
    """新增分类"""
    body = request.get_json(silent=True) or {}
    name = body.get("name")
    if not name:
        return jsonify({"ok": False, "error": "name required"}), 400
    cat_id = nav_store.add_category(name)
    return jsonify({"ok": True, "id": cat_id})

@public_app.route("/api/nav/icon/<filename>")
def public_nav_icon(filename):
    """返回图标文件"""
    icon_path = nav_store.get_icon_path(filename)
    if icon_path:
        return send_file(icon_path, mimetype="image/png")
    return Response("Not found", status=404)

@public_app.route("/api/nav/sort", methods=["POST"])
def public_nav_sort():
    """设置排序策略"""
    body = request.get_json(silent=True) or {}
    strategy = body.get("strategy")
    if not strategy:
        return jsonify({"ok": False, "error": "strategy required"}), 400
    ok = nav_store.set_sort_strategy(strategy)
    return jsonify({"ok": ok})

@public_app.route("/api/nav/reorder", methods=["POST"])
def public_nav_reorder():
    """自由排序：拖拽插入式重排（source_id 移到 target_id 位置）"""
    body = request.get_json(silent=True) or {}
    source_id = body.get("source_id")
    target_id = body.get("target_id")
    if source_id and target_id:
        ok = nav_store.reorder_item(source_id, target_id)
        return jsonify({"ok": ok})
    item_id = body.get("id")
    direction = body.get("direction")
    if item_id and direction:
        ok = nav_store.swap_custom_order(item_id, direction)
        return jsonify({"ok": ok})
    return jsonify({"ok": False, "error": "source_id and target_id required"}), 400

@public_app.route("/api/nav/reorder-all", methods=["POST"])
def public_nav_reorder_all():
    """按 DOM 顺序重新编号 custom_order（拖拽放下后调用）"""
    body = request.get_json(silent=True) or {}
    ids = body.get("ids")
    if not ids or not isinstance(ids, list):
        return jsonify({"ok": False, "error": "ids list required"}), 400
    ok = nav_store.reorder_all(ids)
    return jsonify({"ok": ok})

@public_app.route("/api/nav/click-set", methods=["POST"])
def public_nav_click_set():
    """直接设置点击次数（管理页面编辑用）"""
    body = request.get_json(silent=True) or {}
    item_id = body.get("id")
    count = body.get("count", 0)
    if not item_id:
        return jsonify({"ok": False, "error": "id required"}), 400
    ok = nav_store.set_click_count(item_id, int(count))
    return jsonify({"ok": ok})

@public_app.route("/api/nav/delete", methods=["POST"])
def public_nav_delete():
    """删除标签（从 JSON 中移除，下次扫描还会出现）"""
    body = request.get_json(silent=True) or {}
    item_id = body.get("id")
    if not item_id:
        return jsonify({"ok": False, "error": "id required"}), 400
    ok = nav_store.delete_item(item_id)
    return jsonify({"ok": ok})

@public_app.route("/api/nav/create", methods=["POST"])
def public_nav_create():
    """手动创建标签"""
    body = request.get_json(silent=True) or {}
    name = body.get("name")
    url = body.get("url")
    port = body.get("port")
    if not name or not url or not port:
        return jsonify({"ok": False, "error": "name, url, port required"}), 400
    ok, result = nav_store.create_item(name, url, int(port), body.get("remark", ""), body.get("visible", True), body.get("endpoints"))
    return jsonify({"ok": ok, "id": result if ok else None, "error": result if not ok else None})


# ============================================================
# 更新管理 — 检测 GitHub Release + 下载 + 安装
# ============================================================
import subprocess as _subprocess
import tempfile as _tempfile

GITHUB_API = "https://api.github.com/repos/wbc389561407/moogo/releases/latest"
# GitHub API 国内镜像兜底（api.github.com 超时时使用）
GITHUB_API_MIRRORS = [
    "https://api.github.com/repos/wbc389561407/moogo/releases/latest",
    "https://ghproxy.net/https://api.github.com/repos/wbc389561407/moogo/releases/latest",
]
_update_cache = {"data": None, "ts": 0}  # 5 分钟缓存
_download_status = {
    "status": "idle", "progress": 0, "downloaded": 0,
    "total": 0, "error": None, "path": "", "cancel": False,
}

@app.route("/app/moogo/api/update/check", methods=["GET"])
def gw_update_check():
    """检查 GitHub 最新 release，比对版本号"""
    import urllib.request as ur
    now = time.time()
    # 5 分钟缓存（仅缓存成功结果）
    if _update_cache["data"] and _update_cache["data"].get("has_update") is not None and "error" not in _update_cache["data"] and (now - _update_cache["ts"]) < 300:
        return jsonify(_update_cache["data"])

    # 依次尝试 GitHub API 和镜像
    release = None
    last_error = None
    for api_url in GITHUB_API_MIRRORS:
        try:
            req = ur.Request(api_url, headers={
                "User-Agent": "moogo/1.0",
                "Accept": "application/vnd.github+json",
            })
            resp = ur.urlopen(req, timeout=8)
            release = json.loads(resp.read().decode("utf-8"))
            if release and release.get("tag_name"):
                break
        except Exception as e:
            last_error = str(e)
            continue

    if not release or not release.get("tag_name"):
        return jsonify({"has_update": False, "error": last_error or "无法访问 GitHub"}), 200

    tag = release.get("tag_name", "")  # v1.0.4
    latest_version = tag.lstrip("v")
    current_version = APP_VERSION

    # 找 FPK 下载地址
    download_url = ""
    for asset in release.get("assets", []):
        if asset.get("name", "").endswith(".fpk"):
            download_url = asset.get("browser_download_url", "")
            break

    release_notes = release.get("body", "") or ""

    has_update = (latest_version != current_version)

    result = {
        "has_update": has_update,
        "current_version": current_version,
        "latest_version": latest_version,
        "download_url": download_url,
        "release_notes": release_notes,
        "release_url": release.get("html_url", ""),
    }
    _update_cache["data"] = result
    _update_cache["ts"] = now
    return jsonify(result)

@app.route("/app/moogo/api/update/download", methods=["POST"])
def gw_update_download():
    """启动后台下载 FPK，立即返回。前端轮询 /progress 查进度"""
    import urllib.request as ur
    body = request.get_json(silent=True) or {}
    download_url = body.get("download_url", "")
    if not download_url:
        return jsonify({"ok": False, "error": "download_url required"}), 400

    # 如果已经在下载中，不重复启动
    if _download_status["status"] == "downloading":
        return jsonify({"ok": True, "message": "已在下载中"})

    filename = download_url.split("/")[-1]
    if not filename.endswith(".fpk"):
        filename = "moogo-update.fpk"
    tmp_path = os.path.join("/tmp", filename)

    # 重置状态
    _download_status.update({
        "status": "downloading", "progress": 0, "downloaded": 0,
        "total": 0, "error": None, "path": tmp_path, "cancel": False,
    })

    def _do_download():
        """后台下载线程"""
        urls_to_try = [
            (download_url, "GitHub"),
            (download_url.replace("https://github.com", "https://ghproxy.net/https://github.com"), "ghproxy.net"),
            (download_url.replace("https://github.com", "https://gh.con.sh/https://github.com"), "gh.con.sh"),
        ]
        last_error = None
        for url, source_name in urls_to_try:
            if _download_status["cancel"]:
                _download_status["status"] = "cancelled"
                return
            try:
                _download_status["error"] = None
                # 标记正在连接哪个源
                _download_status["total"] = -1  # -1 表示正在连接
                _download_status["downloaded"] = 0
                _download_status["progress"] = 0

                req = ur.Request(url, headers={"User-Agent": "moogo/1.0"})
                resp = ur.urlopen(req, timeout=15)
                total = int(resp.headers.get("Content-Length", 0))
                _download_status["total"] = total

                downloaded = 0
                with open(tmp_path, "wb") as f:
                    while True:
                        if _download_status["cancel"]:
                            f.close()
                            os.remove(tmp_path)
                            _download_status["status"] = "cancelled"
                            return
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        f.write(chunk)
                        downloaded += len(chunk)
                        _download_status["downloaded"] = downloaded
                        if total > 0:
                            _download_status["progress"] = round(downloaded * 100 / total)

                size = os.path.getsize(tmp_path)
                if size > 1000:
                    _download_status["status"] = "done"
                    _download_status["progress"] = 100
                    return
                last_error = f"文件过小 ({size} bytes)"
            except Exception as e:
                last_error = f"{source_name}: {e}"
                continue

        _download_status["status"] = "error"
        _download_status["error"] = last_error or "下载失败"

    thread = threading.Thread(target=_do_download, daemon=True)
    thread.start()
    return jsonify({"ok": True, "message": "下载已开始"})


@app.route("/app/moogo/api/update/progress", methods=["GET"])
def gw_update_progress():
    """查询下载进度"""
    return jsonify(dict(_download_status))


@app.route("/app/moogo/api/update/cancel", methods=["POST"])
def gw_update_cancel():
    """取消下载"""
    if _download_status["status"] == "downloading":
        _download_status["cancel"] = True
        return jsonify({"ok": True, "message": "取消中"})
    return jsonify({"ok": False, "message": "当前不在下载中"})

@app.route("/app/moogo/api/update/install", methods=["POST"])
def gw_update_install():
    """安装 FPK — fork 子进程执行，父进程立即返回（安装会杀掉当前服务）"""
    body = request.get_json(silent=True) or {}
    fpk_path = body.get("path", "")
    if not fpk_path or not os.path.exists(fpk_path):
        return jsonify({"ok": False, "error": "FPK file not found: " + str(fpk_path)}), 400

    try:
        # fork 子进程：延迟 1 秒后执行安装（让 HTTP 响应先发出去）
        # 先停止当前应用，再安装，避免文件占用冲突
        script = f'''#!/bin/bash
sleep 1
# 尝试多种路径找到 appcenter-cli
APPCENTER=$(which appcenter-cli 2>/dev/null || echo "/usr/local/bin/appcenter-cli")
if [ ! -x "$APPCENTER" ]; then
  APPCENTER="/usr/bin/appcenter-cli"
fi
echo "Using: $APPCENTER" > /tmp/moogo-update.log
"$APPCENTER" install-fpk "{fpk_path}" >> /tmp/moogo-update.log 2>&1
rm -f "{fpk_path}"
'''
        script_path = "/tmp/moogo-install.sh"
        with open(script_path, "w") as f:
            f.write(script)
        os.chmod(script_path, 0o755)

        _subprocess.Popen(["bash", script_path],
                          stdout=_subprocess.DEVNULL,
                          stderr=_subprocess.DEVNULL,
                          start_new_session=True)

        return jsonify({"ok": True, "message": "安装已启动，服务将短暂重启"})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 200


# ============================================================
# 启动入口
# ============================================================
if __name__ == "__main__":
    main()
