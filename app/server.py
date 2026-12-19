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
APP_VERSION = "1.0.0"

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
    for key in ("name", "remark", "category", "status", "visible", "custom_order"):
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
    ok, result = nav_store.create_item(name, url, int(port), body.get("remark", ""), body.get("visible", True))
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
    for key in ("name", "remark", "category", "status", "visible", "custom_order"):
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
    ok, result = nav_store.create_item(name, url, int(port), body.get("remark", ""), body.get("visible", True))
    return jsonify({"ok": ok, "id": result if ok else None, "error": result if not ok else None})


def _render_main_page(user):
    username = user.get("username") or "访客"
    is_admin = user.get("isAdmin", False)

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>牛达 MooGo</title>
  <style>
    :root {{
      --bg: #f0f2f5;
      --card-bg: #ffffff;
      --text: #1f2937;
      --text-muted: #6b7280;
      --text-light: #9ca3af;
      --border: #e5e7eb;
      --border-light: #f3f4f6;
      --primary: #3b82f6;
      --primary-light: #dbeafe;
      --primary-dark: #2563eb;
      --success: #10b981;
      --success-light: #d1fae5;
      --warning: #f59e0b;
      --warning-light: #fef3c7;
      --danger: #ef4444;
      --danger-light: #fee2e2;
      --purple: #8b5cf6;
      --purple-light: #ede9fe;
      --radius: 10px;
      --radius-sm: 6px;
    }}
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
    }}
    /* ===== 顶部栏 ===== */
    .header {{
      background: var(--card-bg);
      border-bottom: 1px solid var(--border);
      padding: 12px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      position: sticky;
      top: 0;
      z-index: 100;
    }}
    .header-left {{
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .header-logo {{
      width: 32px; height: 32px;
      border-radius: 8px;
      background: linear-gradient(135deg, #3b82f6, #6366f1);
      display: flex;
      align-items: center;
      justify-content: center;
      color: white;
      font-weight: 800;
      font-size: 16px;
    }}
    .header-title {{
      font-size: 18px;
      font-weight: 700;
    }}
    .header-right {{
      display: flex;
      align-items: center;
      gap: 12px;
      font-size: 13px;
      color: var(--text-muted);
    }}
    .header-user {{
      display: flex;
      align-items: center;
      gap: 6px;
    }}
    .header-user .avatar {{
      width: 24px; height: 24px;
      border-radius: 50%;
      background: var(--primary-light);
      color: var(--primary);
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 12px;
      font-weight: 600;
    }}
    .btn {{
      padding: 6px 14px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--card-bg);
      cursor: pointer;
      font-size: 13px;
      color: var(--text);
      transition: all 0.15s;
    }}
    .btn:hover {{ border-color: var(--primary); color: var(--primary); }}
    .btn-primary {{
      background: var(--primary);
      color: white;
      border-color: var(--primary);
    }}
    .btn-primary:hover {{ background: var(--primary-dark); color: white; }}
    .btn.loading {{ opacity: 0.6; pointer-events: none; }}
    /* ===== Tab 栏 ===== */
    .tabs {{
      display: flex;
      gap: 4px;
      padding: 0 24px;
      background: var(--card-bg);
      border-bottom: 1px solid var(--border);
    }}
    .tab {{
      padding: 10px 18px;
      cursor: pointer;
      font-size: 14px;
      color: var(--text-muted);
      border-bottom: 2px solid transparent;
      transition: all 0.15s;
    }}
    .tab:hover {{ color: var(--text); }}
    .tab.active {{
      color: var(--primary);
      border-bottom-color: var(--primary);
      font-weight: 600;
    }}
    .tab-badge {{
      display: inline-block;
      background: var(--border-light);
      color: var(--text-muted);
      padding: 1px 7px;
      border-radius: 10px;
      font-size: 11px;
      margin-left: 4px;
    }}
    .tab.active .tab-badge {{
      background: var(--primary-light);
      color: var(--primary);
    }}
    /* ===== 主内容 ===== */
    .main {{
      padding: 20px 24px;
      max-width: 1400px;
      margin: 0 auto;
    }}
    .view {{ display: none; }}
    .view.active {{ display: block; }}
    /* ===== 统计卡片 ===== */
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .stat-card {{
      background: var(--card-bg);
      padding: 16px;
      border-radius: var(--radius);
      border: 1px solid var(--border);
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .stat-icon {{
      width: 40px; height: 40px;
      border-radius: 10px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 18px;
      flex-shrink: 0;
    }}
    .stat-icon.blue {{ background: var(--primary-light); color: var(--primary); }}
    .stat-icon.green {{ background: var(--success-light); color: var(--success); }}
    .stat-icon.orange {{ background: var(--warning-light); color: var(--warning); }}
    .stat-icon.gray {{ background: var(--border-light); color: var(--text-muted); }}
    .stat-icon.purple {{ background: var(--purple-light); color: var(--purple); }}
    .stat-icon.red {{ background: var(--danger-light); color: var(--danger); }}
    .stat-num {{
      font-size: 24px;
      font-weight: 800;
      line-height: 1;
    }}
    .stat-label {{
      font-size: 12px;
      color: var(--text-muted);
      margin-top: 2px;
    }}
    /* ===== 搜索栏 ===== */
    .toolbar {{
      display: flex;
      gap: 10px;
      margin-bottom: 16px;
      align-items: center;
      flex-wrap: wrap;
    }}
    .search-box {{
      flex: 1;
      min-width: 200px;
      padding: 8px 14px;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      font-size: 14px;
      outline: none;
      transition: border-color 0.15s;
    }}
    .search-box:focus {{ border-color: var(--primary); }}
    .filter-group {{
      display: flex;
      gap: 4px;
    }}
    .filter-btn {{
      padding: 6px 12px;
      border: 1px solid var(--border);
      border-radius: var(--radius-sm);
      background: var(--card-bg);
      cursor: pointer;
      font-size: 13px;
      color: var(--text-muted);
      transition: all 0.15s;
    }}
    .filter-btn:hover {{ border-color: var(--primary); }}
    .filter-btn.active {{
      background: var(--primary);
      color: white;
      border-color: var(--primary);
    }}
    /* ===== 端口表格 ===== */
    .port-table-wrap {{
      background: var(--card-bg);
      border-radius: var(--radius);
      border: 1px solid var(--border);
      overflow: hidden;
    }}
    .port-table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    .port-table thead {{
      background: var(--border-light);
    }}
    .port-table th {{
      padding: 10px 12px;
      text-align: left;
      font-weight: 600;
      color: var(--text-muted);
      white-space: nowrap;
      border-bottom: 1px solid var(--border);
    }}
    .port-table td {{
      padding: 8px 12px;
      border-bottom: 1px solid var(--border-light);
      white-space: nowrap;
    }}
    .port-table tbody tr:hover {{
      background: var(--border-light);
    }}
    .port-table tbody tr:last-child td {{
      border-bottom: none;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 600;
    }}
    .badge-external {{ background: var(--warning-light); color: #92400e; }}
    .badge-container {{ background: var(--primary-light); color: #1e40af; }}
    .badge-local {{ background: var(--border-light); color: var(--text-muted); }}
    .badge-fnos_app {{ background: var(--success-light); color: #065f46; }}
    .badge-docker {{ background: var(--primary-light); color: #1e40af; }}
    .badge-docker_proxy {{ background: var(--purple-light); color: #5b21b6; }}
    .badge-system {{ background: var(--border-light); color: var(--text-muted); }}
    .badge-kernel {{ background: var(--border-light); color: var(--text-light); }}
    .badge-unknown {{ background: var(--danger-light); color: #991b1b; }}
    .badge-web {{ background: var(--success); color: white; cursor: pointer; }}
    .badge-web:hover {{ background: #059669; }}
    .proto-tag {{
      font-size: 10px;
      padding: 1px 5px;
      border-radius: 3px;
      font-weight: 600;
    }}
    .proto-tcp {{ background: var(--success-light); color: var(--success); }}
    .proto-udp {{ background: var(--warning-light); color: var(--warning); }}
    .owner-name {{ font-weight: 600; }}
    .owner-detail {{ color: var(--text-muted); font-size: 11px; }}
    /* ===== 导航卡片网格 ===== */
    .nav-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
      gap: 16px;
    }}
    .nav-card {{
      background: var(--card-bg);
      border-radius: var(--radius);
      border: 1px solid var(--border);
      padding: 20px;
      text-decoration: none;
      color: inherit;
      transition: all 0.2s;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }}
    .nav-card:hover {{
      box-shadow: 0 4px 16px rgba(0,0,0,0.08);
      border-color: var(--primary);
      transform: translateY(-2px);
    }}
    .nav-card-header {{
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .nav-card-icon {{
      width: 44px; height: 44px;
      border-radius: 12px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 20px;
      font-weight: 700;
      color: white;
      flex-shrink: 0;
    }}
    .nav-card-name {{
      font-size: 15px;
      font-weight: 600;
      line-height: 1.3;
    }}
    .nav-card-port {{
      font-size: 12px;
      color: var(--text-muted);
    }}
    .nav-card-url {{
      font-size: 11px;
      color: var(--text-light);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .nav-card-title {{
      font-size: 12px;
      color: var(--text-muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    /* ===== 应用列表 ===== */
    .app-list {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
      gap: 12px;
    }}
    .app-card {{
      background: var(--card-bg);
      border-radius: var(--radius);
      border: 1px solid var(--border);
      padding: 14px 16px;
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .app-card-icon {{
      width: 40px; height: 40px;
      border-radius: 8px;
      background: var(--primary-light);
      color: var(--primary);
      display: flex;
      align-items: center;
      justify-content: center;
      font-weight: 700;
      font-size: 16px;
      flex-shrink: 0;
    }}
    .app-card-info {{ flex: 1; min-width: 0; }}
    .app-card-name {{
      font-size: 14px;
      font-weight: 600;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .app-card-meta {{
      font-size: 12px;
      color: var(--text-muted);
    }}
    /* ===== 空状态 ===== */
    .empty {{
      text-align: center;
      padding: 60px 20px;
      color: var(--text-muted);
    }}
    .empty-icon {{
      font-size: 48px;
      margin-bottom: 12px;
      opacity: 0.3;
    }}
    /* ===== 加载 ===== */
    .loading {{
      text-align: center;
      padding: 40px;
      color: var(--text-muted);
    }}
    .spinner {{
      display: inline-block;
      width: 32px; height: 32px;
      border: 3px solid var(--border);
      border-top-color: var(--primary);
      border-radius: 50%;
      animation: spin 0.8s linear infinite;
      margin-bottom: 8px;
    }}
    @keyframes spin {{ to {{ transform: rotate(360deg); }} }}
    /* ===== 扫描信息 ===== */
    .scan-info {{
      font-size: 12px;
      color: var(--text-muted);
      margin-bottom: 16px;
    }}
  </style>
</head>
<body>
  <!-- 顶部栏 -->
  <div class="header">
    <div class="header-left">
      <div class="header-logo">N</div>
      <div class="header-title">牛达 MooGo</div>
    </div>
    <div class="header-right">
      <div class="header-user">
        <div class="avatar">{username[0].upper()}</div>
        <span>{username}</span>
        {'<span class="badge badge-fnos_app">管理员</span>' if is_admin else ''}
      </div>
      <button class="btn btn-primary" onclick="refreshAll()" id="btn-refresh">刷新</button>
    </div>
  </div>

  <!-- Tab 栏 -->
  <div class="tabs">
    <div class="tab active" onclick="switchTab('ports', this)">端口检测 <span class="tab-badge" id="badge-ports">0</span></div>
    <div class="tab" onclick="switchTab('nav', this)">导航页 <span class="tab-badge" id="badge-nav">0</span></div>
    <div class="tab" onclick="switchTab('apps', this)">飞牛应用 <span class="tab-badge" id="badge-apps">0</span></div>
  </div>

  <!-- 主内容 -->
  <div class="main">
    <!-- 视图1：端口检测 -->
    <div class="view active" id="view-ports">
      <!-- 统计卡片 -->
      <div class="stats" id="stats">
        <div class="loading"><div class="spinner"></div><div>正在扫描端口...</div></div>
      </div>
      <!-- 工具栏 -->
      <div class="toolbar">
        <input class="search-box" placeholder="搜索端口 / 进程 / 应用名..." oninput="filterTable()" id="search-input">
        <div class="filter-group">
          <div class="filter-btn active" onclick="setFilter('all', this)">全部</div>
          <div class="filter-btn" onclick="setFilter('external', this)">对外</div>
          <div class="filter-btn" onclick="setFilter('web', this)">Web</div>
          <div class="filter-btn" onclick="setFilter('fnos_app', this)">飞牛应用</div>
          <div class="filter-btn" onclick="setFilter('docker', this)">Docker</div>
          <div class="filter-btn" onclick="setFilter('system', this)">系统</div>
        </div>
      </div>
      <!-- 扫描信息 -->
      <div class="scan-info" id="scan-info"></div>
      <!-- 端口表格 -->
      <div class="port-table-wrap">
        <table class="port-table" id="port-table">
          <thead>
            <tr>
              <th>协议</th>
              <th>地址</th>
              <th>端口</th>
              <th>进程</th>
              <th>PID</th>
              <th>来源</th>
              <th>可达性</th>
              <th>Web</th>
            </tr>
          </thead>
          <tbody id="port-tbody">
            <tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:30px">正在加载...</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- 视图2：导航标签管理 -->
    <div class="view" id="view-nav">
      <div class="scan-info" id="nav-info"></div>
      <table class="port-table" id="nav-table">
        <thead>
          <tr>
            <th>端口</th><th>名称</th><th>显示</th><th>点击</th>
            <th>来源</th><th>状态</th><th>操作</th>
          </tr>
        </thead>
        <tbody id="nav-tbody">
          <tr><td colspan="7" style="text-align:center;padding:30px">加载中...</td></tr>
        </tbody>
      </table>
    </div>

    <!-- 编辑弹窗 -->
    <div class="modal-overlay" id="nav-modal-overlay" style="display:none;position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.4);z-index:200;align-items:center;justify-content:center">
      <div style="background:#fff;border-radius:10px;padding:24px;width:420px;max-width:90vw">
        <h3 style="margin-bottom:16px">编辑标签</h3>
        <input type="hidden" id="nav-edit-id">
        <label style="display:block;font-size:13px;color:#6b7280;margin-bottom:4px">名称</label>
        <input id="nav-edit-name" type="text" style="width:100%;padding:8px 12px;border:1px solid #e5e7eb;border-radius:6px;font-size:14px;margin-bottom:12px">
        <label style="display:block;font-size:13px;color:#6b7280;margin-bottom:4px">点击次数</label>
        <input id="nav-edit-clicks" type="number" style="width:100%;padding:8px 12px;border:1px solid #e5e7eb;border-radius:6px;font-size:14px;margin-bottom:12px">
        <label style="display:block;font-size:13px;color:#6b7280;margin-bottom:4px">备注</label>
        <input id="nav-edit-remark" type="text" style="width:100%;padding:8px 12px;border:1px solid #e5e7eb;border-radius:6px;font-size:14px;margin-bottom:12px">
        <label style="display:flex;align-items:center;gap:8px;font-size:14px;margin-bottom:16px">
          <input type="checkbox" id="nav-edit-visible"> 显示在 9800 导航页
        </label>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn" onclick="closeNavModal()">取消</button>
          <button class="btn btn-primary" onclick="saveNavItem()">保存</button>
        </div>
      </div>
    </div>

    <!-- 视图3：飞牛应用 -->
    <div class="view" id="view-apps">
      <div class="scan-info" id="apps-info"></div>
      <div class="app-list" id="app-list">
        <div class="loading"><div class="spinner"></div><div>正在加载应用列表...</div></div>
      </div>
    </div>
  </div>

  <script>
    let portData = null;
    let navData = null;
    let portData = null;
    let currentFilter = 'all';

    // 自动检测前缀：网关访问时带 /app/moogo，独立端口访问时为空
    const API_BASE = window.location.pathname.startsWith('/app/moogo') ? '/app/moogo' : '';

    // ===== 数据加载 =====
    async function fetchJSON(url) {{
      const resp = await fetch(url, {{credentials: 'same-origin'}});
      const text = await resp.text();
      try {{
        return JSON.parse(text);
      }} catch(e) {{
        console.error('JSON parse failed for', url, ':', text.substring(0, 100));
        throw new Error('Invalid JSON response');
      }}
    }}

    async function refreshAll() {{
      const btn = document.getElementById('btn-refresh');
      btn.classList.add('loading');
      btn.textContent = '扫描中...';
      // 独立执行，互不影响
      loadPorts().catch(e => console.error('loadPorts:', e));
      loadNav().catch(e => console.error('loadNav:', e));
      loadApps().catch(e => console.error('loadApps:', e));
      // 延迟恢复按钮
      setTimeout(() => {{
        btn.classList.remove('loading');
        btn.textContent = '刷新';
      }}, 500);
    }}

    async function loadPorts() {{
      try {{
        const data = await fetchJSON(API_BASE + '/api/ports');
        portData = data;
        renderStats(data.summary || {{}});
        renderPorts(data.ports || []);
        document.getElementById('badge-ports').textContent = (data.summary || {{}}).total || 0;
        document.getElementById('scan-info').textContent = '扫描时间: ' + (data.scan_time || 'N/A');
      }} catch(e) {{
        document.getElementById('stats').innerHTML = '<div style="color:var(--danger);padding:20px">加载失败: ' + e.message + '</div>';
      }}
    }}

    async function loadNav() {{
      try {{
        const resp = await fetch(API_BASE + '/api/nav/config', {{credentials: 'same-origin'}});
        const text = await resp.text();
        const json = JSON.parse(text);
        navData = json.data;
        const items = navData.items || [];
        document.getElementById('badge-nav').textContent = items.length;
        document.getElementById('nav-info').textContent = '共 ' + items.length + ' 个标签';
        renderNavTable(items);
      }} catch(e) {{
        document.getElementById('nav-tbody').innerHTML = '<tr><td colspan="7" style="color:var(--danger);text-align:center;padding:20px">加载失败</td></tr>';
      }}
    }}

    function renderNavTable(items) {{
      items.sort((a,b) => a.port - b.port);
      const typeLabels = {{fnos_app:'飞牛应用',docker:'Docker',docker_proxy:'Docker映射',system:'系统服务',unknown:'未知'}};
      const statusLabels = {{normal:'正常',new:'新增',offline:'离线'}};
      const tbody = document.getElementById('nav-tbody');
      if (!items.length) {{
        tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;padding:30px;color:var(--text-muted)">暂无标签</td></tr>';
        return;
      }}
      tbody.innerHTML = items.map(item => {{
        const visible = item.visible !== false;
        const icon = item.icon ? '<img src="' + item.icon + '" style="width:20px;height:20px;border-radius:4px;vertical-align:middle;margin-right:6px">' : '';
        return '<tr>' +
          '<td>:' + item.port + '</td>' +
          '<td>' + icon + '<strong>' + escapeHtml(item.name || '') + '</strong>' + (item.remark ? '<br><small style="color:var(--text-muted)">' + escapeHtml(item.remark) + '</small>' : '') + '</td>' +
          '<td><label style="cursor:pointer"><input type="checkbox" ' + (visible ? 'checked' : '') + ' onchange="toggleVisible(\'' + item.id + '\', this.checked)"></label></td>' +
          '<td>' + (item.click_count || 0) + '</td>' +
          '<td><span class="badge badge-' + (item.source_type||'unknown') + '">' + (typeLabels[item.source_type]||item.source_type||'-') + '</span></td>' +
          '<td><span class="badge badge-' + (item.status||'normal') + '">' + (statusLabels[item.status]||item.status) + '</span></td>' +
          '<td style="white-space:nowrap">' +
            '<button class="btn" style="padding:2px 8px;font-size:12px" onclick="editNavItem(\'' + item.id + '\')">编辑</button> ' +
            '<button class="btn" style="padding:2px 8px;font-size:12px;color:var(--danger)" onclick="deleteNavItem(\'' + item.id + '\',\'' + escapeHtml(item.name||'') + '\')">删除</button>' +
          '</td>' +
        '</tr>';
      }}).join('');
    }}

    async function toggleVisible(id, visible) {{
      await fetch(API_BASE + '/api/nav/item', {{
        method: 'PUT', headers: {{'Content-Type': 'application/json'}}, credentials: 'same-origin',
        body: JSON.stringify({{id, visible}})
      }});
    }}

    function editNavItem(id) {{
      if (!navData) return;
      const item = navData.items.find(i => i.id === id);
      if (!item) return;
      document.getElementById('nav-edit-id').value = item.id;
      document.getElementById('nav-edit-name').value = item.name || '';
      document.getElementById('nav-edit-clicks').value = item.click_count || 0;
      document.getElementById('nav-edit-remark').value = item.remark || '';
      document.getElementById('nav-edit-visible').checked = item.visible !== false;
      document.getElementById('nav-modal-overlay').style.display = 'flex';
    }}

    function closeNavModal() {{
      document.getElementById('nav-modal-overlay').style.display = 'none';
    }}

    async function saveNavItem() {{
      const id = document.getElementById('nav-edit-id').value;
      const body = {{
        id,
        name: document.getElementById('nav-edit-name').value,
        click_count: parseInt(document.getElementById('nav-edit-clicks').value) || 0,
        remark: document.getElementById('nav-edit-remark').value,
        visible: document.getElementById('nav-edit-visible').checked,
        status: 'normal'
      }};
      await fetch(API_BASE + '/api/nav/item', {{
        method: 'PUT', headers: {{'Content-Type': 'application/json'}}, credentials: 'same-origin',
        body: JSON.stringify(body)
      }});
      await fetch(API_BASE + '/api/nav/click-set', {{
        method: 'POST', headers: {{'Content-Type': 'application/json'}}, credentials: 'same-origin',
        body: JSON.stringify({{id, count: body.click_count}})
      }});
      closeNavModal();
      await loadNav();
    }}

    async function deleteNavItem(id, name) {{
      if (!confirm('确定删除「' + name + '」？\\n下次扫描到该端口会重新出现。')) return;
      await fetch(API_BASE + '/api/nav/delete', {{
        method: 'POST', headers: {{'Content-Type': 'application/json'}}, credentials: 'same-origin',
        body: JSON.stringify({{id}})
      }});
      await loadNav();
    }}

    async function loadApps() {{
      if (!portData) return;
      const apps = portData.fnos_apps || [];
      const docker = portData.docker || [];
      document.getElementById('badge-apps').textContent = apps.length + docker.length;
      renderApps(apps, docker);
      document.getElementById('apps-info').textContent = '飞牛应用 ' + apps.length + ' 个，Docker 容器 ' + docker.length + ' 个';
    }}

    // ===== 渲染统计卡片 =====
    function renderStats(s) {{
      const cards = [
        {{icon: '🔌', cls: 'blue', num: s.total, label: '监听端口'}},
        {{icon: '🌐', cls: 'orange', num: s.external, label: '对外可访问'}},
        {{icon: '🐳', cls: 'blue', num: s.docker, label: 'Docker'}},
        {{icon: '📱', cls: 'green', num: s.fnos_app, label: '飞牛应用'}},
        {{icon: '⚙️', cls: 'gray', num: s.system, label: '系统服务'}},
        {{icon: '🏠', cls: 'gray', num: s.local, label: '仅本机'}},
        {{icon: '🔗', cls: 'green', num: s.web, label: 'Web 服务'}},
        {{icon: '📦', cls: 'purple', num: s.container, label: '容器网络'}},
      ];
      document.getElementById('stats').innerHTML = cards.map(c =>
        `<div class="stat-card">
          <div class="stat-icon ${{c.cls}}">${{c.icon}}</div>
          <div><div class="stat-num">${{c.num}}</div><div class="stat-label">${{c.label}}</div></div>
        </div>`
      ).join('');
    }}

    // ===== 渲染端口表格 =====
    function renderPorts(ports) {{
      const tbody = document.getElementById('port-tbody');
      if (!ports.length) {{
        tbody.innerHTML = '<tr><td colspan="8" class="empty"><div class="empty-icon">📭</div>无端口数据</td></tr>';
        return;
      }}
      tbody.innerHTML = ports.map(p => {{
        const owner = p.owner || {{}};
        const web = p.web || {{}};
        const reachLabels = {{external: '对外', container: '容器网', local: '仅本机'}};
        const ownerTypeLabels = {{
          fnos_app: '飞牛应用', docker: 'Docker', docker_proxy: 'Docker映射',
          system: '系统服务', kernel: '内核', unknown: '未知'
        }};
        const proto = p.proto || '';
        const isTcp = proto.startsWith('tcp');
        return `<tr data-filter="${{filterKey(p)}}">
          <td><span class="proto-tag ${{isTcp ? 'proto-tcp' : 'proto-udp'}}">${{proto}}</span></td>
          <td>${{escapeHtml(p.addr || '')}}</td>
          <td><strong>${{p.port}}</strong></td>
          <td>${{escapeHtml(p.process || '-')}}</td>
          <td>${{p.pid || '-'}}</td>
          <td>
            <span class="badge badge-${{owner.type}}">${{ownerTypeLabels[owner.type] || owner.type}}</span>
            <div class="owner-name">${{escapeHtml(owner.name || '')}}</div>
            <div class="owner-detail">${{escapeHtml(owner.detail || '')}}</div>
          </td>
          <td><span class="badge badge-${{p.reachability}}">${{reachLabels[p.reachability] || p.reachability}}</span></td>
          <td>${{web.is_web ?
            `<a href="${{web.url}}" target="_blank" class="badge badge-web" title="${{escapeHtml(web.title || '')}}">${{web.scheme}}:${{web.status}}</a>` :
            '<span style="color:var(--text-light)">-</span>'}}
          </td>
        </tr>`;
      }}).join('');
      filterTable();
    }}

    function filterKey(p) {{
      if (p.web && p.web.is_web) return 'web';
      if (p.owner && p.owner.type) {{
        if (p.owner.type === 'fnos_app') return 'fnos_app';
        if (p.owner.type === 'docker' || p.owner.type === 'docker_proxy') return 'docker';
        if (p.owner.type === 'system') return 'system';
      }}
      return 'all';
    }}

    function setFilter(f, el) {{
      currentFilter = f;
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      el.classList.add('active');
      filterTable();
    }}

    function filterTable() {{
      const q = (document.getElementById('search-input').value || '').toLowerCase();
      document.querySelectorAll('#port-tbody tr').forEach(tr => {{
        const text = tr.textContent.toLowerCase();
        const fk = tr.dataset.filter;
        const matchFilter = currentFilter === 'all' || fk === currentFilter ||
          (currentFilter === 'external' && tr.querySelector('.badge-external')) ||
          (currentFilter === 'docker' && (fk === 'docker' || tr.querySelector('.badge-docker_proxy')));
        const matchSearch = !q || text.includes(q);
        tr.style.display = (matchFilter && matchSearch) ? '' : 'none';
      }});
    }}

    // ===== 渲染应用列表 =====
    function renderApps(apps, docker) {{
      const list = document.getElementById('app-list');
      let html = '';
      // 飞牛应用
      apps.forEach(app => {{
        const firstChar = (app.display_name || app.appname || '?')[0].toUpperCase();
        html += `<div class="app-card">
          <div class="app-card-icon">${{firstChar}}</div>
          <div class="app-card-info">
            <div class="app-card-name">${{escapeHtml(app.display_name || app.appname)}}</div>
            <div class="app-card-meta">${{escapeHtml(app.appname)}} v${{escapeHtml(app.version || '?')}}${{app.service_port ? ' · 端口 ' + app.service_port : ''}}</div>
          </div>
        </div>`;
      }});
      // Docker 容器
      docker.forEach(dc => {{
        const firstChar = (dc.name || '?')[0].toUpperCase();
        const ports = dc.ports_raw || '无端口映射';
        html += `<div class="app-card">
          <div class="app-card-icon" style="background:var(--primary-light);color:var(--primary)">${{firstChar}}</div>
          <div class="app-card-info">
            <div class="app-card-name">🐳 ${{escapeHtml(dc.name)}}</div>
            <div class="app-card-meta">${{escapeHtml(dc.image || '')}} · ${{escapeHtml(ports)}}</div>
          </div>
        </div>`;
      }});
      list.innerHTML = html || '<div class="empty"><div class="empty-icon">📦</div>无应用</div>';
    }}

    // ===== Tab 切换 =====
    function switchTab(tab, el) {{
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      el.classList.add('active');
      document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
      document.getElementById('view-' + tab).classList.add('active');
    }}

    // ===== 工具 =====
    function escapeHtml(s) {{
      if (!s) return '';
      return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }}

    // ===== 初始化 =====
    loadPorts().then(() => loadApps()).catch(e => console.error('init:', e));
    loadNav().catch(e => console.error('loadNav:', e));
  </script>
</body>
</html>"""


def _render_nav_only_page():
    """公开导航页 — 持久化标签 + 后台扫描 + 分类 + 点击统计"""

    return '''<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>牛达 MooGo</title>
  <style>
    :root {
      --bg: #f0f2f5; --card-bg: #fff; --text: #1f2937; --muted: #6b7280; --light: #9ca3af;
      --border: #e5e7eb; --primary: #3b82f6; --success: #10b981; --success-l: #d1fae5;
      --warning: #f59e0b; --warning-l: #fef3c7; --danger: #ef4444; --r: 10px; --r-sm: 6px;
    }
    * { margin:0; padding:0; box-sizing:border-box; }
    body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); min-height: 100vh; }
    .header { background: var(--card-bg); border-bottom: 1px solid var(--border); padding: 12px 24px; display: flex; align-items: center; gap: 12px; position: sticky; top: 0; z-index: 100; }
    .logo { width: 32px; height: 32px; border-radius: 8px; background: linear-gradient(135deg, #3b82f6, #6366f1); display: flex; align-items: center; justify-content: center; color: #fff; font-weight: 800; font-size: 16px; }
    .title { font-size: 18px; font-weight: 700; }
    .header-right { margin-left: auto; display: flex; align-items: center; gap: 10px; font-size: 12px; color: var(--muted); }
    .scan-dot { width: 8px; height: 8px; border-radius: 50%; }
    .scan-dot.idle { background: var(--light); }
    .scan-dot.scanning { background: var(--warning); animation: pulse 1s infinite; }
    .scan-dot.done { background: var(--success); }
    .scan-dot.error { background: var(--danger); }
    @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: 0.3; } }
    .main { padding: 20px 24px; max-width: 1200px; margin: 0 auto; }
    .search-box { width: 100%; padding: 10px 16px; border: 1px solid var(--border); border-radius: var(--r-sm); font-size: 14px; outline: none; margin-bottom: 16px; }
    .search-box:focus { border-color: var(--primary); }
    .cat-tabs { display: flex; gap: 6px; margin-bottom: 20px; flex-wrap: wrap; }
    .cat-tab { padding: 6px 14px; border-radius: 20px; cursor: pointer; font-size: 13px; border: 1px solid var(--border); background: var(--card-bg); color: var(--muted); transition: all 0.15s; display: flex; align-items: center; gap: 6px; }
    .cat-tab:hover { border-color: var(--primary); }
    .cat-tab.active { background: var(--primary); color: #fff; border-color: var(--primary); }
    .cat-tab .count { font-size: 11px; background: rgba(0,0,0,0.1); padding: 0 6px; border-radius: 10px; }
    .cat-tab.active .count { background: rgba(255,255,255,0.2); }
    .cat-tab .new-badge { font-size: 10px; background: var(--danger); color: #fff; padding: 0 5px; border-radius: 10px; }
    .nav-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 14px; }
    .nav-card { background: var(--card-bg); border-radius: var(--r); border: 1px solid var(--border); padding: 18px; cursor: pointer; transition: all 0.2s; display: flex; flex-direction: column; gap: 8px; position: relative; }
    .nav-card:hover { box-shadow: 0 4px 16px rgba(0,0,0,0.08); border-color: var(--primary); transform: translateY(-2px); }
    .nav-card.offline { opacity: 0.5; }
    .nav-card-head { display: flex; align-items: center; gap: 12px; }
    .nav-icon { width: 42px; height: 42px; border-radius: 12px; display: flex; align-items: center; justify-content: center; font-size: 18px; font-weight: 700; color: #fff; flex-shrink: 0; }
    .nav-name { font-size: 14px; font-weight: 600; line-height: 1.3; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .nav-port { font-size: 11px; color: var(--muted); }
    .nav-title { font-size: 11px; color: var(--light); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .nav-remark { font-size: 11px; color: var(--primary); }
    .nav-clicks { font-size: 10px; color: var(--light); }
    .tag-new { position: absolute; top: 8px; right: 8px; background: var(--danger); color: #fff; font-size: 10px; padding: 2px 6px; border-radius: 10px; font-weight: 600; }
    .tag-offline { position: absolute; top: 8px; right: 8px; background: var(--muted); color: #fff; font-size: 10px; padding: 2px 6px; border-radius: 10px; }
    .loading { text-align: center; padding: 60px; color: var(--muted); }
    .spinner { display: inline-block; width: 32px; height: 32px; border: 3px solid var(--border); border-top-color: var(--primary); border-radius: 50%; animation: spin 0.8s linear infinite; margin-bottom: 8px; }
    @keyframes spin { to { transform: rotate(360deg); } }
    .empty { text-align: center; padding: 60px; color: var(--muted); }
    .scan-banner { background: var(--warning-l); color: #92400e; padding: 8px 16px; border-radius: var(--r-sm); font-size: 13px; margin-bottom: 16px; display: none; align-items: center; gap: 8px; }
    .scan-banner.show { display: flex; }
    .scan-result { background: var(--success-l); color: #065f46; padding: 8px 16px; border-radius: var(--r-sm); font-size: 13px; margin-bottom: 16px; display: none; }
    .scan-result.show { display: block; }
    .modal-overlay { position: fixed; top: 0; left: 0; right: 0; bottom: 0; background: rgba(0,0,0,0.4); z-index: 200; display: none; align-items: center; justify-content: center; }
    .modal-overlay.show { display: flex; }
    .modal { background: var(--card-bg); border-radius: var(--r); padding: 24px; width: 420px; max-width: 90vw; }
    .modal h3 { margin-bottom: 16px; }
    .modal label { display: block; font-size: 13px; color: var(--muted); margin-bottom: 4px; margin-top: 12px; }
    .modal input, .modal select { width: 100%; padding: 8px 12px; border: 1px solid var(--border); border-radius: var(--r-sm); font-size: 14px; outline: none; }
    .modal-btns { display: flex; gap: 8px; margin-top: 20px; justify-content: flex-end; }
    .btn { padding: 8px 16px; border-radius: var(--r-sm); border: 1px solid var(--border); background: var(--card-bg); cursor: pointer; font-size: 14px; }
    .btn:hover { border-color: var(--primary); }
    .btn-primary { background: var(--primary); color: #fff; border-color: var(--primary); }
  </style>
</head>
<body>
  <div class="header">
    <div class="logo">N</div>
    <div class="title">牛达</div>
    <div class="header-right">
      <div class="scan-dot idle" id="scan-dot"></div>
      <span id="scan-text">就绪</span>
    </div>
  </div>
  <div class="main">
    <input class="search-box" placeholder="搜索服务..." oninput="filterNav()" id="search">
    <div class="cat-tabs" id="cat-tabs"></div>
    <div class="scan-banner" id="scan-banner"><div class="spinner" style="width:14px;height:14px;border-width:2px"></div><span>正在后台扫描...</span></div>
    <div class="scan-result" id="scan-result"></div>
    <div class="nav-grid" id="nav-grid"><div class="loading"><div class="spinner"></div><div>加载中...</div></div></div>
  </div>
  <div class="modal-overlay" id="modal-overlay">
    <div class="modal">
      <h3>确认新服务</h3>
      <input type="hidden" id="edit-id">
      <label>名称</label><input id="edit-name" type="text">
      <label>分类</label><select id="edit-category"></select>
      <label>备注</label><input id="edit-remark" type="text" placeholder="可选">
      <div class="modal-btns"><button class="btn" onclick="closeModal()">取消</button><button class="btn btn-primary" onclick="saveItem()">保存并访问</button></div>
    </div>
  </div>
  <script>
    let navData=null, currentCat='all', pollTimer=null;
    async function init(){ await loadConfig(); triggerScan(); }
    async function loadConfig(){
      try{ const r=await fetch('/api/nav/config'); const j=await r.json(); navData=j.data; renderCategories(); renderNav(); }
      catch(e){ document.getElementById('nav-grid').innerHTML='<div class="empty">加载失败</div>'; }
    }
    function triggerScan(){
      fetch('/api/nav/scan',{method:/'POST'}).then(r=>r.json()).then(j=>{ updateScanUI('scanning'); document.getElementById('scan-banner').classList.add('show'); startPolling(); });
    }
    function startPolling(){
      if(pollTimer) clearInterval(pollTimer);
      pollTimer=setInterval(async()=>{
        try{ const r=await fetch('/api/nav/scan/status'); const j=await r.json(); const s=j.status;
          if(s.status==='done'){ stopPolling(); updateScanUI('done'); document.getElementById('scan-banner').classList.remove('show');
            if(s.new_count>0){ const el=document.getElementById('scan-result'); el.textContent='发现 '+s.new_count+' 个新服务'; el.classList.add('show'); setTimeout(()=>el.classList.remove('show'),5000); }
            await loadConfig();
          } else if(s.status==='error'){ stopPolling(); updateScanUI('error'); document.getElementById('scan-banner').classList.remove('show'); }
        }catch(e){}
      },2000);
    }
    function stopPolling(){ if(pollTimer){clearInterval(pollTimer);pollTimer=null;} }
    function updateScanUI(st){ const d=document.getElementById('scan-dot'); d.className='scan-dot '+st; const lbl={idle:/'就绪',scanning:/'扫描中',done:/'完成',error:/'失败'}; document.getElementById('scan-text').textContent=lbl[st]||st; }
    function renderCategories(){
      const cats=navData.categories||[], items=navData.items||[], counts={}, newC={};
      items.forEach(i=>{ const c=i.category||'default'; counts[c]=(counts[c]||0)+1; if(i.status==='new') newC[c]=(newC[c]||0)+1; });
      const allNew=items.filter(i=>i.status==='new').length;
      let h='<div class="cat-tab active" onclick="setCat(\\'all\\',this)">全部<span class="count">'+items.length+'</span>'+(allNew?'<span class="new-badge">'+allNew+'</span>':'')+'</div>';
      cats.forEach(c=>{ const cnt=counts[c.id]||0, nw=newC[c.id]||0;
        h+='<div class="cat-tab" onclick="setCat(\\''+c.id+'\\',this)">'+esc(c.name)+(cnt?'<span class="count">'+cnt+'</span>':'')+(nw?'<span class="new-badge">'+nw+'</span>':'')+'</div>';
      });
      h+='<div class="cat-tab" onclick="addCategory()" style="border-style:dashed">+ 新分类</div>';
      document.getElementById('cat-tabs').innerHTML=h;
    }
    function setCat(cat,el){ currentCat=cat; document.querySelectorAll('.cat-tab').forEach(t=>t.classList.remove('active')); el.classList.add('active'); renderNav(); }
    function renderNav(){
      let items=navData.items||[];
      if(currentCat!=='all') items=items.filter(i=>(i.category||'default')===currentCat);
      const q=(document.getElementById('search').value||'').toLowerCase();
      if(q) items=items.filter(i=>(i.name+i.title+i.remark+i.port).toLowerCase().includes(q));
      items.sort((a,b)=>{ if(a.status==='new'&&b.status!=='new')return-1; if(b.status==='new'&&a.status!=='new')return 1; return (b.click_count||0)-(a.click_count||0); });
      if(!items.length){ document.getElementById('nav-grid').innerHTML='<div class="empty">暂无服务</div>'; return; }
      const colors=['#3b82f6','#10b981','#f59e0b','#8b5cf6','#ef4444','#06b6d4','#ec4899','#84cc16'];
      document.getElementById('nav-grid').innerHTML=items.map(item=>{
        const color=colors[item.port%colors.length], ch=(item.name||'?')[0].toUpperCase();
        return '<div class="nav-card'+(item.status==='offline'?' offline':'')+'" onclick="onCardClick(\\''+item.id+'\\',\\''+esc(item.url)+'\\')">'+
          (item.status==='new'?'<div class="tag-new">新增</div>':'')+(item.status==='offline'?'<div class="tag-offline">离线</div>':'')+
          '<div class="nav-card-head"><div class="nav-icon" style="background:/'+color+'">'+ch+'</div>'+
          '<div><div class="nav-name">'+esc(item.name)+'</div><div class="nav-port">:'+item.port+' '+(item.protocol||'http')+'</div></div></div>'+
          (item.title?'<div class="nav-title">'+esc(item.title)+'</div>':'')+(item.remark?'<div class="nav-remark">'+esc(item.remark)+'</div>':'')+
          '<div class="nav-clicks">'+(item.click_count||0)+' 次点击</div></div>';
      }).join('');
    }
    function onCardClick(id,url){
      fetch('/api/nav/click',{method:/'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})});
      if(navData){ const item=navData.items.find(i=>i.id===id); if(item){ item.click_count=(item.click_count||0)+1; if(item.status==='new'){ openModal(item); renderNav(); return; } } }
      window.open(url,'_blank'); renderNav();
    }
    function filterNav(){ renderNav(); }
    function openModal(item){
      document.getElementById('edit-id').value=item.id;
      document.getElementById('edit-name').value=item.name||'';
      document.getElementById('edit-remark').value=item.remark||'';
      document.getElementById('edit-category').innerHTML=(navData.categories||[]).map(c=>'<option value="'+c.id+'"'+(item.category===c.id?' selected':'')+'>'+esc(c.name)+'</option>').join('');
      document.getElementById('modal-overlay').classList.add('show');
    }
    function closeModal(){ document.getElementById('modal-overlay').classList.remove('show'); }
    async function saveItem(){
      const id=document.getElementById('edit-id').value, name=document.getElementById('edit-name').value, cat=document.getElementById('edit-category').value, remark=document.getElementById('edit-remark').value;
      await fetch('/api/nav/item',{method:/'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({id,name,category:cat,remark,status:/'normal'})});
      const item=navData.items.find(i=>i.id===id); if(item){item.name=name;item.category=cat;item.remark=remark;item.status='normal';}
      closeModal(); renderCategories(); renderNav(); if(item) window.open(item.url,'_blank');
    }
    async function addCategory(){ const name=prompt('分类名称：'); if(!name)return; const r=await fetch('/api/nav/category',{method:/'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})}); if((await r.json()).ok) await loadConfig(); }
    function esc(s){ if(!s)return''; return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
    init();
  </script>
</body>
</html>'''


# ============================================================
# 启动入口
# ============================================================
if __name__ == "__main__":
    main()
