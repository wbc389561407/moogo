#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
moogo — nav_store.py
导航标签持久化管理：JSON 文件读写 + 后台扫描比对 + 点击统计 + 图标获取保存

数据文件: /vol1/@appdata/moogo/nav_items.json (TRIM_PKGVAR)
图标目录: /vol1/@appdata/moogo/icons/

图标获取优先级：
  1. 飞牛应用 → 复制 /var/apps/<appname>/ICON_256.PNG 到 icons/port_<port>.png
  2. Web favicon → 下载 http://<ip>:<port>/favicon.ico 保存到 icons/port_<port>.png
  3. 都没有 → 前端用首字母彩色兜底
"""

import os
import re
import json
import time
import threading
import shutil
import urllib.request
import ssl
from concurrent.futures import ThreadPoolExecutor

# ============================================================
# 路径配置
# ============================================================

def _data_dir():
    """获取持久化数据目录"""
    d = os.environ.get("TRIM_PKGVAR")
    if d:
        try:
            os.makedirs(d, exist_ok=True)
            return d
        except Exception:
            pass
    import glob
    for cand in glob.glob("/vol*/@appdata/moogo"):
        try:
            os.makedirs(cand, exist_ok=True)
            return cand
        except Exception:
            pass
    return os.path.dirname(os.path.abspath(__file__))

DATA_DIR = _data_dir()
NAV_FILE = os.path.join(DATA_DIR, "nav_items.json")
ICONS_DIR = os.path.join(DATA_DIR, "icons")

# 确保图标目录存在
try:
    os.makedirs(ICONS_DIR, exist_ok=True)
except Exception:
    pass

# 扫描状态（内存）
_scan_status = {
    "scan_id": None,
    "status": "idle",
    "started_at": None,
    "finished_at": None,
    "new_count": 0,
    "total_count": 0,
    "error": None,
}
_scan_lock = threading.Lock()

# 全局文件写锁：保护所有 load-modify-save 操作，防止多线程并发写损坏 JSON
# 使用 RLock 允许同线程内嵌套获取（load_nav_data/save_nav_data 在锁内被调用）
_file_lock = threading.RLock()


# ============================================================
# JSON 文件读写
# ============================================================

def _empty_data():
    return {
        "version": 1,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "sort_strategy": "port",  # port / click / seq / custom
        "categories": [{"id": "default", "name": "默认", "order": 0}],
        "items": [],
        "_next_seq": 1,  # 下一个流水号
    }

def load_nav_data():
    """读取 nav_items.json，并动态更新 icon URL"""
    with _file_lock:
        try:
            if not os.path.exists(NAV_FILE):
                return None
            with open(NAV_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            # 确保新字段存在（兼容旧数据）
            if "sort_strategy" not in data:
                data["sort_strategy"] = "port"
            if "_next_seq" not in data:
                data["_next_seq"] = max((i.get("seq", 0) for i in data.get("items", [])), default=0) + 1
            for item in data.get("items", []):
                port = item.get("port")
                if port:
                    item["icon"] = _icon_url(port)
                # 兼容旧数据补字段
                if "seq" not in item:
                    item["seq"] = data["_next_seq"]
                    data["_next_seq"] += 1
                if "custom_order" not in item:
                    item["custom_order"] = item.get("seq", 0)
                if "visible" not in item:
                    item["visible"] = True  # 旧数据默认可见
                # 兼容旧数据：没有 icon_source 的默认为 auto
                if "icon_source" not in item:
                    item["icon_source"] = "auto"
                # 兼容旧数据：没有 endpoints 的用 [url] 初始化
                if "endpoints" not in item:
                    item["endpoints"] = [item["url"]] if item.get("url") else []
            return data
        except Exception:
            return None

def save_nav_data(data):
    """原子写入 JSON：先写临时文件再 rename，防止并发写截断"""
    data["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    with _file_lock:
        try:
            tmp_file = NAV_FILE + ".tmp"
            with open(tmp_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
            os.replace(tmp_file, NAV_FILE)
            return True
        except Exception:
            # 清理临时文件
            try:
                if os.path.exists(NAV_FILE + ".tmp"):
                    os.remove(NAV_FILE + ".tmp")
            except Exception:
                pass
            return False


# ============================================================
# 图标获取
# ============================================================

def _icon_filename(port):
    """图标文件名"""
    return f"port_{port}.png"

def _icon_path(port):
    """图标文件完整路径"""
    return os.path.join(ICONS_DIR, _icon_filename(port))

def _icon_url(port):
    """图标 URL（前端通过 API 获取）

    带上文件修改时间作为版本号（?v=），图标响应允许浏览器缓存一天，
    换图标后 URL 变化，管理页和导航页才能立即显示新图。
    """
    path = _icon_path(port)
    if os.path.exists(path):
        try:
            ver = int(os.path.getmtime(path))
        except Exception:
            ver = 0
        return f"/api/nav/icon/port_{port}.png?v={ver}"
    return None

def _try_fnos_app_icon(port, source_type, source_detail):
    """方式1：飞牛应用图标 — 多路径搜索 + 复制本地文件

    图标搜索路径（按优先级）：
      /var/apps/<appname>/ICON_256.PNG    — 飞牛标准大图标
      /var/apps/<appname>/ICON.PNG        — 飞牛标准图标
      /vol1/@appcenter/<appname>/ui/images/icon_256.png  — 应用自带 UI 图标
      /vol1/@appcenter/<appname>/ui/images/icon_64.png   — 应用自带小图标
      /vol1/@appcenter/<appname>/ICON_256.PNG            — 部分应用图标在根目录
      /vol1/@appcenter/<appname>/ICON.PNG
      /vol1/@appcenter/<appname>/logo.png                — moogo 等应用的 logo
      /vol1/@appcenter/<appname>/ui/images/icon_32.png   — 更小的兜底
    """
    if source_type != "fnos_app":
        return False

    # 从 source_detail 提取 appname（格式："飞牛应用 · <appname>"）
    m = re.search(r'飞牛应用 · (.+?)$', source_detail or "")
    if not m:
        return False
    appname = m.group(1).strip()

    # 尝试多个可能的图标路径（从大到小、从标准到兜底）
    icon_candidates = [
        f"/var/apps/{appname}/ICON_256.PNG",
        f"/var/apps/{appname}/ICON.PNG",
        f"/vol1/@appcenter/{appname}/ui/images/icon_256.png",
        f"/vol1/@appcenter/{appname}/ui/images/icon_64.png",
        f"/vol1/@appcenter/{appname}/ui/images/icon_32.png",
        f"/vol1/@appcenter/{appname}/ICON_256.PNG",
        f"/vol1/@appcenter/{appname}/ICON.PNG",
        f"/vol1/@appcenter/{appname}/logo.png",
    ]

    for src in icon_candidates:
        if os.path.exists(src) and os.path.getsize(src) > 0:
            try:
                dst = _icon_path(port)
                shutil.copy2(src, dst)
                return True
            except Exception:
                continue

    return False

def _try_favicon_icon(port, protocol="http"):
    """方式2：下载 favicon（多策略）

    策略 2a：直接请求 /favicon.ico
    策略 2b：请求首页 HTML，解析 <link rel="icon"> / <link rel="apple-touch-icon"> 提取图标 URL
    策略 2c：尝试 /favicon.svg
    """
    if port == int(os.environ.get("NASNAV_PORT", "9800")):
        return False  # 不下载自己的

    for scheme in ("http", "https"):
        ctx = None
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        # 策略 2a：直接请求 /favicon.ico
        try:
            url = f"{scheme}://127.0.0.1:{port}/favicon.ico"
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "moogo/1.0")
            resp = urllib.request.urlopen(req, timeout=3, context=ctx)
            if resp.status == 200:
                data = resp.read()
                if len(data) > 100:
                    dst = _icon_path(port)
                    with open(dst, "wb") as f:
                        f.write(data)
                    return True
        except Exception:
            pass

        # 策略 2b：从首页 HTML 提取 favicon 链接
        try:
            url = f"{scheme}://127.0.0.1:{port}/"
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "moogo/1.0")
            resp = urllib.request.urlopen(req, timeout=3, context=ctx)
            if resp.status == 200:
                html = resp.read(8192).decode("utf-8", errors="ignore")
                # 匹配 <link rel="icon" href="..."> / <link rel="shortcut icon" ...> / <link rel="apple-touch-icon" ...>
                for m in re.finditer(r'<link[^>]*rel=["\'](?:icon|shortcut icon|apple-touch-icon)["\'][^>]*href=["\']([^"\']+)["\']', html, re.I):
                    icon_url = m.group(1)
                    # 处理相对路径
                    if icon_url.startswith("//"):
                        icon_url = f"{scheme}:{icon_url}"
                    elif icon_url.startswith("/"):
                        icon_url = f"{scheme}://127.0.0.1:{port}{icon_url}"
                    elif not icon_url.startswith("http"):
                        icon_url = f"{scheme}://127.0.0.1:{port}/{icon_url}"
                    try:
                        req2 = urllib.request.Request(icon_url, method="GET")
                        req2.add_header("User-Agent", "moogo/1.0")
                        resp2 = urllib.request.urlopen(req2, timeout=3, context=ctx)
                        if resp2.status == 200:
                            data = resp2.read()
                            if len(data) > 100:
                                dst = _icon_path(port)
                                with open(dst, "wb") as f:
                                    f.write(data)
                                return True
                    except Exception:
                        continue
        except Exception:
            pass

        # 策略 2c：尝试 /favicon.svg
        try:
            url = f"{scheme}://127.0.0.1:{port}/favicon.svg"
            req = urllib.request.Request(url, method="GET")
            req.add_header("User-Agent", "moogo/1.0")
            resp = urllib.request.urlopen(req, timeout=3, context=ctx)
            if resp.status == 200:
                data = resp.read()
                if len(data) > 100:
                    dst = _icon_path(port)
                    with open(dst, "wb") as f:
                        f.write(data)
                    return True
        except Exception:
            pass

    return False

def fetch_icon(nav_item):
    """获取单个标签的图标（多策略）

    用户自定义图标（icon_source == "custom"）不会被覆盖。

    获取优先级：
      0. 自身端口（moogo）→ 复制本地 logo.png
      1. 飞牛应用图标 → 多路径搜索 /var/apps/ + /vol1/@appcenter/
      2. favicon.ico → 直接下载
      3. HTML <link rel="icon"> → 从首页提取图标 URL 再下载
      4. favicon.svg → 尝试 SVG 格式

    返回 True 如果成功获取/保存了图标
    """
    port = nav_item.get("port")
    if not port:
        return False

    # 用户自定义图标：跳过自动获取，不覆盖
    if nav_item.get("icon_source") == "custom":
        return False

    # 如果图标已存在且有效，跳过
    icon_path = _icon_path(port)
    if os.path.exists(icon_path) and os.path.getsize(icon_path) > 100:
        return True

    source_type = nav_item.get("source_type", "")
    source_detail = nav_item.get("source_detail", "")

    # 方式0：自身端口 — 直接从应用目录复制 logo
    self_port = int(os.environ.get("NASNAV_PORT", "9800"))
    if port == self_port:
        app_dir = os.environ.get("APP_DIR", os.path.dirname(os.path.abspath(__file__)))
        for candidate in [
            os.path.join(app_dir, "logo.png"),
            os.path.join(app_dir, "ui", "images", "icon_256.png"),
            "/vol1/@appcenter/moogo/logo.png",
            "/vol1/@appcenter/moogo/ui/images/icon_256.png",
            "/var/apps/moogo/ICON_256.PNG",
        ]:
            if os.path.exists(candidate) and os.path.getsize(candidate) > 0:
                try:
                    shutil.copy2(candidate, _icon_path(port))
                    return True
                except Exception:
                    continue

    # 方式1：飞牛应用图标
    if _try_fnos_app_icon(port, source_type, source_detail):
        return True

    # 方式1b：source_type 不是 fnos_app，但 source_detail 或 name 可能暗示飞牛应用
    # 尝试从 source_detail 中提取 appname（兜底匹配）
    if source_type != "fnos_app":
        for m in re.finditer(r'(?:飞牛应用|fnos_app)\s*[··]\s*(.+?)$', source_detail or ""):
            if _try_fnos_app_icon(port, "fnos_app", source_detail):
                return True
            break

    # 方式2：favicon（含 /favicon.ico、HTML link、/favicon.svg 三策略）
    if _try_favicon_icon(port):
        return True

    return False

def fetch_icons_batch(items):
    """批量获取图标（在线程池中执行）"""
    for item in items:
        try:
            fetch_icon(item)
        except Exception:
            pass


# ============================================================
# 初始化 + 扫描比对
# ============================================================

def initialize_nav_data():
    """第一次初始化：扫描端口，生成 JSON。首次扫描的标签默认 visible=true"""
    import port_scanner
    raw_items = port_scanner.get_nav_items()
    now = time.strftime("%Y-%m-%dT%H:%M:%S")

    data = _empty_data()
    seq = 1
    nav_items = []
    for item in raw_items:
        nav_item = _raw_to_nav_item(item, now, seq)
        seq += 1
        nav_items.append(nav_item)

    # 并行获取图标（线程池，最多 8 个并发）
    if nav_items:
        with ThreadPoolExecutor(max_workers=min(8, len(nav_items))) as executor:
            list(executor.map(fetch_icon, nav_items))

    # 填充图标 URL
    for nav_item in nav_items:
        nav_item["icon"] = _icon_url(nav_item["port"])
        data["items"].append(nav_item)

    data["_next_seq"] = seq
    with _file_lock:
        save_nav_data(data)
    return data

def _raw_to_nav_item(raw, now=None, seq=0, visible=True):
    if now is None:
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
    url = raw.get("url", "")
    endpoints = raw.get("endpoints")
    if not endpoints:
        endpoints = [url] if url else []
    return {
        "id": f"port_{raw['port']}",
        "port": raw["port"],
        "ports": raw.get("ports", [raw["port"]]),  # 所有端口（合并场景）
        "protocol": "https" if url.startswith("https") else "http",
        "url": url,
        "endpoints": endpoints,  # 候选地址列表（合并时多个）
        "name": raw.get("name", f"端口 {raw['port']}"),
        "title": raw.get("title"),
        "remark": "",
        "category": "default",
        "status": "normal",
        "click_count": 0,
        "last_clicked": None,
        "added_at": now,
        "source_type": raw.get("owner_type", ""),
        "source_detail": raw.get("detail", ""),
        "http_status": raw.get("http_status", 200),
        "icon": None,
        "icon_source": "auto",   # auto=自动获取 | custom=用户自定义
        "seq": seq,             # 添加顺序流水号
        "custom_order": seq,     # 自定义位置（初始与 seq 一致）
        "visible": visible,      # 是否显示在 9800 导航页
    }

def scan_and_merge():
    """后台扫描 + 比对。新端口 visible=False（需在管理页确认），status=new

    扫描前先通过 port_scanner.scan_all_ports(force=True) 通知 root 进程
    重新采集 ss/docker/proc 数据（写 scanner_trigger → 等待采集完成），
    再做 Web 探测和比对，确保拿到的是最新端口列表。
    """
    import port_scanner

    # 先强制刷新采集数据：写 trigger 文件通知 root 进程重新采集，
    # 等待 root 采集完毕后再做 Web 探测（最多等 30 秒）
    port_scanner.scan_all_ports(force=True)

    # get_nav_items() 从刚刷新的缓存中读取 Web 探测结果
    raw_items = port_scanner.get_nav_items()
    raw_by_port = {item["port"]: item for item in raw_items}
    current_ports = set(raw_by_port.keys())

    with _file_lock:
        data = load_nav_data()
        if data is None:
            # load_nav_data 返回 None 说明首次初始化，释放锁后调用 initialize_nav_data
            pass
        else:
            existing_ports = {item["port"] for item in data["items"]}
            now = time.strftime("%Y-%m-%dT%H:%M:%S")
            new_count = 0
            new_items_to_fetch = []
            next_seq = data.get("_next_seq", 1)

            # 新端口加入（visible=False，需在管理页确认后才显示在导航页）
            for port, raw in raw_by_port.items():
                if port not in existing_ports:
                    nav_item = _raw_to_nav_item(raw, now, seq=next_seq, visible=False)
                    next_seq += 1
                    nav_item["status"] = "new"
                    data["items"].append(nav_item)
                    new_count += 1
                    new_items_to_fetch.append(nav_item)

            # 更新已有端口信息
            for item in data["items"]:
                if item["port"] in raw_by_port:
                    raw = raw_by_port[item["port"]]
                    # 记录旧的 source_detail，用于判断归属是否变化
                    old_source_detail = item.get("source_detail", "")
                    # 更新名称：飞牛应用名称可能因识别逻辑改进而变化
                    # （例如之前误识别为 python312，修正后应为 octop-native）
                    new_name = raw.get("name")
                    if new_name and item.get("source_type") != "manual":
                        item["name"] = new_name
                    item["title"] = raw.get("title")
                    item["source_type"] = raw.get("owner_type", item.get("source_type", ""))
                    item["source_detail"] = raw.get("detail", item.get("source_detail", ""))
                    item["http_status"] = raw.get("http_status", item.get("http_status", 200))
                    # 更新 endpoints 和 ports（合并场景可能有多个）
                    if raw.get("endpoints"):
                        item["endpoints"] = raw["endpoints"]
                    if raw.get("ports"):
                        item["ports"] = raw["ports"]
                    # 图标更新逻辑：
                    # - icon_source == "custom"：用户自定义图标，归属变化时也不动
                    # - icon_source == "auto"：归属变化时删除旧图标重新获取
                    is_custom_icon = item.get("icon_source") == "custom"
                    if old_source_detail and old_source_detail != item["source_detail"]:
                        if not is_custom_icon:
                            # 自动图标：归属变了，删除旧图标让下次重新获取
                            try:
                                old_icon = _icon_path(item["port"])
                                if os.path.exists(old_icon):
                                    os.remove(old_icon)
                            except Exception:
                                pass
                            item["icon"] = _icon_url(item["port"])
                        # 自定义图标：保留不动
                    # 更新图标 URL（可能之前没有）
                    elif not item.get("icon"):
                        item["icon"] = _icon_url(item["port"])

            # 标记离线：不在本次扫描结果里的标签标记为离线
            # 手动创建的标签（source_type="manual"）不参与离线判定
            for item in data["items"]:
                if item.get("source_type") == "manual":
                    continue
                if item["port"] not in current_ports and item["status"] != "new":
                    item["status"] = "offline"
                elif item["port"] in current_ports and item["status"] == "offline":
                    # 端口恢复了，从离线转回正常
                    item["status"] = "normal"

            data["_next_seq"] = next_seq
            save_nav_data(data)

            # 在锁外启动图标获取线程（不持锁）
            if new_items_to_fetch:
                icon_thread = threading.Thread(
                    target=fetch_icons_batch,
                    args=(new_items_to_fetch,),
                    daemon=True
                )
                icon_thread.start()

            # 同时尝试给没有图标的已有端口补图标（跳过用户自定义的）
            missing_icons = [item for item in data["items"]
                             if not item.get("icon") and item["status"] != "offline"
                             and item.get("icon_source") != "custom"]
            if missing_icons:
                icon_thread2 = threading.Thread(
                    target=fetch_icons_batch,
                    args=(missing_icons,),
                    daemon=True
                )
                icon_thread2.start()

            return new_count, len(data["items"])

    # data is None — 首次初始化（initialize_nav_data 内部会自己加锁）
    data = initialize_nav_data()
    return 0, len(data["items"])


# ============================================================
# 扫描状态管理
# ============================================================

def start_background_scan():
    with _scan_lock:
        if _scan_status["status"] == "scanning":
            return _scan_status["scan_id"]

        scan_id = f"scan_{int(time.time())}"
        _scan_status.update({
            "scan_id": scan_id, "status": "scanning",
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "finished_at": None, "new_count": 0,
            "total_count": 0, "error": None,
        })

    def _do_scan():
        try:
            new_count, total_count = scan_and_merge()
            with _scan_lock:
                _scan_status.update({
                    "status": "done",
                    "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "new_count": new_count, "total_count": total_count,
                })
        except Exception as e:
            with _scan_lock:
                _scan_status.update({
                    "status": "error",
                    "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                    "error": str(e),
                })

    thread = threading.Thread(target=_do_scan, daemon=True)
    thread.start()
    return scan_id

def get_scan_status():
    with _scan_lock:
        return dict(_scan_status)


# ============================================================
# 自动定时扫描 — 启动时后台扫描 + 每 12 小时自动扫描
# ============================================================
_AUTO_SCAN_INTERVAL = 43200  # 12 小时（秒）
_auto_scan_thread = None
_auto_scan_stop = threading.Event()


def _auto_scan_loop():
    """定时扫描循环：启动时立即扫描一次，之后每 12 小时扫描一次"""
    # 启动时先等 3 秒（让服务端口先建好），再触发首次扫描
    time.sleep(3)

    while not _auto_scan_stop.is_set():
        try:
            # 检查 JSON 是否存在，不存在则首次初始化
            if not os.path.exists(NAV_FILE):
                initialize_nav_data()
            else:
                start_background_scan()
        except Exception:
            pass

        # 等待间隔（可被 stop 事件提前唤醒退出）
        _auto_scan_stop.wait(_AUTO_SCAN_INTERVAL)


def start_auto_scan():
    """启动自动扫描线程（启动时调用一次，由 server.py main 触发）"""
    global _auto_scan_thread
    if _auto_scan_thread and _auto_scan_thread.is_alive():
        return
    _auto_scan_stop.clear()
    _auto_scan_thread = threading.Thread(target=_auto_scan_loop, daemon=True)
    _auto_scan_thread.start()


# ============================================================
# 点击统计
# ============================================================

def record_click(item_id):
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False
        for item in data["items"]:
            if item["id"] == item_id:
                item["click_count"] = item.get("click_count", 0) + 1
                item["last_clicked"] = time.strftime("%Y-%m-%dT%H:%M:%S")
                save_nav_data(data)
                return True
        return False


# ============================================================
# 编辑标签
# ============================================================

def update_item(item_id, updates):
    """更新标签信息"""
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False
        for item in data["items"]:
            if item["id"] == item_id:
                for key in ("name", "remark", "category", "status", "visible", "custom_order", "endpoints"):
                    if key in updates:
                        item[key] = updates[key]
                save_nav_data(data)
                return True
        return False

def set_click_count(item_id, count):
    """直接设置点击次数（管理页面编辑用）"""
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False
        for item in data["items"]:
            if item["id"] == item_id:
                item["click_count"] = count
                save_nav_data(data)
                return True
        return False

def create_item(name, url, port, remark="", visible=True, endpoints=None):
    """手动创建新标签"""
    with _file_lock:
        data = load_nav_data()
        if not data:
            data = _empty_data()

        # 检查端口是否已存在
        for item in data["items"]:
            if item["port"] == port:
                return False, "端口已存在"

        next_seq = data.get("_next_seq", 1)
        now = time.strftime("%Y-%m-%dT%H:%M:%S")

        # endpoints：传入则用，否则用 [url] 兜底
        if not endpoints:
            endpoints = [url] if url else []

        item = {
            "id": f"port_{port}",
            "port": port,
            "protocol": "https" if url.startswith("https") else "http",
            "url": url,
            "endpoints": endpoints,
            "name": name,
            "title": None,
            "remark": remark,
            "category": "default",
            "status": "normal",
            "click_count": 0,
            "last_clicked": None,
            "added_at": now,
            "source_type": "manual",
            "source_detail": "手动创建",
            "http_status": 200,
            "icon": None,
            "icon_source": "auto",   # 手动创建的标签默认 auto，用户可后续上传自定义图标
            "seq": next_seq,
            "custom_order": next_seq,
            "visible": visible,
        }
        data["items"].append(item)
        data["_next_seq"] = next_seq + 1
        save_nav_data(data)
        return True, item["id"]

def delete_item(item_id):
    """从 JSON 中删除标签，同时清理对应的图标文件

    删除后下次扫描到该端口会作为新标签重新出现，届时会重新获取图标。
    """
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False
        # 找到要删除的标签，提取 port 用于清理图标
        deleted_item = None
        for item in data["items"]:
            if item["id"] == item_id:
                deleted_item = item
                break
        before = len(data["items"])
        data["items"] = [i for i in data["items"] if i["id"] != item_id]
        after = len(data["items"])
        if after < before:
            save_nav_data(data)
            # 清理图标文件：删除主端口及合并端口的图标
            if deleted_item:
                ports_to_clean = set()
                port = deleted_item.get("port")
                if port:
                    ports_to_clean.add(port)
                # 合并场景可能有多个端口
                for p in deleted_item.get("ports", []):
                    ports_to_clean.add(p)
                for p in ports_to_clean:
                    try:
                        icon_file = _icon_path(p)
                        if os.path.exists(icon_file):
                            os.remove(icon_file)
                    except Exception:
                        pass
            return True
        return False

def add_category(name):
    with _file_lock:
        data = load_nav_data()
        if not data:
            data = _empty_data()
        for cat in data["categories"]:
            if cat["name"] == name:
                return cat["id"]
        cat_id = f"cat_{int(time.time())}"
        max_order = max((c.get("order", 0) for c in data["categories"]), default=0)
        data["categories"].append({"id": cat_id, "name": name, "order": max_order + 1})
        save_nav_data(data)
        return cat_id


# ============================================================
# 图标文件服务
# ============================================================

# 允许上传的图片格式及对应 MIME
_ALLOWED_ICON_TYPES = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
    "gif": "image/gif",
    "svg": "image/svg+xml",
    "ico": "image/x-icon",
}
_MAX_ICON_SIZE = 512 * 1024  # 512KB


def sniff_image_mime(data):
    """按文件头识别图片类型，返回 MIME；无法识别返回 None

    图标文件统一以 .png 命名保存（自动抓取的 favicon 可能是 ico/svg），
    返回给浏览器时必须按真实内容设置 Content-Type，否则 SVG 会显示为损坏图片。
    """
    if not data or len(data) < 4:
        return None
    head = data[:16]
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"GIF87a") or head.startswith(b"GIF89a"):
        return "image/gif"
    if head.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"\x00\x00\x01\x00"):
        return "image/x-icon"
    # SVG 是文本，可能带 BOM 或前导空白
    stripped = data[:512].lstrip(b"\xef\xbb\xbf \t\r\n")
    if stripped.startswith(b"<") and b"<svg" in data[:2048]:
        return "image/svg+xml"
    return None


def get_icon_path(filename):
    """获取图标文件路径，供 server.py 的路由返回

    安全校验：filename 只允许字母、数字、下划线、点、连字符，
    且最终路径必须在 ICONS_DIR 内，防止路径穿越。
    """
    # 严格校验文件名：只允许安全字符，禁止路径分隔符和 ..
    if not filename or not re.match(r'^[a-zA-Z0-9_.\-]+$', filename):
        return None
    if '..' in filename:
        return None
    path = os.path.join(ICONS_DIR, filename)
    # 二次校验：解析后的绝对路径必须在 ICONS_DIR 内
    if not os.path.realpath(path).startswith(os.path.realpath(ICONS_DIR)):
        return None
    if os.path.exists(path):
        return path
    return None


def upload_icon(item_id, file_data, filename):
    """保存用户上传的自定义图标

    参数：
      item_id: 标签 ID（如 port_8089）
      file_data: 图片二进制数据（bytes）
      filename: 原始文件名（用于提取扩展名）

    返回 (ok, error_or_icon_url)
    """
    # 校验文件大小
    if not file_data or len(file_data) > _MAX_ICON_SIZE:
        return False, "文件为空或超过 512KB 限制"

    # 提取扩展名
    ext = ""
    if filename and "." in filename:
        ext = filename.rsplit(".", 1)[-1].lower()
    if ext not in _ALLOWED_ICON_TYPES:
        return False, "不支持的图片格式，仅支持 png/jpg/webp/gif/svg/ico"

    # 按文件头校验真实内容，防止改了扩展名的非图片文件
    mime = sniff_image_mime(file_data)
    if not mime:
        return False, "文件内容不是有效的图片"

    with _file_lock:
        data = load_nav_data()
        if not data:
            return False, "导航数据不存在"

        # 查找标签
        item = None
        for it in data["items"]:
            if it["id"] == item_id:
                item = it
                break
        if not item:
            return False, "标签不存在"

        port = item.get("port")
        if not port:
            return False, "标签没有端口信息"

        # 保存图标文件（统一用 .png 扩展名存储，保持与自动图标一致的路径规则）
        # svg / ico 也存为 .png 路径，MIME 在读取时按文件头判断
        icon_file = _icon_path(port)
        try:
            with open(icon_file, "wb") as f:
                f.write(file_data)
        except Exception as e:
            return False, f"写入图标失败: {e}"

        # 更新 JSON：标记为自定义图标
        item["icon_source"] = "custom"
        item["icon"] = _icon_url(port)
        save_nav_data(data)

        return True, item["icon"]


def reset_icon(item_id):
    """重置图标为自动获取模式

    删除当前图标文件，将 icon_source 改回 auto，
    并立即触发一次自动获取（飞牛应用图标 → favicon）。

    返回 (ok, error_or_icon_url)
    """
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False, "导航数据不存在"

        item = None
        for it in data["items"]:
            if it["id"] == item_id:
                item = it
                break
        if not item:
            return False, "标签不存在"

        port = item.get("port")
        if not port:
            return False, "标签没有端口信息"

        # 删除当前图标文件
        try:
            icon_file = _icon_path(port)
            if os.path.exists(icon_file):
                os.remove(icon_file)
        except Exception:
            pass

        # 标记回 auto
        item["icon_source"] = "auto"
        item["icon"] = None
        save_nav_data(data)

    # 在锁外触发自动获取图标
    try:
        fetch_icon(item)
        # 重新读取更新 icon URL
        with _file_lock:
            data = load_nav_data()
            if data:
                for it in data["items"]:
                    if it["id"] == item_id:
                        it["icon"] = _icon_url(port)
                        save_nav_data(data)
                        return True, it.get("icon")
    except Exception:
        pass

    return True, None


# ============================================================
# 排序策略
# ============================================================

SORT_STRATEGIES = ("port", "click", "seq", "custom")
SORT_LABELS = {
    "port": "按端口号",
    "click": "按点击次数",
    "seq": "按添加先后",
    "custom": "自定义位置",
}

def get_sort_strategy():
    """获取当前排序策略"""
    data = load_nav_data()
    if data:
        return data.get("sort_strategy", "port")
    return "port"

def set_sort_strategy(strategy):
    """设置排序策略"""
    if strategy not in SORT_STRATEGIES:
        return False
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False
        data["sort_strategy"] = strategy
        save_nav_data(data)
        return True

def sort_items(items, strategy):
    """按策略排序标签列表"""
    if strategy == "port":
        return sorted(items, key=lambda x: x.get("port", 0))
    elif strategy == "click":
        return sorted(items, key=lambda x: x.get("click_count", 0), reverse=True)
    elif strategy == "seq":
        return sorted(items, key=lambda x: x.get("seq", 0))
    elif strategy == "custom":
        return sorted(items, key=lambda x: x.get("custom_order", 0))
    return items

def swap_custom_order(item_id, direction):
    """交换两个标签的 custom_order（上移/下移，管理页面用）"""
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False
        items = [i for i in data["items"] if i.get("status") != "offline"]
        items.sort(key=lambda x: x.get("custom_order", 0))
        idx = None
        for i, item in enumerate(items):
            if item["id"] == item_id:
                idx = i
                break
        if idx is None:
            return False
        if direction == "up" and idx > 0:
            items[idx]["custom_order"], items[idx - 1]["custom_order"] = \
                items[idx - 1]["custom_order"], items[idx]["custom_order"]
            save_nav_data(data)
            return True
        elif direction == "down" and idx < len(items) - 1:
            items[idx]["custom_order"], items[idx + 1]["custom_order"] = \
                items[idx + 1]["custom_order"], items[idx]["custom_order"]
            save_nav_data(data)
            return True
        return False

def reorder_item(source_id, target_id):
    """把 source 移动到 target 的位置，其余顺序后移（插入式拖拽）

    算法：从有序列表中移除 source，插入到 target 位置，重新分配 custom_order。
    """
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False

        # 只对非离线标签排序
        items = [i for i in data["items"] if i.get("status") != "offline"]
        offline = [i for i in data["items"] if i.get("status") == "offline"]
        items.sort(key=lambda x: x.get("custom_order", 0))

        # 找索引
        src_idx = None
        tgt_idx = None
        for i, item in enumerate(items):
            if item["id"] == source_id:
                src_idx = i
            if item["id"] == target_id:
                tgt_idx = i

        if src_idx is None or tgt_idx is None or src_idx == tgt_idx:
            return False

        # 移除 source，插入到 target 位置
        item = items.pop(src_idx)
        if src_idx < tgt_idx:
            tgt_idx -= 1
        items.insert(tgt_idx, item)

        # 重新分配 custom_order
        for i, it in enumerate(items):
            it["custom_order"] = i + 1

        # 合并回 data（items + offline）
        data["items"] = items + offline
        save_nav_data(data)
        return True

def reorder_all(ids):
    """按给定的 id 顺序重新编号 custom_order（前端拖拽放下后调用）

    ids: 排序后的 id 列表，如 ["port_80", "port_5666", ...]
    """
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False

        items = data["items"]
        # 构建有序列表
        id_to_item = {item["id"]: item for item in items}
        ordered = []
        for i, item_id in enumerate(ids):
            if item_id in id_to_item:
                item = id_to_item[item_id]
                item["custom_order"] = i + 1
                ordered.append(item)

        # 不在 ids 里的（离线等）追加到末尾
        for item in items:
            if item["id"] not in ids:
                ordered.append(item)

        data["items"] = ordered
        save_nav_data(data)
        return True
