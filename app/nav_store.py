#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
moogo — nav_store.py
导航卡片持久化管理：JSON 文件读写 + 后台扫描比对 + 点击统计 + 图标获取保存

数据文件: /vol1/@appdata/moogo/nav_items.json (TRIM_PKGVAR)
图标目录: /vol1/@appdata/moogo/icons/

图标获取优先级：
  1. 飞牛应用 → 复制 /var/apps/<appname>/ICON_256.PNG 到 icons/<卡片ID>.png
  2. Web favicon → 下载 http://<ip>:<port>/favicon.ico 保存到 icons/<卡片ID>.png
  3. 都没有 → 前端用首字母彩色兜底

卡片来源（source_type）：
  fnos_app / docker / docker_proxy / system / kernel / unknown → 端口扫描识别出的归属
  manual   → 管理页手动创建
  imported → 从浏览器书签文件导入（卡片 ID 为 bm_<网址哈希>，不走本机端口扫描）
"""

import os
import re
import json
import time
import threading
import shutil
import socket
import urllib.request
import ssl
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlsplit

import bookmark_import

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

_MAX_ICON_SIZE = 512 * 1024  # 图标大小上限 512KB（上传的自定义图标、书签文件内嵌图标、外部网站图标通用）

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
# 卡片来源
# ============================================================

SOURCE_MANUAL = "manual"      # 管理页手动创建
SOURCE_IMPORTED = "imported"  # 书签文件导入
# 由用户维护的卡片：扫描不改动它们，也不做离线判定
USER_SOURCE_TYPES = (SOURCE_MANUAL, SOURCE_IMPORTED)


def _is_user_card(item):
    """是否为用户自己创建的卡片（手动创建 / 外部导入）"""
    return item.get("source_type") in USER_SOURCE_TYPES


# 扫描得到的卡片上，用户在管理页改过的字段。扫描合并时这些字段以用户为准，不再被扫描结果覆盖。
USER_EDITABLE_FIELDS = ("name", "endpoints")


def _user_edited(item):
    """扫描卡片上被用户改过的字段集合（不存在的键 = 没改过，兼容旧数据）"""
    edited = item.get("user_edited")
    if not isinstance(edited, list):
        return set()
    return set(edited) & set(USER_EDITABLE_FIELDS)


def bookmark_item_id(url):
    """书签卡片的 ID：由网址哈希生成。

    书签大多使用 443 / 80 端口，不能用 port_<端口> 作 ID；用网址哈希可以保证
    重复导入同一网址时得到相同的 ID，从而识别出重复。
    """
    import hashlib
    return "bm_" + hashlib.sha1((url or "").strip().encode("utf-8")).hexdigest()[:12]


# ============================================================
# JSON 文件读写
# ============================================================

def _empty_data():
    return {
        "version": 1,
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "sort_strategy": "port",  # port / click / seq / custom
        # 之后扫描到的新服务是否默认显示在导航页（False = 不显示，需在管理页打开"显示"）
        "new_card_visible": False,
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
            # 兼容旧数据：没有该设置时保持原来的行为（新服务默认不显示）
            if "new_card_visible" not in data:
                data["new_card_visible"] = False
            if "_next_seq" not in data:
                data["_next_seq"] = max((i.get("seq", 0) for i in data.get("items", [])), default=0) + 1
            for item in data.get("items", []):
                item_id = item.get("id")
                if item_id:
                    item["icon"] = _icon_url(item_id)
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

# 图标文件按卡片 ID 命名（<卡片ID>.png）。
# 扫描得到的卡片 ID 就是 port_<端口>，与旧文件名 port_<端口>.png 完全相同，
# 所以已有图标文件不需要迁移；书签导入的卡片 ID 为 bm_<哈希>，同一端口的书签不会互相覆盖。

def _icon_filename(item_id):
    """图标文件名"""
    return f"{item_id}.png"

def _icon_path(item_id):
    """图标文件完整路径（参数为卡片 ID）"""
    return os.path.join(ICONS_DIR, _icon_filename(item_id))

def _icon_url(item_id):
    """图标 URL（前端通过 API 获取）

    带上文件修改时间作为版本号（?v=），图标响应允许浏览器缓存一天，
    换图标后 URL 变化，管理页和导航页才能立即显示新图。
    """
    path = _icon_path(item_id)
    if os.path.exists(path):
        try:
            ver = int(os.path.getmtime(path))
        except Exception:
            ver = 0
        return f"/api/nav/icon/{_icon_filename(item_id)}?v={ver}"
    return None

# 飞牛应用目录下的图标文件（相对 /var/apps/<appname>/，按优先级）
_FNOS_APP_ICON_FILES = (
    "ICON_256.PNG", "ICON.PNG", "ui/images/icon_256.png",
    "ui/images/icon_64.png", "ui/images/icon_32.png", "logo.png",
)


def _try_fnos_app_icon(icon_path, source_type, source_detail):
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

    # 候选 0：root 采集进程导出的图标副本（应用目录里的原图只有 root 能读，
    # 页面服务读不到；副本在数据目录 app_icons/ 下，所有用户可读）
    icon_candidates = [
        os.path.join(DATA_DIR, "app_icons", appname + ".png"),
        os.path.join(DATA_DIR, "app_icons", appname.lower() + ".png"),
    ]
    # 尝试多个可能的图标路径（从大到小、从标准到兜底）
    icon_candidates += [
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
                shutil.copy2(src, icon_path)
                return True
            except Exception:
                continue

    return False

def _try_favicon_icon(port, icon_path, protocol="http"):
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
                    dst = icon_path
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
                                dst = icon_path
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
                    dst = icon_path
                    with open(dst, "wb") as f:
                        f.write(data)
                    return True
        except Exception:
            pass

    return False

def fetch_icon(nav_item):
    """获取单个卡片的图标（多策略）

    用户自定义图标（icon_source == "custom"）不会被覆盖。

    获取优先级：
      0. 自身端口（moogo）→ 复制本地 logo.png
      1. 飞牛应用图标 → 多路径搜索 /var/apps/ + /vol1/@appcenter/
      2. favicon.ico → 直接下载
      3. HTML <link rel="icon"> → 从首页提取图标 URL 再下载
      4. favicon.svg → 尝试 SVG 格式

    以上都针对本机端口。外部导入的书签卡片不走本机端口
    （否则 443 端口的书签会拿到飞牛管理后台的图标），由 fetch_remote_icon 处理。

    返回 True 如果成功获取/保存了图标
    """
    item_id = nav_item.get("id")
    if not item_id:
        return False

    # 用户自定义图标：跳过自动获取，不覆盖
    if nav_item.get("icon_source") == "custom":
        return False

    # 如果图标已存在且有效，跳过
    icon_path = _icon_path(item_id)
    if os.path.exists(icon_path) and os.path.getsize(icon_path) > 100:
        return True

    source_type = nav_item.get("source_type", "")
    source_detail = nav_item.get("source_detail", "")

    # 外部导入的书签和手动创建的卡片：地址是用户填的网址，按网址访问目标站点取图标
    if source_type in USER_SOURCE_TYPES:
        return fetch_remote_icon(nav_item, icon_path)

    port = nav_item.get("port")
    if not port:
        return False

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
                    shutil.copy2(candidate, icon_path)
                    return True
                except Exception:
                    continue

    # 方式1：飞牛应用图标
    if _try_fnos_app_icon(icon_path, source_type, source_detail):
        return True

    # 方式1b：source_type 不是 fnos_app，但 source_detail 或 name 可能暗示飞牛应用
    # 尝试从 source_detail 中提取 appname（兜底匹配）
    if source_type != "fnos_app":
        for m in re.finditer(r'(?:飞牛应用|fnos_app)\s*[··]\s*(.+?)$', source_detail or ""):
            if _try_fnos_app_icon(icon_path, "fnos_app", source_detail):
                return True
            break

    # 方式2：favicon（含 /favicon.ico、HTML link、/favicon.svg 三策略）
    if _try_favicon_icon(port, icon_path):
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
# 外部网站的图标（外部导入的书签使用）
# ============================================================

# 访问外部网站的单次请求超时（秒）。NAS 没有外网时请求会超时失败，卡片改用首字母显示
_REMOTE_ICON_TIMEOUT = 4
_LINK_TAG_RE = re.compile(r"<link\b[^>]*>", re.I)
_LINK_REL_ICON_RE = re.compile(r"""\brel\s*=\s*["'][^"']*(?:icon|apple-touch-icon)""", re.I)
_LINK_HREF_RE = re.compile(r"""\bhref\s*=\s*["']([^"']+)["']""", re.I)


def _http_get(url, limit=_MAX_ICON_SIZE + 1, timeout=_REMOTE_ICON_TIMEOUT, headers=None):
    """GET 一个网址，返回 (状态码, 响应头（键为小写）, 最多 limit 字节的内容)。失败时抛出异常"""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    hdrs = {"User-Agent": "moogo/1.0", "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
    try:
        return resp.status, {str(k).lower(): v for k, v in resp.headers.items()}, resp.read(limit)
    finally:
        resp.close()


def _save_icon_if_image(icon_path, data):
    """内容是有效图片时保存为图标文件"""
    if not data or len(data) > _MAX_ICON_SIZE or len(data) <= 100 or not sniff_image_mime(data):
        return False
    try:
        with open(icon_path, "wb") as f:
            f.write(data)
        return True
    except Exception:
        return False


def _page_icon_links(html):
    """从首页 HTML 里找出 <link rel="icon" ...> 声明的图标地址，按出现顺序返回"""
    links = []
    for m in _LINK_TAG_RE.finditer(html or ""):
        tag = m.group(0)
        if not _LINK_REL_ICON_RE.search(tag):
            continue
        href = _LINK_HREF_RE.search(tag)
        if href:
            links.append(href.group(1).strip())
    return links


def fetch_remote_icon(nav_item, icon_path):
    """访问书签所在的网站获取图标：/favicon.ico → 首页里声明的图标地址 → /favicon.svg

    只请求网站本身，不依赖第三方图标服务。任何一步拿到有效图片即停止。
    """
    try:
        parts = urlsplit(nav_item.get("url") or "")
        origin = f"{parts.scheme}://{parts.netloc}"
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return False

    # 方式1：网站根目录的 /favicon.ico
    try:
        status, _headers, data = _http_get(origin + "/favicon.ico")
        if status == 200 and _save_icon_if_image(icon_path, data):
            return True
    except Exception:
        pass

    # 方式2：首页 HTML 里 <link rel="icon"> 声明的地址
    page = None
    try:
        status, _headers, data = _http_get(origin + "/", limit=65536)
        if status == 200:
            page = data.decode("utf-8", errors="ignore")
    except Exception:
        pass
    if page:
        for href in _page_icon_links(page)[:3]:
            icon_url = urljoin(origin + "/", href)
            if not icon_url.startswith(("http://", "https://")):
                continue
            try:
                status, _headers, data = _http_get(icon_url)
                if status == 200 and _save_icon_if_image(icon_path, data):
                    return True
            except Exception:
                continue

    # 方式3：/favicon.svg
    try:
        status, _headers, data = _http_get(origin + "/favicon.svg")
        if status == 200 and _save_icon_if_image(icon_path, data):
            return True
    except Exception:
        pass

    return False


# ============================================================
# 初始化 + 扫描比对
# ============================================================

def initialize_nav_data():
    """第一次初始化：扫描端口，生成 JSON。首次扫描的卡片默认 visible=true"""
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
        nav_item["icon"] = _icon_url(nav_item["id"])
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
        # 扫描卡片默认 ID 为 port_<端口>；挂在飞牛主页端口下的应用（如飞牛音乐）
        # 与飞牛主页端口相同，用采集端给定的固定 ID（svc_<appname>）避免冲突
        "id": raw.get("item_id") or f"port_{raw['port']}",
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
        "folder": "",            # 所在书签文件夹（仅外部导入的卡片使用）
        "seq": seq,             # 添加顺序流水号
        "custom_order": seq,     # 自定义位置（初始与 seq 一致）
        "visible": visible,      # 是否显示在 9800 导航页
    }

def scan_and_merge():
    """后台扫描 + 比对。新端口 status=new，是否显示在导航页由设置 new_card_visible 决定
    （关闭时 visible=False，需在管理页确认；该设置在 nav_items.json 里，修改后立即生效）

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
    # 挂在飞牛主页端口下的飞牛应用（如飞牛音乐）与飞牛主页端口相同，按固定 ID 单独比对
    raw_by_port = {item["port"]: item for item in raw_items if not item.get("item_id")}
    current_ports = set(raw_by_port.keys())
    raw_by_id = {item["item_id"]: item for item in raw_items if item.get("item_id")}

    with _file_lock:
        data = load_nav_data()
        if data is None:
            # load_nav_data 返回 None 说明首次初始化，释放锁后调用 initialize_nav_data
            pass
        else:
            # 扫描只管理「扫描得到的卡片」：手动创建 / 外部导入的卡片由用户维护，
            # 扫描不更新它们，也不把它们标记为离线。
            scanned_items = [item for item in data["items"] if not _is_user_card(item)]
            # 外部导入的书签不占用端口：它的端口只是网址里的端口号（多半是 443/80），
            # 不能因此让同一端口上的真实服务不被加入。手动创建的卡片仍占用其端口，
            # 避免扫描再生成一张 ID 相同（port_<端口>）的卡片。
            # 与飞牛主页端口相同的飞牛应用（卡片 ID 以 svc_ 开头）同样不占端口。
            # 手动创建的卡片（ID 以 mu_ 开头，地址多为外网网址）也不占端口。
            existing_ports = {item.get("port") for item in data["items"]
                              if item.get("source_type") != SOURCE_IMPORTED
                              and not str(item.get("id", "")).startswith(("svc_", "mu_"))}
            existing_ids = {item.get("id") for item in data["items"]}
            now = time.strftime("%Y-%m-%dT%H:%M:%S")
            new_count = 0
            new_items_to_fetch = []
            next_seq = data.get("_next_seq", 1)
            # 新服务默认是否显示：由用户在管理页设置的 new_card_visible 决定
            new_visible = bool(data.get("new_card_visible", False))

            # 新端口加入（按设置决定 visible；不显示时需在管理页确认后才显示在导航页）
            for port, raw in raw_by_port.items():
                if port not in existing_ports:
                    nav_item = _raw_to_nav_item(raw, now, seq=next_seq, visible=new_visible)
                    next_seq += 1
                    nav_item["status"] = "new"
                    data["items"].append(nav_item)
                    new_count += 1
                    new_items_to_fetch.append(nav_item)

            # 挂在飞牛主页端口下的飞牛应用（如飞牛音乐）：按固定 ID 判断是否加入 / 更新 / 离线
            for item_id, raw in raw_by_id.items():
                if item_id not in existing_ids:
                    nav_item = _raw_to_nav_item(raw, now, seq=next_seq, visible=new_visible)
                    next_seq += 1
                    nav_item["status"] = "new"
                    data["items"].append(nav_item)
                    new_count += 1
                    new_items_to_fetch.append(nav_item)

            # 更新已有端口信息（仅扫描得到的卡片）
            for item in scanned_items:
                if item.get("id") in raw_by_id:
                    # 地址跟随飞牛主页（端口、http/https 可能变化）
                    raw = raw_by_id[item["id"]]
                    item["url"] = raw.get("url", item.get("url"))
                    if "endpoints" in _user_edited(item):
                        # 用户填过备用地址：地址列表整份保留，只把主地址换成跟随飞牛主页的新地址
                        eps = list(item.get("endpoints") or [])
                        if eps:
                            eps[0] = item["url"]
                            item["endpoints"] = eps
                    else:
                        item["endpoints"] = raw.get("endpoints") or [item["url"]]
                    item["port"] = raw.get("port", item.get("port"))
                    item["ports"] = raw.get("ports") or [item["port"]]
                    item["protocol"] = "https" if item["url"].startswith("https") else "http"
                    if raw.get("name") and "name" not in _user_edited(item):
                        item["name"] = raw["name"]
                    item["source_type"] = "fnos_app"
                    item["source_detail"] = raw.get("detail", item.get("source_detail", ""))
                if item.get("port") in raw_by_port and not str(item.get("id", "")).startswith("svc_"):
                    raw = raw_by_port[item["port"]]
                    # 记录旧的 source_detail，用于判断归属是否变化
                    old_source_detail = item.get("source_detail", "")
                    edited = _user_edited(item)
                    # 更新名称：飞牛应用名称可能因识别逻辑改进而变化
                    # （例如之前误识别为 python312，修正后应为 octop-native）；用户改过名字的卡片不改
                    new_name = raw.get("name")
                    if new_name and "name" not in edited:
                        item["name"] = new_name
                    item["title"] = raw.get("title")
                    item["source_type"] = raw.get("owner_type", item.get("source_type", ""))
                    item["source_detail"] = raw.get("detail", item.get("source_detail", ""))
                    item["http_status"] = raw.get("http_status", item.get("http_status", 200))
                    # 更新 endpoints 和 ports（合并场景可能有多个）；
                    # 用户填过备用地址的卡片保留用户的地址列表，扫描结果不覆盖
                    if raw.get("endpoints") and "endpoints" not in edited:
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
                                old_icon = _icon_path(item["id"])
                                if os.path.exists(old_icon):
                                    os.remove(old_icon)
                            except Exception:
                                pass
                            item["icon"] = _icon_url(item["id"])
                        # 自定义图标：保留不动
                    # 更新图标 URL（可能之前没有）
                    elif not item.get("icon"):
                        item["icon"] = _icon_url(item["id"])

            # 标记离线：不在本次扫描结果里的卡片标记为离线
            # 手动创建 / 外部导入的卡片不参与离线判定
            for item in scanned_items:
                # 挂在飞牛主页端口下的飞牛应用：ID 不在本次结果里（应用卸载或主页离线）即离线
                if str(item.get("id", "")).startswith("svc_"):
                    if item["id"] in raw_by_id:
                        item["status"] = "normal"
                    elif item["status"] != "new":
                        item["status"] = "offline"
                    continue
                if item.get("port") not in current_ports and item["status"] != "new":
                    item["status"] = "offline"
                elif item.get("port") in current_ports and item["status"] == "offline":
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

            # 同时尝试给没有图标的已有端口补图标（跳过用户自定义的）。
            # 外部导入的书签在导入时已经尝试过访问目标网站取图标，这里不再反复请求。
            missing_icons = [item for item in scanned_items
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
                # 需要验证的服务（HTTP 4XX）：点击一次后不再显示「需验证」标记
                if item.get("verify_dismissed") is not True:
                    item["verify_dismissed"] = True
                save_nav_data(data)
                return True
        return False


# ============================================================
# 编辑卡片
# ============================================================

def update_item(item_id, updates):
    """更新卡片信息"""
    refetch = None
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False
        for item in data["items"]:
            if item["id"] == item_id:
                edited = _user_edited(item)
                # 地址列表：所有卡片都先校验，主地址以用户填写的为准
                if "endpoints" in updates:
                    eps, err = _split_endpoints(updates["endpoints"])
                    if err:
                        return "地址错误：" + err
                    updates = dict(updates)
                    updates["endpoints"] = eps
                    if eps != (item.get("endpoints") or ([item["url"]] if item.get("url") else [])):
                        # 用户改了地址列表（典型：给扫描到的服务加备用地址）。
                        # 记下来，之后扫描不得覆盖，否则每次启动 / 每 12 小时自动扫描都会把它冲掉
                        edited.add("endpoints")
                    if item.get("source_type") == SOURCE_MANUAL:
                        if eps[0] != item.get("url"):
                            item["url"] = eps[0]
                            item["port"] = _url_port(eps[0])
                            item["protocol"] = "https" if eps[0].startswith("https") else "http"
                            # 主地址变了：自动图标作废，稍后重新获取
                            if item.get("icon_source") != "custom":
                                item["icon"] = None
                                try:
                                    os.remove(_icon_path(item["id"]))
                                except OSError:
                                    pass
                                refetch = dict(item)
                    elif eps[0] != item.get("url"):
                        # 扫描得到的卡片：主地址按用户填写的改，端口仍按扫描结果（离线判定靠端口匹配）
                        item["url"] = eps[0]
                        item["protocol"] = "https" if eps[0].startswith("https") else "http"
                # 用户改了名称：扫描不再用识别出来的名字覆盖
                if "name" in updates and updates["name"] != item.get("name"):
                    edited.add("name")
                if edited:
                    item["user_edited"] = sorted(edited)
                for key in ("name", "remark", "category", "status", "visible", "custom_order", "endpoints"):
                    if key in updates:
                        item[key] = updates[key]
                save_nav_data(data)
                break
        else:
            return False
    if refetch:
        threading.Thread(target=fetch_icon, args=(refetch,), daemon=True).start()
    return True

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

def _split_endpoints(raw):
    """把地址列表整理成规范形式：去空白、去重、只留 http/https 网址。

    接受字符串（换行分隔）或列表。返回 (地址列表, 错误信息)，出错时列表为空。
    """
    if isinstance(raw, str):
        raw = raw.replace("\r", "\n").split("\n")
    if not isinstance(raw, (list, tuple)):
        return [], "地址格式不正确"
    result = []
    for one in raw:
        url = str(one or "").strip()
        if not url:
            continue
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return [], "地址无法识别：" + url[:80]
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return [], "地址需以 http:// 或 https:// 开头：" + url[:80]
        if port is None:
            port = 443 if parts.scheme == "https" else 80
        if url not in result:
            result.append(url)
    if not result:
        return [], "请至少填写一个地址"
    return result, None


def manual_item_id(url):
    """手动创建的卡片 ID：由主地址哈希生成。

    早期手动卡片的 ID 是 port_<端口>，与本机服务共用端口时会冲突；
    改用地址哈希后，任意网址（包括外网地址）都能创建卡片。
    """
    import hashlib
    return "mu_" + hashlib.sha1((url or "").strip().encode("utf-8")).hexdigest()[:12]


def _url_port(url):
    """网址里的端口，没写时按协议取默认值 80 / 443"""
    try:
        parts = urlsplit(url or "")
    except ValueError:
        return 0
    if parts.scheme not in ("http", "https"):
        return 0
    try:
        return parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return 0


def _fetch_page_title(url):
    """读取网页标题（创建卡片时名称留空，用它自动命名）"""
    try:
        _status, _headers, data = _http_get(url, limit=65536)
        html = data.decode("utf-8", errors="ignore")
    except Exception:
        return None
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if not m:
        return None
    title = re.sub(r"\s+", " ", m.group(1)).strip()
    return title[:60] or None


def create_item(name, url, port=None, remark="", visible=True, endpoints=None):
    """手动创建新卡片。

    只需要地址：name / port / endpoints 都可以不传。
      - 地址列表 = [主地址] + 备用地址（endpoints），第一项作为卡片的主地址（url）
      - port 由主地址解析（没写端口时 http 为 80、https 为 443）
      - name 留空时先用主机名，后台再尝试读取网页标题
    返回 (ok, item_id 或 错误信息)
    """
    # 主地址（url）永远是地址列表的第一项；备用地址（endpoints）排在后面。
    # 兼容前端把主地址同时写进 endpoints[0] 的写法（去重后结果相同）
    extra = [e for e in (endpoints or []) if str(e or "").strip() != str(url or "").strip()]
    eps, err = _split_endpoints([url] + list(extra))
    if err:
        return False, err
    url = eps[0]
    if port is None:
        port = _url_port(url)
    item_id = manual_item_id(url)

    with _file_lock:
        data = load_nav_data()
        if not data:
            data = _empty_data()
        if any(item.get("id") == item_id for item in data["items"]):
            return False, "该地址已有卡片"

        next_seq = data.get("_next_seq", 1)
        now = time.strftime("%Y-%m-%dT%H:%M:%S")
        if not (name or "").strip():
            try:
                name = urlsplit(url).hostname or url
            except ValueError:
                name = url

        item = {
            "id": item_id,
            "port": port,
            "protocol": "https" if url.startswith("https") else "http",
            "url": url,
            "endpoints": eps,
            "name": name.strip(),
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
            "icon_source": "auto",   # 手动创建的卡片默认 auto，用户可后续上传自定义图标
            "folder": "",
            "seq": next_seq,
            "custom_order": next_seq,
            "visible": visible,
        }
        data["items"].append(item)
        data["_next_seq"] = next_seq + 1
        save_nav_data(data)

    # 在锁外：自动获取图标；名称是自动填的，再尝试用网页标题替换
    _auto_fill_new_item(item)
    return True, item_id


def _auto_fill_new_item(item):
    """新创建的卡片：后台取图标，名称是主机名时再尝试换成网页标题"""
    def work():
        changed = False
        if fetch_icon(item):
            changed = True
        auto_name = False
        try:
            auto_name = item["name"].lower() == (urlsplit(item["url"]).hostname or "").lower()
        except ValueError:
            pass
        if auto_name:
            title = _fetch_page_title(item["url"])
            if title:
                item["name"] = title
                changed = True
        if not changed:
            return
        with _file_lock:
            data = load_nav_data()
            if not data:
                return
            for it in data["items"]:
                if it.get("id") == item["id"]:
                    it["name"] = item["name"]
                    it["icon"] = _icon_url(it["id"])
            save_nav_data(data)
    threading.Thread(target=work, daemon=True).start()


# ============================================================
# 书签导入
# ============================================================

IMPORT_SOURCE_LABEL = "外部导入"
# 书签文件大小上限（请求体为文件原始字节）
MAX_IMPORT_SIZE = 5 * 1024 * 1024
# 预览里每条书签的标记：None 可导入 / "duplicate" 重复 / "exists" 已有卡片
IMPORT_DUP_LABELS = {"duplicate": "重复", "exists": "已有卡片"}


def _local_host_aliases():
    """本机的几种可能写法：主机名、局域网 IP、localhost 等（都转成小写）"""
    aliases = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
    try:
        hostname = socket.gethostname()
        if hostname:
            aliases.add(hostname.lower())
        for info in socket.getaddrinfo(hostname, None):
            aliases.add(str(info[4][0]).lower())
    except Exception:
        pass
    # 局域网 IP（主机名解析不出来的情况下的兜底）
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))
        aliases.add(probe.getsockname()[0].lower())
        probe.close()
    except Exception:
        pass
    return aliases


def _scan_card_keys(items):
    """汇总「扫描得到 / 手动创建的卡片」的 (主机, 端口) 和端口号，用于判断书签是否已有卡片。

    外部导入的书签不参与：它们不是本机上的服务。
    """
    url_keys, ports = set(), set()
    for item in items:
        if item.get("source_type") == SOURCE_IMPORTED:
            continue
        if item.get("port"):
            ports.add(item["port"])
        urls = list(item.get("endpoints") or []) + [item.get("url") or ""]
        for url in urls:
            host, port = bookmark_import.url_host_port(url)
            if host:
                url_keys.add((host, port))
    return url_keys, ports


def _bookmark_dup(url, seen, existing_ids, existing_urls, url_keys, ports, aliases):
    """判断一条书签是否重复。返回 "duplicate" / "exists" / None"""
    if (url in seen or bookmark_item_id(url) in existing_ids
            or url in existing_urls):
        return "duplicate"
    host, port = bookmark_import.url_host_port(url)
    # 网址的主机是本机（IP、主机名、localhost）时按端口判断
    if (host, port) in url_keys or (host in aliases and port in ports):
        return "exists"
    return None


def preview_bookmarks(raw):
    """导入书签第一步：解析书签文件并标出重复，不写入任何数据。

    返回 {"ok", "entries", "total", "skipped", "truncated",
          "importable", "duplicates", "exists"}
    entries 每项：{"index", "name", "url", "host", "folder", "has_icon", "dup"}
    """
    entries, info = bookmark_import.parse_bookmarks(raw)
    with _file_lock:
        data = load_nav_data()
        items = (data or {}).get("items", [])
        existing_ids = {item.get("id") for item in items}
        existing_urls = {item.get("url") for item in items
                          if item.get("source_type") == SOURCE_IMPORTED}
        url_keys, ports = _scan_card_keys(items)

    aliases = _local_host_aliases()
    seen = set()
    result = []
    counts = {"duplicate": 0, "exists": 0}
    for index, entry in enumerate(entries):
        url = entry["url"]
        host, port = bookmark_import.url_host_port(url)
        dup = _bookmark_dup(url, seen, existing_ids, existing_urls, url_keys, ports, aliases)
        seen.add(url)  # 同一网址再次出现时算作重复
        if dup:
            counts[dup] += 1
        result.append({
            "index": index,
            "name": entry["name"],
            "url": url,
            "host": host if port in (80, 443) else f"{host}:{port}",
            "folder": entry.get("folder") or "",
            "has_icon": entry.get("icon") is not None,
            "dup": dup,
        })

    return {
        "ok": True,
        "entries": result,
        "total": info["total"],
        "skipped": info["skipped"],
        "truncated": info["truncated"],
        "importable": len(result) - counts["duplicate"] - counts["exists"],
        "duplicates": counts["duplicate"],
        "exists": counts["exists"],
    }


def _bookmark_to_item(entry, item_id, now, seq):
    """把一条书签转换成卡片数据"""
    url = entry["url"]
    host, port = bookmark_import.url_host_port(url)
    folder = entry.get("folder") or ""
    return {
        "id": item_id,
        "port": port,
        "ports": [port],
        "protocol": "https" if url.startswith("https://") else "http",
        "url": url,
        "endpoints": [url],      # 单个地址，点击直接打开
        "name": entry["name"],
        "title": None,
        "remark": "",
        "category": "default",
        "status": "normal",
        "click_count": 0,
        "last_clicked": None,
        "added_at": now,
        "source_type": SOURCE_IMPORTED,
        "source_detail": IMPORT_SOURCE_LABEL + " · " + (folder or "书签"),
        "http_status": 200,
        "icon": None,
        "icon_source": "auto",   # 文件里内嵌的图标也按自动图标处理
        "host": host,            # 网站域名（导航页显示用）
        "folder": folder,         # 所在书签文件夹
        "seq": seq,               # 添加顺序流水号
        "custom_order": seq,     # 自定义位置（初始与 seq 一致）
        "visible": True,         # 导入的卡片直接显示在导航页
    }


def import_bookmarks(raw, indexes):
    """导入书签第二步：把勾选的书签写成卡片。

    返回 (imported, skipped)。重复的网址会被跳过并计入 skipped。
    """
    entries, _info = bookmark_import.parse_bookmarks(raw)
    try:
        wanted = {int(i) for i in indexes if str(i).lstrip("-").isdigit()}
    except (TypeError, ValueError):
        wanted = set()

    imported, skipped, new_items = 0, 0, []
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    with _file_lock:
        data = load_nav_data()
        if not data:
            data = _empty_data()
        existing_ids = {item.get("id") for item in data["items"]}
        existing_urls = {item.get("url") for item in data["items"]
                          if item.get("source_type") == SOURCE_IMPORTED}
        next_seq = data.get("_next_seq", 1)

        for index, entry in enumerate(entries):
            if index not in wanted:
                continue
            url = entry["url"]
            item_id = bookmark_item_id(url)
            # 预览之后数据可能变化，提交时再判断一次重复
            if item_id in existing_ids or url in existing_urls:
                skipped += 1
                continue

            item = _bookmark_to_item(entry, item_id, now, next_seq)
            next_seq += 1

            # 书签文件里自带图标的，直接保存
            icon_data = entry.get("icon")
            if icon_data and sniff_image_mime(icon_data):
                try:
                    with open(_icon_path(item_id), "wb") as f:
                        f.write(icon_data)
                    item["icon"] = _icon_url(item_id)
                except Exception:
                    item["icon"] = None
            if not item["icon"]:
                new_items.append(item)  # 没有图标的，稍后访问网站获取

            data["items"].append(item)
            existing_ids.add(item_id)
            existing_urls.add(url)
            imported += 1

        if imported:
            data["_next_seq"] = next_seq
            save_nav_data(data)

    # 在锁外访问目标网站获取图标（每本书签最多 3 次请求，4 个并发）
    if new_items:
        def _fetch_all():
            try:
                with ThreadPoolExecutor(max_workers=4) as executor:
                    list(executor.map(fetch_icon, new_items))
            except Exception:
                pass
        threading.Thread(target=_fetch_all, daemon=True).start()
    return imported, skipped

def delete_item(item_id):
    """从 JSON 中删除卡片，同时清理对应的图标文件

    删除后下次扫描到该端口会作为新卡片重新出现，届时会重新获取图标。
    """
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False
        # 找到要删除的卡片，提取 port 用于清理图标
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
            # 清理图标文件：按卡片 ID 命名的图标，以及旧版本按端口命名的图标
            # （合并场景可能有多个端口）
            if deleted_item:
                icons_to_clean = set()
                if deleted_item.get("id"):
                    icons_to_clean.add(_icon_path(deleted_item["id"]))
                # 挂在飞牛主页端口下的应用（如飞牛音乐）与飞牛主页端口相同，
                # 不能按端口清理，否则会删掉飞牛主页的图标（port_<端口>.png）
                if not str(deleted_item.get("id", "")).startswith("svc_"):
                    for p in deleted_item.get("ports", []) or []:
                        icons_to_clean.add(_icon_path(f"port_{p}"))
                for icon_file in icons_to_clean:
                    try:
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

# 允许上传的图片格式及对应 MIME（大小上限 _MAX_ICON_SIZE 在文件开头）
_ALLOWED_ICON_TYPES = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "webp": "image/webp",
    "gif": "image/gif",
    "svg": "image/svg+xml",
    "ico": "image/x-icon",
}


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


_APPNAME_RE = re.compile(r"[A-Za-z0-9_.\-]{1,64}")


def get_app_icon_path(appname):
    """飞牛应用图标的可读路径，供管理页「飞牛应用」列表显示；找不到返回 None

    只接受已安装应用的 appname（与采集进程登记的应用列表比对），
    路径固定拼在 /var/apps/<appname>/ 或数据目录 app_icons/ 下，防止访问其他文件。
    """
    if not appname or not _APPNAME_RE.fullmatch(appname or "") or appname in (".", ".."):
        return None
    import port_scanner
    if appname not in port_scanner._scan_fnos_apps():
        return None
    candidates = [os.path.join(DATA_DIR, "app_icons", appname + ".png")]
    for rel in _FNOS_APP_ICON_FILES:
        candidates.append(os.path.join("/var/apps", appname, rel))
    for path in candidates:
        try:
            if os.path.isfile(path) and os.path.getsize(path) > 0:
                return path
        except OSError:
            continue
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


# 「自动识别」按钮单次请求的超时（秒）：用户在等结果，比后台取图标宽松
_DETECT_TIMEOUT = 10
# 部分网站对没有浏览器标识的请求只返回跳转页，识别时带上浏览器标识
_DETECT_HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                                 "Chrome/126.0 Safari/537.36",
                   "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "zh-CN,zh;q=0.9"}
_JS_REDIRECT_RE = re.compile(r"""location\.(?:replace\(|href\s*=)\s*["'](https?://[^"'<> ]+)["']""", re.I)


def detect_url(url):
    """识别一个地址：访问网页，返回标题、端口和图标。

    管理页「自动识别」按钮使用。只访问用户填写的地址本身，不依赖第三方服务。

    返回 {"ok", "name", "port", "icon", "mime", "error"}
      icon / mime 为图标内容和类型（base64 / MIME），没取到时为 None
    """
    url = (url or "").strip()
    try:
        parts = urlsplit(url)
    except ValueError:
        return {"ok": False, "error": "地址无法识别", "name": None, "port": None, "icon": None, "mime": None}
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return {"ok": False, "error": "地址需以 http:// 或 https:// 开头", "name": None, "port": None, "icon": None, "mime": None}
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return {"ok": False, "error": "地址里的端口不正确", "name": None, "port": None, "icon": None, "mime": None}

    origin = f"{parts.scheme}://{parts.netloc}"
    page = None
    name = None
    # 用户正等着结果，比后台取图标的等待时间长一些。
    # 部分网站（如百度）对没有浏览器标识的请求只返回一个跳转页，带上浏览器标识才能拿到真实页面
    try:
        _status, _headers, data = _http_get(url, limit=65536, timeout=_DETECT_TIMEOUT,
                                            headers=_DETECT_HEADERS)
        page = data.decode("utf-8", errors="ignore")
    except Exception as e:
        return {"ok": False, "error": "无法访问该地址：" + (str(e) or "连接失败")[:80],
                "name": None, "port": port, "icon": None, "mime": None}
    # 页面里只有一句脚本跳转（location.replace / location.href=…）时，跟着跳一次再取标题
    if "<title" not in page.lower():
        m = _JS_REDIRECT_RE.search(page[:4096])
        if m:
            target = m.group(1) or m.group(2)
            if target and target.startswith(("http://", "https://")) and target.rstrip("/") != url.rstrip("/"):
                try:
                    _status, _headers, data = _http_get(target, limit=65536, timeout=_DETECT_TIMEOUT,
                                                        headers=_DETECT_HEADERS)
                    page = data.decode("utf-8", errors="ignore")
                except Exception:
                    pass
    m = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
    if m:
        name = re.sub(r"\s+", " ", m.group(1)).strip()[:60] or None

    # 图标：网页里声明的图标 → 网站根目录的 /favicon.ico → /favicon.svg
    icon = mime = None
    candidates = []
    for href in _page_icon_links(page)[:4]:
        try:
            icon_url = urljoin(url, href)
        except ValueError:
            continue
        if icon_url.startswith(("http://", "https://")):
            candidates.append(icon_url)
    candidates += [origin + "/favicon.ico", origin + "/favicon.svg"]
    for icon_url in candidates:
        try:
            status, _headers, data = _http_get(icon_url, timeout=_DETECT_TIMEOUT)
        except Exception:
            continue
        if status != 200:
            continue
        kind = sniff_image_mime(data)
        if kind and 100 < len(data) <= _MAX_ICON_SIZE:
            icon, mime = data, kind
            break
    return {"ok": True, "name": name, "port": port, "icon": icon, "mime": mime, "error": None}


def upload_icon(item_id, file_data, filename):
    """保存用户上传的自定义图标

    参数：
      item_id: 卡片 ID（如 port_8089）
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

        # 查找卡片
        item = None
        for it in data["items"]:
            if it["id"] == item_id:
                item = it
                break
        if not item:
            return False, "卡片不存在"

        port = item.get("port")
        if not port:
            return False, "卡片没有端口信息"

        # 保存图标文件（按卡片 ID 命名，与自动图标一致的路径规则）
        # svg / ico 也存为 .png 路径，MIME 在读取时按文件头判断
        icon_file = _icon_path(item["id"])
        try:
            with open(icon_file, "wb") as f:
                f.write(file_data)
        except Exception as e:
            return False, f"写入图标失败: {e}"

        # 更新 JSON：标记为自定义图标
        item["icon_source"] = "custom"
        item["icon"] = _icon_url(item["id"])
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
            return False, "卡片不存在"

        port = item.get("port")
        if not port:
            return False, "卡片没有端口信息"

        # 删除当前图标文件
        try:
            icon_file = _icon_path(item["id"])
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
                        it["icon"] = _icon_url(item_id)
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

def get_new_card_visible():
    """之后扫描到的新服务是否默认显示在导航页（默认 False = 不显示）"""
    data = load_nav_data()
    if data:
        return bool(data.get("new_card_visible", False))
    return False

def set_new_card_visible(enabled):
    """设置之后扫描到的新服务是否默认显示在导航页。

    只影响之后新加入的卡片，不改动已有卡片的 visible。
    """
    enabled = bool(enabled)
    with _file_lock:
        data = load_nav_data()
        if not data:
            return False
        data["new_card_visible"] = enabled
        save_nav_data(data)
        return True

def sort_items(items, strategy):
    """按策略排序卡片列表"""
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
    """交换两个卡片的 custom_order（上移/下移，管理页面用）"""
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

        # 只对非离线卡片排序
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
